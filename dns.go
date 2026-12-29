package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Filtru DNS: blochează domenii periculoase și reclame pentru toată rețeaua.
type DNS struct {
	block atomic.Pointer[map[string]struct{}]
	allow map[string]struct{}
	up    string
	sem   chan struct{}
	nq    atomic.Int64
	nb    atomic.Int64
}

func parseHosts(b []byte) map[string]struct{} {
	m := map[string]struct{}{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		d := f[len(f)-1]
		if len(f) >= 2 && f[0] != "0.0.0.0" && f[0] != "127.0.0.1" {
			continue
		}
		d = strings.TrimSuffix(strings.ToLower(d), ".")
		if strings.Contains(d, ".") && net.ParseIP(d) == nil && d != "localhost.localdomain" {
			m[strings.Clone(d)] = struct{}{}
		}
	}
	return m
}

func (d *DNS) listed(name string) bool {
	in := func(m map[string]struct{}) bool {
		for n := name; strings.Contains(n, "."); {
			if _, ok := m[n]; ok {
				return true
			}
			_, n, _ = strings.Cut(n, ".")
		}
		return false
	}
	return !in(d.allow) && in(*d.block.Load())
}

// question întoarce numele, tipul și sfârșitul întrebării.
func question(q []byte) (string, uint16, int, bool) {
	if len(q) < 17 || q[2]&0x80 != 0 || binary.BigEndian.Uint16(q[4:]) != 1 {
		return "", 0, 0, false
	}
	var parts []string
	i := 12
	for {
		if i >= len(q) {
			return "", 0, 0, false
		}
		l := int(q[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(q) {
			return "", 0, 0, false
		}
		parts = append(parts, string(q[i:i+l]))
		i += l
	}
	if i+4 > len(q) {
		return "", 0, 0, false
	}
	return strings.ToLower(strings.Join(parts, ".")), binary.BigEndian.Uint16(q[i:]), i + 4, true
}

func reply(q []byte, end int, typ uint16, rcode byte, blocked bool) []byte {
	r := append([]byte{}, q[:end]...)
	r[2], r[3] = 0x80|q[2]&0x79, 0x80|rcode
	copy(r[6:12], make([]byte, 6))
	if n := map[uint16]int{1: 4, 28: 16}[typ]; blocked && n > 0 {
		r[7] = 1
		r = append(r, 0xc0, 12, byte(typ>>8), byte(typ), 0, 1, 0, 0, 1, 44, 0, byte(n))
		r = append(r, make([]byte, n)...)
	}
	return r
}

func (d *DNS) handle(q []byte, network string) []byte {
	name, typ, end, ok := question(q)
	if !ok {
		return nil
	}
	d.nq.Add(1)
	if d.listed(name) {
		d.nb.Add(1)
		return reply(q, end, typ, 0, true)
	}
	r, err := d.forward(q, end, network)
	if err != nil {
		return reply(q, end, typ, 2, false)
	}
	return r
}

func (d *DNS) forward(q []byte, end int, network string) ([]byte, error) {
	c, err := net.DialTimeout(network, d.up, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if network == "tcp" {
		if err := writeTCP(c, q); err != nil {
			return nil, err
		}
		return readTCP(c)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, 4096)
	for {
		n, err := c.Read(b)
		if err != nil {
			return nil, err
		}
		// Acceptăm doar răspunsul la întrebarea noastră (ID și nume identice).
		if n >= end && b[2]&0x80 != 0 && bytes.Equal(b[:2], q[:2]) && bytes.EqualFold(b[12:end], q[12:end]) {
			return b[:n], nil
		}
	}
}

func readTCP(c io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}
func writeTCP(c io.Writer, b []byte) error {
	_, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}

// Răspundem doar rețelei locale, ca routerul să nu devină server DNS deschis spre internet.
func local(a net.Addr) bool {
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return false
	}
	h, _, _ = strings.Cut(h, "%")
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

func (d *DNS) load(p string) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	m := parseHosts(b)
	if len(m) < 100 {
		return errors.New("lista de domenii pare incompletă")
	}
	d.block.Store(&m)
	return nil
}

func (d *DNS) refresh(p string) error {
	b, err := fetch(hostsFeed, 40<<20)
	if err != nil {
		return err
	}
	if len(parseHosts(b)) < 1000 {
		return errors.New("lista de domenii primită pare incompletă")
	}
	if err := writeAtomic(p, b, 0o600); err != nil {
		return err
	}
	return d.load(p)
}

func runDNS(dir, listen, up string) error {
	d := &DNS{up: up, sem: make(chan struct{}, 128)}
	empty := map[string]struct{}{}
	d.block.Store(&empty)
	if b, err := os.ReadFile(filepath.Join(dir, "dns-permise.txt")); err == nil {
		d.allow = parseHosts(b)
	}
	p := filepath.Join(dir, "domenii.txt")
	uc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	tl, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	if err := d.load(p); err != nil {
		log.Print("încă nu am lista de domenii, o descarc")
	}
	go func() {
		wait := time.Minute
		for {
			st, err := os.Stat(p)
			if err != nil || time.Since(st.ModTime()) > 24*time.Hour {
				if err := d.refresh(p); err != nil {
					log.Print("actualizare domenii: ", err)
					time.Sleep(wait)
					wait = min(wait*2, time.Hour)
					continue
				}
				wait = time.Minute
				log.Printf("lista actualizată: %d domenii blocate", len(*d.block.Load()))
			}
			time.Sleep(10 * time.Minute)
		}
	}()
	go func() {
		for range time.Tick(time.Hour) {
			log.Printf("cereri: %d, blocate: %d", d.nq.Load(), d.nb.Load())
		}
	}()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			if !local(c.RemoteAddr()) {
				c.Close()
				continue
			}
			select {
			case d.sem <- struct{}{}:
			default:
				c.Close()
				continue
			}
			go func() {
				defer func() { c.Close(); <-d.sem }()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				if q, err := readTCP(c); err == nil {
					if r := d.handle(q, "tcp"); r != nil {
						writeTCP(c, r)
					}
				}
			}()
		}
	}()
	go func() {
		os.Remove(exePath + ".old")
		for time.Sleep(5 * time.Minute); ; time.Sleep(12 * time.Hour) {
			v, err := upgrade()
			if err != nil {
				log.Print("actualizare program: ", err)
			} else if v != "" {
				log.Print("trec la versiunea ", v)
				log.Print(restart())
			}
		}
	}()
	log.Printf("filtru DNS pornit pe %s, %d domenii blocate", listen, len(*d.block.Load()))
	b := make([]byte, 4096)
	for {
		n, from, err := uc.ReadFrom(b)
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if !local(from) {
			continue
		}
		select {
		case d.sem <- struct{}{}:
			q := append([]byte{}, b[:n]...)
			go func() {
				defer func() { <-d.sem }()
				if r := d.handle(q, "udp"); r != nil {
					uc.WriteTo(r, from)
				}
			}()
		default: // suprasolicitat: clientul va reîncerca
		}
	}
}
