package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Surse publice. Lista de hash-uri este sub licență MIT și agregă, printre altele,
// MalwareBazaar și URLhaus (abuse.ch).
const (
	feedBase  = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/"
	hostsFeed = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
)

// hashSet: înregistrări de lungime fixă, sortate, căutate binar.
type hashSet struct {
	size int
	data []byte
}

func (h *hashSet) count() int { return len(h.data) / h.size }
func (h *hashSet) has(k []byte) bool {
	n := h.count()
	i := sort.Search(n, func(i int) bool { return bytes.Compare(h.data[i*h.size:(i+1)*h.size], k) >= 0 })
	return i < n && bytes.Equal(h.data[i*h.size:(i+1)*h.size], k)
}

func buildSet(size int, blobs ...[]byte) *hashSet {
	var recs [][]byte
	for _, b := range blobs {
		for i := 0; i+size <= len(b); i += size {
			recs = append(recs, b[i:i+size])
		}
	}
	slices.SortFunc(recs, bytes.Compare)
	recs = slices.CompactFunc(recs, bytes.Equal)
	out := make([]byte, 0, len(recs)*size)
	for _, r := range recs {
		out = append(out, r...)
	}
	return &hashSet{size, out}
}

type DB struct {
	mu     sync.RWMutex
	dir    string
	sha    *hashSet
	md5    *hashSet
	upd    sync.Mutex
	status string
}

func openDB(dir string) *DB {
	d := &DB{dir: dir}
	d.reload()
	return d
}

func (d *DB) reload() {
	rd := func(n string) []byte { b, _ := os.ReadFile(filepath.Join(d.dir, n)); return b }
	s := buildSet(32, rd("feed.sha256"), rd("user.sha256"))
	m := buildSet(16, rd("feed.md5"), rd("user.md5"))
	d.mu.Lock()
	d.sha, d.md5 = s, m
	d.mu.Unlock()
}

func (d *DB) match(sha, md []byte) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.sha.has(sha) || d.md5.has(md)
}
func (d *DB) count() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.sha.count() + d.md5.count()
}
func (d *DB) updated() time.Time {
	st, err := os.Stat(filepath.Join(d.dir, "feed.sha256"))
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}
func (d *DB) setStatus(s string) { d.mu.Lock(); d.status = s; d.mu.Unlock() }
func (d *DB) getStatus() string  { d.mu.RLock(); defer d.mu.RUnlock(); return d.status }

// Hash-ul fișierului gol apare uneori din greșeală în liste publice.
var emptyHashes = map[string]bool{
	"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": true,
	"d41d8cd98f00b204e9800998ecf8427e":                                 true,
}

// parseHashes citește liste simple, CSV și fișiere ClamAV .hdb/.hsb: ia primul câmp valid din linie.
func parseHashes(r io.Reader) (sha, md []byte, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		for _, f := range strings.FieldsFunc(line, func(c rune) bool { return strings.ContainsRune(",:;\" \t", c) }) {
			if len(f) != 64 && len(f) != 32 {
				continue
			}
			f = strings.ToLower(f)
			b, e := hex.DecodeString(f)
			if e != nil || emptyHashes[f] {
				continue
			}
			if len(b) == 32 {
				sha = append(sha, b...)
			} else {
				md = append(md, b...)
			}
			break
		}
	}
	return sha, md, sc.Err()
}

func httpClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	if runtime.GOOS == "android" {
		// Go pur nu poate citi serverele DNS din Android; folosim Quad9, cu rezervă Cloudflare.
		var n int
		var mu sync.Mutex
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			mu.Lock()
			s := []string{"9.9.9.9:53", "1.1.1.1:53"}[n%2]
			n++
			mu.Unlock()
			return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, s)
		}}
		t.DialContext = (&net.Dialer{Timeout: 20 * time.Second, Resolver: res}).DialContext
	}
	return &http.Client{Timeout: 5 * time.Minute, Transport: t, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("redirecționare refuzată")
		}
		return nil
	}}
}

var errNotFound = errors.New("404")

func fetch(url string, max int64) ([]byte, error) {
	resp, err := httpClient().Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, errNotFound
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("serverul a răspuns %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err == nil && int64(len(b)) > max {
		err = errors.New("fișier neașteptat de mare")
	}
	return b, err
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Chmod(tmp, mode)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// update descarcă semnăturile. Baza veche rămâne neatinsă dacă ceva nu e în regulă.
func (d *DB) update() (err error) {
	if !d.upd.TryLock() {
		return errors.New("actualizarea rulează deja")
	}
	defer d.upd.Unlock()
	d.setStatus("Se descarcă semnăturile…")
	defer func() {
		if err != nil {
			d.setStatus("Actualizare eșuată: " + err.Error())
		} else {
			d.setStatus("")
		}
	}()
	var sha, md []byte
	for _, s := range []string{"aa", "ab", "ac", "ad", "ae", "af", "ag", "ah"} {
		b, e := fetch(feedBase+"full-hash-sha256-"+s+".txt", 40<<20)
		if errors.Is(e, errNotFound) && s != "aa" {
			break
		}
		if e != nil {
			return e
		}
		x, _, e := parseHashes(bytes.NewReader(b))
		if e != nil {
			return e
		}
		sha = append(sha, x...)
	}
	if b, e := fetch(feedBase+"full-hash-md5-aa.txt", 40<<20); e == nil {
		_, md, _ = parseHashes(bytes.NewReader(b))
	}
	old, _ := os.Stat(filepath.Join(d.dir, "feed.sha256"))
	n := len(sha) / 32
	if n < 1000 || (old != nil && int64(len(sha)) < old.Size()/4) {
		return fmt.Errorf("lista primită pare incompletă (%d semnături), păstrez baza veche", n)
	}
	if len(md) > 0 {
		if err = writeAtomic(filepath.Join(d.dir, "feed.md5"), buildSet(16, md).data, 0o600); err != nil {
			return err
		}
	}
	if err = writeAtomic(filepath.Join(d.dir, "feed.sha256"), buildSet(32, sha).data, 0o600); err != nil {
		return err
	}
	d.reload()
	return nil
}

// importFile adaugă semnături proprii (listă text, CSV, .hdb, .hsb).
func (d *DB) importFile(p string) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sha, md, err := parseHashes(f)
	if err != nil {
		return 0, err
	}
	for _, x := range []struct {
		n string
		s int
		b []byte
	}{{"user.sha256", 32, sha}, {"user.md5", 16, md}} {
		if len(x.b) == 0 {
			continue
		}
		p := filepath.Join(d.dir, x.n)
		old, _ := os.ReadFile(p)
		if err := writeAtomic(p, buildSet(x.s, old, x.b).data, 0o600); err != nil {
			return 0, err
		}
	}
	d.reload()
	return len(sha)/32 + len(md)/16, nil
}

func updateEvery() time.Duration {
	if runtime.GOOS == "android" {
		return 24 * time.Hour
	}
	return 6 * time.Hour
}

// autoUpdate verifică des, dar descarcă doar când baza e veche. După eroare reîncearcă tot mai rar.
func (d *DB) autoUpdate(enabled func() bool) {
	wait := time.Minute
	for {
		if enabled() && time.Since(d.updated()) > updateEvery() {
			if d.update() != nil {
				time.Sleep(wait)
				wait = min(wait*2, time.Hour)
				continue
			}
			wait = time.Minute
		}
		time.Sleep(time.Minute)
	}
}
