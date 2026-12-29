package main

import (
	"net"
	"testing"
)

func TestDNSForward(t *testing.T) {
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		b := make([]byte, 512)
		n, from, err := up.ReadFrom(b)
		if err != nil {
			return
		}
		fake := append([]byte{9, 9, 0x81, 0x80}, b[4:n]...) // răspuns fals, ID greșit
		up.WriteTo(fake, from)
		r := reply(b[:n], n, 1, 0, true)
		copy(r[len(r)-4:], []byte{1, 2, 3, 4})
		up.WriteTo(r, from)
	}()
	d := &DNS{up: up.LocalAddr().String()}
	m := map[string]struct{}{}
	d.block.Store(&m)
	q := append([]byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, "\x03bun\x03com\x00\x00\x01\x00\x01"...)
	r := d.handle(q, "udp")
	if len(r) < 4 || string(r[len(r)-4:]) != "\x01\x02\x03\x04" {
		t.Fatal(r)
	}
}
