package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUpgrade(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	k, d, e, s := updateKey, download, exePath, asset
	defer func() { updateKey, download, exePath, asset = k, d, e, s }()
	updateKey, asset = hex.EncodeToString(pub), "scut-test"
	exePath = filepath.Join(t.TempDir(), "scut")
	run := func(ver, prog string, breakSig, breakBody bool) (string, error) {
		os.WriteFile(exePath, []byte("vechi"), 0o755)
		h := sha256.Sum256([]byte(prog))
		m := []byte(fmt.Sprintf(`{"version":%q,"files":{"scut-test":{"sha256":%q,"size":%d}}}`, ver, hex.EncodeToString(h[:]), len(prog)))
		sig := ed25519.Sign(priv, m)
		if breakSig {
			m = append(m, ' ')
		}
		download = func(u string, _ int64) ([]byte, error) {
			switch {
			case strings.HasSuffix(u, ".sig"):
				return sig, nil
			case strings.HasSuffix(u, ".json"):
				return m, nil
			case breakBody:
				return []byte("rau"), nil
			}
			return []byte(prog), nil
		}
		v, err := upgrade()
		b, _ := os.ReadFile(exePath)
		return v + "|" + map[bool]string{true: "vechi", false: "nou"}[string(b) == "vechi"], err
	}
	good := "#!/bin/sh\necho 99.0\n"
	for _, c := range []struct {
		ver, prog string
		sig, body bool
		want      string
		err       bool
	}{
		{"99.0", good, false, false, "99.0|nou", false},
		{"99.0", good, true, false, "|vechi", true},
		{"99.0", good, false, true, "|vechi", true},
		{"99.0", "#!/bin/sh\nexit 1\n", false, false, "99.0|vechi", true},
		{"0.9", good, false, false, "|vechi", false},
		{version, good, false, false, "|vechi", false},
	} {
		if got, err := run(c.ver, c.prog, c.sig, c.body); got != c.want || (err != nil) != c.err {
			t.Errorf("%+v: %s %v", c, got, err)
		}
	}
	if l, _ := os.ReadDir(filepath.Dir(exePath)); len(l) != 1 {
		t.Error("au rămas fișiere temporare", l)
	}
	if !newer("1.10", "1.9") || newer("1.x", "1.0") || newer("1.1", "1.1.0") {
		t.Error("comparare versiuni")
	}
}
