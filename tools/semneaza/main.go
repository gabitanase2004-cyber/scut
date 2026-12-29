// semneaza: creează cheia de actualizare și semnează manifestul unei versiuni.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "Eroare:", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "cheie" {
		pub, priv, err := ed25519.GenerateKey(nil)
		must(err)
		f, err := os.OpenFile(os.Args[2], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		must(err)
		_, err = f.WriteString(hex.EncodeToString(priv.Seed()))
		must(err)
		must(f.Close())
		fmt.Println(hex.EncodeToString(pub))
		return
	}
	if len(os.Args) < 5 {
		must(fmt.Errorf("folosire: semneaza cheie FIȘIER | semneaza CHEIE VERSIUNE IEȘIRE FIȘIERE..."))
	}
	k, err := os.ReadFile(os.Args[1])
	must(err)
	seed, err := hex.DecodeString(string(k))
	must(err)
	type file struct {
		SHA256 string `json:"sha256"`
		Size   int    `json:"size"`
	}
	m := struct {
		Version string          `json:"version"`
		Files   map[string]file `json:"files"`
	}{os.Args[2], map[string]file{}}
	for _, p := range os.Args[4:] {
		b, err := os.ReadFile(p)
		must(err)
		s := sha256.Sum256(b)
		m.Files[filepath.Base(p)] = file{hex.EncodeToString(s[:]), len(b)}
	}
	b, err := json.MarshalIndent(m, "", " ")
	must(err)
	must(os.WriteFile(os.Args[3], b, 0o644))
	must(os.WriteFile(os.Args[3]+".sig", ed25519.Sign(ed25519.NewKeyFromSeed(seed), b), 0o644))
}
