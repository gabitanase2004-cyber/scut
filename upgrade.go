package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Doar versiunile semnate cu cheia privată pereche sunt acceptate, chiar dacă GitHub ar fi compromis.
var updateKey = "b8f72bca2205d0c453778bbe46e5779ea117a75cfc1e5a844b62b21bb0999e51"

const releases = "https://github.com/gabitanase2004-cyber/scut/releases/"

// asset este numele fișierului publicat pentru această variantă; îl stabilește build.sh.
var asset = ""

var exePath, _ = os.Executable() // citit la pornire, înainte ca fișierul să fie înlocuit
var download = fetch             // înlocuibil în teste

type manifest struct {
	Version string
	Files   map[string]struct {
		SHA256 string
		Size   int64
	}
}

func newer(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			var err error
			if p, err = strconv.Atoi(x[i]); err != nil || p < 0 {
				return false
			}
		}
		if i < len(y) {
			q, _ = strconv.Atoi(y[i])
		}
		if p != q {
			return p > q
		}
	}
	return false
}

// latest întoarce manifestul verificat, sau nil dacă nu există versiune mai nouă.
func latest() (*manifest, error) {
	if asset == "" {
		return nil, nil // compilat manual
	}
	b, err := download(releases+"latest/download/versiune.json", 1<<20)
	if err != nil {
		return nil, err
	}
	sig, err := download(releases+"latest/download/versiune.json.sig", 1<<10)
	if err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(updateKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, b, sig) {
		return nil, errors.New("semnătura versiunii noi nu este validă, o refuz")
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if !newer(m.Version, version) {
		return nil, nil
	}
	if _, ok := m.Files[asset]; !ok {
		return nil, errors.New("versiunea nouă nu are fișierul " + asset)
	}
	return &m, nil
}

func (m *manifest) get() ([]byte, error) {
	f := m.Files[asset]
	if f.Size <= 0 || f.Size > 100<<20 {
		return nil, errors.New("mărime greșită în manifest")
	}
	b, err := download(releases+"download/v"+m.Version+"/"+asset, f.Size)
	if err != nil {
		return nil, err
	}
	if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != f.SHA256 {
		return nil, errors.New("fișierul descărcat nu corespunde semnăturii, îl refuz")
	}
	return b, nil
}

// replaceExe pune versiunea nouă în locul celei vechi. Dacă nu pornește, nimic nu se schimbă.
func replaceExe(b []byte, want string) error {
	exe, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		return err
	}
	next, old := filepath.Join(filepath.Dir(exe), "nou-"+filepath.Base(exe)), exe+".old"
	if err := os.WriteFile(next, b, 0o755); err != nil {
		os.Remove(next)
		return err
	}
	c := exec.Command(next, "versiune")
	hideWindow(c)
	out, err := c.Output()
	if err != nil || string(bytes.TrimSpace(out)) != want {
		os.Remove(next)
		return fmt.Errorf("versiunea nouă nu pornește pe acest sistem, o păstrez pe cea veche (%v)", err)
	}
	os.Remove(old)
	// Windows nu lasă suprascrierea unui program pornit, dar permite redenumirea lui.
	if err := os.Rename(exe, old); err != nil {
		os.Remove(next)
		return err
	}
	if err := os.Rename(next, exe); err != nil {
		os.Rename(old, exe)
		os.Remove(next)
		return err
	}
	os.Remove(old) // pe Windows se șterge la următoarea pornire
	return nil
}

// upgrade instalează versiunea nouă, dacă există, și întoarce numărul ei.
func upgrade() (string, error) {
	m, err := latest()
	if m == nil || err != nil {
		return "", err
	}
	b, err := m.get()
	if err != nil {
		return "", err
	}
	return m.Version, replaceExe(b, m.Version)
}

func (a *App) apkPath() string { return filepath.Join(a.dir, "actualizare.apk") }

// prepareAPK descarcă și verifică APK-ul; instalarea o confirmă utilizatorul în Android.
func (a *App) prepareAPK() error {
	m, err := latest()
	if err != nil {
		return err
	}
	if m == nil {
		return errors.New("ai deja ultima versiune")
	}
	b, err := m.get()
	if err != nil {
		return err
	}
	return writeAtomic(a.apkPath(), b, 0o600)
}

func (a *App) setNew(v, status string) {
	a.mu.Lock()
	a.newVer, a.appStatus = v, status
	a.mu.Unlock()
}

// autoUpgrade verifică la 12 ore. PC: instalează și repornește. Android: doar anunță.
func (a *App) autoUpgrade() {
	os.Remove(exePath + ".old")
	wait := time.Minute
	for {
		time.Sleep(wait)
		wait = time.Minute
		if !a.settings().AutoUpdate || a.running.Load() {
			continue
		}
		wait = 12 * time.Hour
		if err := a.checkUpgrade(); err != nil {
			a.setNew("", err.Error())
			wait = time.Hour
		}
	}
}

func (a *App) checkUpgrade() error {
	if strings.HasSuffix(asset, ".apk") {
		m, err := latest()
		if err != nil {
			return err
		}
		if m == nil {
			a.setNew("", "")
			os.Remove(a.apkPath())
			return nil
		}
		a.mu.Lock()
		known := a.newVer == m.Version
		a.mu.Unlock()
		a.setNew(m.Version, "")
		if !known {
			fmt.Println("VERSIUNE\t" + m.Version)
		}
		return nil
	}
	v, err := upgrade()
	if err != nil {
		return err
	}
	a.setNew("", "")
	if v != "" {
		for a.running.Load() {
			time.Sleep(time.Second)
		}
		a.saveCache()
		return restart()
	}
	return nil
}
