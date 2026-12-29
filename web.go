package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

//go:embed ui/index.html
var indexHTML []byte

func (a *App) state() map[string]any {
	s := a.settings()
	a.mu.Lock()
	dets := make([]Detection, 0, len(a.dets))
	for _, d := range a.dets {
		dets = append(dets, d)
	}
	newVer, appStatus := a.newVer, a.appStatus
	a.mu.Unlock()
	sort.Slice(dets, func(i, j int) bool {
		if dets[i].Score != dets[j].Score {
			return dets[i].Score > dets[j].Score
		}
		return dets[i].Path < dets[j].Path
	})
	upd := ""
	if t := a.db.updated(); !t.IsZero() {
		upd = t.Format(time.RFC3339)
	}
	return map[string]any{
		"version": version, "os": runtime.GOOS, "warn": a.warn,
		"running": a.running.Load(), "files": a.files.Load(), "bytes": a.bytes.Load(), "skipped": a.skipped.Load(), "current": a.cur.Load(),
		"detections": dets, "quarantine": a.qlist(), "newVersion": newVer, "appStatus": appStatus,
		"sigs": a.db.count(), "updated": upd, "updStatus": a.db.getStatus(), "rules": len(a.eng.rules),
		"live": s.Live, "autoQ": s.AutoQ, "autoUpdate": s.AutoUpdate, "autostart": autostartOn(),
		"lastScan": s.LastScan, "lastFiles": s.LastFiles,
	}
}

func (a *App) command(cmd, arg string) error {
	switch cmd {
	case "scan":
		var roots []string
		apps, cache := false, true
		switch arg {
		case "quick":
			roots, apps = quickRoots(), true
		case "full":
			roots, apps, cache = fullRoots(), true, false
		case "apps":
			apps = true
		default:
			p, err := filepath.Abs(strings.Trim(strings.TrimSpace(arg), `"`))
			if err != nil {
				return err
			}
			if _, err := os.Stat(p); err != nil {
				return errors.New("nu găsesc: " + p)
			}
			roots, cache = []string{p}, false
		}
		if a.running.Load() {
			return errors.New("o scanare rulează deja")
		}
		go a.scan(roots, apps, cache)
	case "stop":
		a.stop.Store(true)
	case "update":
		go a.db.update()
		go func() {
			if a.running.Load() {
				return
			}
			if err := a.checkUpgrade(); err != nil {
				a.setNew("", err.Error())
			}
		}()
	case "apk":
		return a.prepareAPK()
	case "quarantine":
		return a.quarantine(arg)
	case "ignore":
		return a.ignore(arg)
	case "restore":
		return a.restore(arg)
	case "purge":
		return a.purge(arg)
	case "toggle":
		if arg == "autostart" {
			return setAutostart(!autostartOn())
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		switch arg {
		case "live":
			a.set.Live = !a.set.Live
		case "autoQ":
			a.set.AutoQ = !a.set.AutoQ
		case "autoUpdate":
			a.set.AutoUpdate = !a.set.AutoUpdate
		default:
			return errors.New("setare necunoscută")
		}
		return a.save()
	case "quit":
		go func() { time.Sleep(300 * time.Millisecond); a.saveCache(); os.Exit(0) }()
	default:
		return errors.New("comandă necunoscută")
	}
	return nil
}

func (a *App) handler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'")
		w.Write(indexHTML)
	})
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Scut-Token")), []byte(token)) != 1 {
				http.Error(w, "interzis", 403)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/state", auth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(a.state())
	}))
	mux.HandleFunc("POST /api/cmd", auth(func(w http.ResponseWriter, r *http.Request) {
		var c struct{ Cmd, Arg string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&c) != nil {
			http.Error(w, "cerere invalidă", 400)
			return
		}
		if err := a.command(c.Cmd, c.Arg); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		w.Write([]byte("ok"))
	}))
	// Verificarea Host blochează site-urile care ar încerca să ajungă la program prin DNS rebinding.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h, _, _ := net.SplitHostPort(r.Host); h != "127.0.0.1" {
			http.Error(w, "interzis", 403)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func runGUI(a *App, open bool) error {
	inst := filepath.Join(a.dir, "instanta.txt")
	again := os.Getenv("SCUT_REPORNIRE") != ""
	os.Unsetenv("SCUT_REPORNIRE")
	addr, token := "127.0.0.1:0", ""
	if b, err := os.ReadFile(inst); again && err == nil {
		// Repornire după actualizare: păstrăm adresa, ca pagina deschisă să meargă mai departe.
		if x, t, ok := strings.Cut(strings.TrimPrefix(string(b), "http://"), "/#"); ok && strings.HasPrefix(x, "127.0.0.1:") && len(t) == 48 {
			addr, token = x, t
		}
	} else if err == nil && alive(string(b)) {
		fmt.Println("URL\t" + string(b))
		if open {
			openBrowser(string(b))
		}
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	for i := 0; again && err != nil && i < 50; i++ {
		time.Sleep(200 * time.Millisecond)
		ln, err = net.Listen("tcp", addr)
	}
	if again && err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return err
	}
	if token == "" {
		var t [24]byte
		rand.Read(t[:])
		token = hex.EncodeToString(t[:])
	}
	url := fmt.Sprintf("http://%s/#%s", ln.Addr(), token)
	if err := writeAtomic(inst, []byte(url), 0o600); err != nil {
		return err
	}
	if os.Getenv("SCUT_PARINTE") != "" { // pornit de aplicația Android: ne oprim odată cu ea
		go func() { io.Copy(io.Discard, os.Stdin); os.Exit(0) }()
	}
	lowPriority()
	go a.db.autoUpdate(func() bool { return a.settings().AutoUpdate })
	go a.autoUpgrade()
	go a.live()
	fmt.Println("URL\t" + url)
	if open {
		openBrowser(url)
	}
	return (&http.Server{Handler: a.handler(token), ReadHeaderTimeout: 5 * time.Second}).Serve(ln)
}

func alive(url string) bool {
	base, token, ok := strings.Cut(url, "/#")
	if !ok || !strings.HasPrefix(base, "http://127.0.0.1:") {
		return false
	}
	r, _ := http.NewRequest("GET", base+"/api/state", nil)
	r.Header.Set("X-Scut-Token", token)
	resp, err := (&http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}).Do(r)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}
