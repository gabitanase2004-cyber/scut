package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Detection struct {
	ID   string    `json:"id"`
	Path string    `json:"path"`
	Pkg  string    `json:"pkg,omitempty"` // aplicație Android instalată
	Time time.Time `json:"time"`
	Result
}

type Settings struct {
	Live       bool     `json:"live"`
	AutoQ      bool     `json:"autoQ"`
	AutoUpdate bool     `json:"autoUpdate"`
	Allow      []string `json:"allow"`
	LastScan   string   `json:"lastScan"`
	LastFiles  int64    `json:"lastFiles"`
}

type App struct {
	dir               string
	db                *DB
	eng               *Engine
	warn              string
	mu                sync.Mutex
	set               Settings
	dets              map[string]Detection
	allow             map[string]bool
	cache             map[uint64][48]byte
	notify            func(Detection)
	newVer, appStatus string
	running           atomic.Bool
	stop              atomic.Bool
	files             atomic.Int64
	bytes             atomic.Int64
	skipped           atomic.Int64
	cur               atomic.Value
}

func dataDir() string {
	if d := os.Getenv("SCUT_DATA"); d != "" {
		return d
	}
	d, err := os.UserConfigDir()
	if err != nil {
		d = "/tmp"
	}
	return filepath.Join(d, "Scut")
}

func newApp(dir string) (*App, error) {
	if err := os.MkdirAll(filepath.Join(dir, "carantina"), 0o700); err != nil {
		return nil, err
	}
	a := &App{dir: dir, dets: map[string]Detection{}, allow: map[string]bool{}, cache: map[uint64][48]byte{}, notify: func(Detection) {}}
	a.cur.Store("")
	a.set = Settings{Live: true, AutoQ: true, AutoUpdate: true}
	if b, err := os.ReadFile(filepath.Join(dir, "setari.json")); err == nil {
		if json.Unmarshal(b, &a.set) != nil {
			a.warn = "Fișierul de setări era stricat; folosesc setările implicite."
		}
	}
	for _, s := range a.set.Allow {
		a.allow[s] = true
	}
	a.db = openDB(dir)
	rs, err := loadRules(dir)
	if err != nil {
		a.warn = err.Error()
	}
	a.eng = &Engine{db: a.db, rules: rs, cap: 8 << 20, allowed: a.isAllowed}
	a.loadCache()
	return a, nil
}

func (a *App) isAllowed(s string) bool { a.mu.Lock(); defer a.mu.Unlock(); return a.allow[s] }

func (a *App) save() error { // apelat cu mu ținut
	b, _ := json.MarshalIndent(a.set, "", " ")
	return writeAtomic(filepath.Join(a.dir, "setari.json"), b, 0o600)
}

func (a *App) settings() Settings { a.mu.Lock(); defer a.mu.Unlock(); return a.set }

// ---- memorie de fișiere deja verificate: la schimbarea semnăturilor comparăm doar amprenta ----

func cacheKey(p string, st fs.FileInfo) uint64 {
	h := fnv.New64a()
	fmt.Fprintf(h, "%s|%d|%d", p, st.Size(), st.ModTime().UnixNano())
	return h.Sum64()
}

const maxCache = 150000

func (a *App) loadCache() {
	b, _ := os.ReadFile(filepath.Join(a.dir, "verificate.bin"))
	if len(b) < 32 {
		return
	}
	if sig := a.engineSig(); !bytes.Equal(sig[:], b[:32]) {
		return
	}
	for b = b[32:]; len(b) >= 56; b = b[56:] {
		a.cache[binary.LittleEndian.Uint64(b)] = [48]byte(b[8:56])
	}
}

// engineSig schimbă memoria de fișiere când se schimbă regulile sau versiunea.
func (a *App) engineSig() [32]byte {
	b, _ := json.Marshal(a.eng.rules)
	return sha256.Sum256(append(b, version...))
}

func (a *App) saveCache() {
	a.mu.Lock()
	sig := a.engineSig()
	out := make([]byte, 32, 32+56*len(a.cache))
	copy(out, sig[:])
	for k, v := range a.cache {
		out = binary.LittleEndian.AppendUint64(out, k)
		out = append(out, v[:]...)
	}
	a.mu.Unlock()
	writeAtomic(filepath.Join(a.dir, "verificate.bin"), out, 0o600)
}

// ---- scanare ----

func (a *App) check(p, pkg string, hashOnly, useCache bool) *Detection {
	a.cur.Store(p)
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		if err != nil {
			a.skipped.Add(1)
		}
		return nil
	}
	key := cacheKey(p, st)
	if useCache {
		a.mu.Lock()
		h, ok := a.cache[key]
		a.mu.Unlock()
		if ok && !a.db.match(h[:32], h[32:]) {
			a.files.Add(1)
			return nil
		}
	}
	res, err := a.eng.scanFile(p, hashOnly)
	if err != nil {
		a.skipped.Add(1)
		return nil
	}
	a.files.Add(1)
	a.bytes.Add(st.Size())
	if res.Level == Clean {
		if s, e := hex.DecodeString(res.SHA256); e == nil && len(s) == 32 && len(res.md5) == 16 && !res.Limited && !hashOnly {
			a.mu.Lock()
			if len(a.cache) < maxCache {
				a.cache[key] = [48]byte(append(s, res.md5...))
			}
			a.mu.Unlock()
		}
		return nil
	}
	id := sha256.Sum256([]byte(p + res.SHA256))
	d := Detection{ID: hex.EncodeToString(id[:8]), Path: p, Pkg: pkg, Time: time.Now(), Result: res}
	a.mu.Lock()
	_, known := a.dets[d.ID]
	a.dets[d.ID] = d
	a.mu.Unlock()
	if !known {
		return &d
	}
	return nil
}

func (a *App) skipDir(p string) bool {
	if p == a.dir {
		return true
	}
	switch p {
	case "/proc", "/sys", "/dev", "/run":
		return true
	}
	return false
}

func (a *App) scan(roots []string, apps, useCache bool) error {
	if !a.running.CompareAndSwap(false, true) {
		return errors.New("o scanare rulează deja")
	}
	a.stop.Store(false)
	a.files.Store(0)
	a.bytes.Store(0)
	a.skipped.Store(0)
	a.mu.Lock()
	for id, d := range a.dets { // uită detecțiile ale căror fișiere au dispărut
		if _, err := os.Lstat(d.Path); err != nil {
			delete(a.dets, id)
		}
	}
	a.mu.Unlock()
	defer func() {
		a.cur.Store("")
		if !a.stop.Load() {
			a.mu.Lock()
			a.set.LastScan, a.set.LastFiles = time.Now().Format(time.RFC3339), a.files.Load()
			a.save()
			a.mu.Unlock()
		}
		a.saveCache()
		a.running.Store(false)
		debug.FreeOSMemory()
	}()
	type job struct {
		p, pkg string
		hash   bool
	}
	ch := make(chan job, 64)
	var wg sync.WaitGroup
	for range max(1, min(2, runtime.NumCPU()/2)) { // cel mult două fișiere simultan
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				if !a.stop.Load() {
					a.check(j.p, j.pkg, j.hash, useCache)
				}
			}
		}()
	}
	if apps {
		for _, x := range a.androidApps() {
			ch <- job{x.apk, x.pkg, x.trusted}
		}
	}
	for _, r := range roots {
		if x, err := filepath.EvalSymlinks(r); err == nil {
			r = x
		}
		filepath.WalkDir(r, func(p string, d fs.DirEntry, err error) error {
			if a.stop.Load() {
				return filepath.SkipAll
			}
			if err != nil {
				a.skipped.Add(1)
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if a.skipDir(p) {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				ch <- job{p: p}
			}
			return nil
		})
	}
	close(ch)
	wg.Wait()
	return nil
}

type androidApp struct {
	pkg, apk string
	trusted  bool
}

// androidApps citește lista scrisă de partea Java: pachet, cale APK, sursă de încredere (1/0).
func (a *App) androidApps() (out []androidApp) {
	b, _ := os.ReadFile(filepath.Join(a.dir, "aplicatii.txt"))
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, "\t"); len(f) == 3 {
			out = append(out, androidApp{f[0], f[1], f[2] == "1"})
		}
	}
	return
}

// existing păstrează folderele care există și urmează legăturile (pe Android /sdcard este una).
func existing(ps ...string) (out []string) {
	for _, p := range ps {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		}
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			out = append(out, p)
		}
	}
	return
}

func home(p ...string) string {
	h, _ := os.UserHomeDir()
	return filepath.Join(append([]string{h}, p...)...)
}

func watchRoots() []string {
	switch runtime.GOOS {
	case "android":
		return existing("/storage/emulated/0/Download", "/storage/emulated/0/Documents", "/storage/emulated/0/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents")
	case "windows":
		return existing(home("Downloads"), home("Desktop"), home("OneDrive", "Desktop"),
			filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs\Startup`),
			filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\Startup`))
	}
	return existing(home("Downloads"), home("Desktop"))
}

func quickRoots() []string {
	r := watchRoots()
	switch runtime.GOOS {
	case "windows":
		r = append(r, existing(home("Documents"), os.TempDir(), os.Getenv("APPDATA"))...)
	case "linux":
		r = append(r, existing("/tmp", home(".config", "autostart"))...)
	}
	return r
}

func fullRoots() []string {
	switch runtime.GOOS {
	case "android":
		return existing("/storage/emulated/0")
	case "windows":
		var r []string
		for c := 'C'; c <= 'Z'; c++ {
			r = append(r, existing(string(c)+`:\`)...)
		}
		return r
	}
	return []string{"/"}
}

// ---- protecție live: verificare ușoară a folderelor unde ajung fișierele noi ----

type stamp struct {
	size, mod int64
	done      bool
}

func (a *App) live() {
	seen := map[string]stamp{}
	first := true
	every := 5 * time.Second
	if runtime.GOOS == "android" {
		every = 20 * time.Second
	}
	for ; ; time.Sleep(every) {
		if !a.settings().Live {
			seen, first = map[string]stamp{}, true
			continue
		}
		a.liveOnce(seen, first)
		first = false
	}
}

func (a *App) liveOnce(seen map[string]stamp, first bool) {
	now := map[string]bool{}
	visit := func(p, pkg string, trusted bool, st fs.FileInfo) {
		now[p] = true
		s := stamp{size: st.Size(), mod: st.ModTime().UnixNano()}
		old, ok := seen[p]
		if first {
			s.done = true
		} else if ok && old.size == s.size && old.mod == s.mod {
			if old.done {
				return
			}
			s.done = true // neschimbat între două verificări: descărcarea s-a terminat
			if d := a.check(p, pkg, trusted, true); d != nil {
				a.onLive(*d)
			}
		}
		seen[p] = s
	}
	for _, r := range watchRoots() {
		n := 0
		filepath.WalkDir(r, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if n++; n > 20000 {
				return filepath.SkipAll
			}
			if d.IsDir() {
				if p != r && strings.Count(p[len(r):], string(filepath.Separator)) > 3 {
					return filepath.SkipDir
				}
				return nil
			}
			switch strings.ToLower(filepath.Ext(p)) {
			case ".crdownload", ".part", ".tmp", ".download", ".partial":
				return nil
			}
			if st, e := d.Info(); e == nil && st.Mode().IsRegular() {
				visit(p, "", false, st)
			}
			return nil
		})
	}
	for _, x := range a.androidApps() {
		if st, err := os.Stat(x.apk); err == nil {
			visit(x.apk, x.pkg, x.trusted, st)
		}
	}
	for p := range seen {
		if !now[p] {
			delete(seen, p)
		}
	}
}

func (a *App) onLive(d Detection) {
	// Mutăm automat doar malware confirmat prin semnătură, niciodată simple suspiciuni.
	if d.Level == Confirmed && d.Pkg == "" && a.settings().AutoQ {
		if a.quarantine(d.ID) == nil {
			d.Reasons = append([]string{"Mutat automat în carantină"}, d.Reasons...)
		}
	}
	a.notify(d)
}

// ---- carantină ----

type QItem struct {
	ID     string    `json:"id"`
	Path   string    `json:"path"`
	Name   string    `json:"name"`
	SHA256 string    `json:"sha256"`
	Mode   uint32    `json:"mode"`
	Mod    time.Time `json:"mod"`
	Time   time.Time `json:"time"`
}

func (a *App) qpath(id, ext string) string { return filepath.Join(a.dir, "carantina", id+ext) }

func protected(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	pre := []string{"/system/", "/vendor/", "/apex/", "/product/", "/data/app/", "/usr/", "/bin/", "/sbin/", "/lib", "/etc/", "/boot/"}
	if runtime.GOOS == "windows" {
		pre = []string{strings.ToLower(filepath.ToSlash(os.Getenv("SystemRoot"))) + "/", "c:/windows/"}
	}
	for _, x := range pre {
		if strings.HasPrefix(l, x) {
			return true
		}
	}
	return false
}

func xorCopy(w io.Writer, r io.Reader) error {
	b := make([]byte, 64<<10)
	for {
		n, err := r.Read(b)
		for i := range b[:n] {
			b[i] ^= 0xA5
		}
		if _, e := w.Write(b[:n]); e != nil {
			return e
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (a *App) quarantine(id string) error {
	a.mu.Lock()
	d, ok := a.dets[id]
	a.mu.Unlock()
	if !ok {
		return errors.New("detecția nu mai există")
	}
	if d.Pkg != "" {
		return errors.New("aplicațiile instalate se dezinstalează, nu se mută în carantină")
	}
	if protected(d.Path) {
		return errors.New("fișier de sistem: nu îl mut automat, ca să nu stric sistemul")
	}
	st, err := os.Lstat(d.Path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("nu este fișier obișnuit")
	}
	in, err := os.Open(d.Path)
	if err != nil {
		return err
	}
	defer in.Close()
	var rnd [8]byte
	rand.Read(rnd[:])
	q := QItem{ID: hex.EncodeToString(rnd[:]), Path: d.Path, Name: d.Name, SHA256: d.SHA256, Mode: uint32(st.Mode().Perm()), Mod: st.ModTime(), Time: time.Now()}
	dst := a.qpath(q.ID, ".q")
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	err = xorCopy(out, io.TeeReader(in, h))
	if err == nil {
		err = out.Sync()
	}
	if e := out.Close(); err == nil {
		err = e
	}
	if err == nil && d.SHA256 != "" && hex.EncodeToString(h.Sum(nil)) != d.SHA256 {
		err = errors.New("fișierul s-a schimbat de la scanare; scanează din nou")
	}
	if err == nil {
		q.SHA256 = hex.EncodeToString(h.Sum(nil))
		b, _ := json.Marshal(q)
		err = writeAtomic(a.qpath(q.ID, ".json"), b, 0o600)
	}
	in.Close()
	if err == nil {
		err = os.Remove(d.Path)
	}
	if err != nil {
		os.Remove(dst)
		os.Remove(a.qpath(q.ID, ".json"))
		return err
	}
	a.mu.Lock()
	delete(a.dets, id)
	a.mu.Unlock()
	return nil
}

func (a *App) qlist() []QItem {
	out := []QItem{}
	m, _ := filepath.Glob(filepath.Join(a.dir, "carantina", "*.json"))
	for _, p := range m {
		var q QItem
		if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &q) == nil && q.ID+".json" == filepath.Base(p) {
			out = append(out, q)
		}
	}
	return out
}

func (a *App) qget(id string) (QItem, error) {
	for _, q := range a.qlist() {
		if q.ID == id {
			return q, nil
		}
	}
	return QItem{}, errors.New("nu există în carantină")
}

func (a *App) restore(id string) error {
	q, err := a.qget(id)
	if err != nil {
		return err
	}
	in, err := os.Open(a.qpath(id, ".q"))
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(q.Path), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(q.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(q.Mode)|0o600)
	if err != nil {
		return err // nu suprascriem un fișier existent
	}
	h := sha256.New()
	err = xorCopy(out, in)
	if e := out.Close(); err == nil {
		err = e
	}
	if err == nil {
		var f *os.File
		if f, err = os.Open(q.Path); err == nil {
			_, err = io.Copy(h, f)
			f.Close()
		}
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != q.SHA256 {
		err = errors.New("copia din carantină este deteriorată")
	}
	if err != nil {
		os.Remove(q.Path)
		return err
	}
	if err := a.allowHash(q.SHA256); err != nil { // altfel protecția live l-ar muta imediat la loc
		os.Remove(q.Path)
		return err
	}
	os.Chtimes(q.Path, q.Mod, q.Mod)
	in.Close()
	return a.purge(id)
}

func (a *App) purge(id string) error {
	if _, err := a.qget(id); err != nil {
		return err
	}
	if err := os.Remove(a.qpath(id, ".q")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Remove(a.qpath(id, ".json"))
}

func (a *App) allowHash(s string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s != "" && !a.allow[s] {
		a.allow[s] = true
		a.set.Allow = append(a.set.Allow, s)
		return a.save()
	}
	return nil
}

func (a *App) ignore(id string) error {
	a.mu.Lock()
	d, ok := a.dets[id]
	delete(a.dets, id)
	a.mu.Unlock()
	if !ok {
		return errors.New("detecția nu mai există")
	}
	if d.SHA256 == "" {
		return errors.New("fișier prea mare pentru a fi ținut minte")
	}
	return a.allowHash(d.SHA256)
}
