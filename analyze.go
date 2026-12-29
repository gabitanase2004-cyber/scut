package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"debug/pe"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// Regulile sunt comprimate în program ca să nu fie confundate cu malware de alte antivirusuri.
//
//go:embed rules/rules.json.gz
var rulesGz []byte

type Rule struct {
	ID, Desc string
	Score    int
	Min      int
	Types    []string
	Strings  []string
}

func parseRules(b []byte) ([]Rule, error) {
	var rs []Rule
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, err
	}
	for i := range rs {
		if rs[i].ID == "" || len(rs[i].Strings) == 0 {
			return nil, errors.New("regulă fără id sau strings")
		}
		rs[i].Min = max(rs[i].Min, 1)
		for j, s := range rs[i].Strings {
			if len(s) < 3 {
				return nil, errors.New("text prea scurt în regula " + rs[i].ID)
			}
			rs[i].Strings[j] = strings.ToLower(s)
		}
	}
	return rs, nil
}

func loadRules(dir string) ([]Rule, error) {
	zr, err := gzip.NewReader(bytes.NewReader(rulesGz))
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	rs, err := parseRules(b)
	if err != nil {
		return nil, err
	}
	if b, e := os.ReadFile(filepath.Join(dir, "reguli.json")); e == nil {
		mine, e := parseRules(b)
		if e != nil {
			return rs, errors.New("reguli.json: " + e.Error())
		}
		rs = append(rs, mine...)
	}
	return rs, nil
}

const (
	Clean = iota
	Suspicious
	Confirmed // doar potrivire exactă de semnătură
)

type Result struct {
	Level   int      `json:"level"`
	Score   int      `json:"score"`
	Name    string   `json:"name"`
	Reasons []string `json:"reasons"`
	SHA256  string   `json:"sha256"`
	Limited bool     `json:"limited"` // ceva nu a putut fi verificat complet
	md5     []byte
}

func (r *Result) add(name, why string, score int) {
	for _, x := range r.Reasons {
		if x == why {
			return
		}
	}
	r.Score += score
	r.Reasons = append(r.Reasons, why)
	if r.Name == "" && score >= 40 {
		r.Name = name
	}
}

type Engine struct {
	db      *DB
	rules   []Rule
	cap     int64 // cât conținut ținem în memorie pentru analiză
	allowed func(sha string) bool
}

type budget struct {
	bytes   int64
	entries int
}

const (
	maxDepth    = 3
	maxHashSize = 4 << 30
)

func kind(name string, b []byte) string {
	ext := strings.ToLower(path.Ext(strings.ReplaceAll(name, "\\", "/")))
	has := func(s string) bool { return bytes.HasPrefix(b, []byte(s)) }
	switch {
	case has("MZ") && len(b) > 64:
		return "pe"
	case has("\x7fELF"):
		return "elf"
	case has("PK\x03\x04"), has("PK\x05\x06"):
		return "zip"
	case has("\x1f\x8b"):
		return "gz"
	case has("dex\n"):
		return "dex"
	case has("%PDF"):
		return "pdf"
	case has("L\x00\x00\x00\x01\x14\x02\x00"):
		return "lnk"
	case has("\xd0\xcf\x11\xe0"):
		return "ole"
	case len(b) > 262 && string(b[257:262]) == "ustar":
		return "tar"
	case has("#!"), has("<?php"), has("<script"):
		return "script"
	}
	switch ext {
	case ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".sh", ".php", ".py":
		return "script"
	}
	return ""
}

func isEICAR(b []byte) bool {
	if len(b) < 68 || len(b) > 128 || !bytes.HasPrefix(b, []byte("X5O!P%")) {
		return false
	}
	s := sha256.Sum256(b[:68])
	return hex.EncodeToString(s[:]) == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
}

func (e *Engine) scanFile(p string, hashOnly bool) (res Result, err error) {
	st, err := os.Lstat(p)
	if err != nil {
		return
	}
	if !st.Mode().IsRegular() {
		return res, errors.New("nu este fișier obișnuit")
	}
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	// Un parser păcălit de un fișier corupt nu trebuie să oprească scanarea.
	defer func() {
		if recover() != nil {
			res.Limited = true
		}
	}()
	h, m := sha256.New(), md5.New()
	w := io.MultiWriter(h, m)
	head, err := io.ReadAll(io.LimitReader(io.TeeReader(f, w), e.cap))
	if err != nil {
		return
	}
	if st.Size() <= maxHashSize {
		if _, err = io.Copy(w, f); err != nil {
			return
		}
		sum := h.Sum(nil)
		res.SHA256 = hex.EncodeToString(sum)
		if e.allowed != nil && e.allowed(res.SHA256) {
			return
		}
		res.md5 = m.Sum(nil)
		if e.db.match(sum, res.md5) {
			res.Level, res.Score, res.Name = Confirmed, 100, "Malware.Cunoscut"
			res.Reasons = []string{"Amprenta fișierului este în lista publică de malware"}
			return
		}
	} else {
		res.Limited = true
	}
	if hashOnly {
		return
	}
	bud := &budget{300 << 20, 20000}
	e.inspect(&res, filepath.Base(p), head, f, st.Size(), 0, bud)
	if res.Level != Confirmed && res.Score >= 50 {
		res.Level = Suspicious
		if res.Name == "" {
			res.Name = "Suspect.Euristic"
		}
	}
	return
}

func (e *Engine) inspect(res *Result, name string, b []byte, ra io.ReaderAt, size int64, depth int, bud *budget) {
	if isEICAR(b) {
		res.Level, res.Score, res.Name = Confirmed, 100, "Test.EICAR"
		res.Reasons = []string{"Fișierul standard de test pentru antivirus (inofensiv)"}
		return
	}
	k := kind(name, b)
	nameChecks(res, name, k)
	switch k {
	case "pe":
		peChecks(res, b, size)
	case "pdf":
		l := bytes.ToLower(b)
		if bytes.Contains(l, []byte("/launch")) && (bytes.Contains(l, []byte("cmd.exe")) || bytes.Contains(l, []byte("powershell"))) {
			res.add("Pdf.Lansare", "PDF care încearcă să pornească un program", 60)
		}
	case "zip":
		if zr, err := zip.NewReader(ra, size); err == nil {
			e.zipChecks(res, name, zr, depth, bud)
		} else {
			res.Limited = true
		}
	case "gz":
		if depth < maxDepth {
			if zr, err := gzip.NewReader(io.NewSectionReader(ra, 0, size)); err == nil {
				inner := strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".tgz")
				peek := make([]byte, 512)
				n, _ := io.ReadFull(zr, peek)
				full := io.MultiReader(bytes.NewReader(peek[:n]), zr)
				if kind("", peek[:n]) == "tar" {
					e.tarChecks(res, full, depth, bud)
				} else {
					e.member(res, inner, full, depth, bud)
				}
			}
		}
	case "tar":
		if depth < maxDepth {
			e.tarChecks(res, io.NewSectionReader(ra, 0, size), depth, bud)
		}
	}
	if res.Level != Confirmed {
		e.applyRules(res, k, b)
	}
}

// member citește un fișier dintr-o arhivă, cu limite împotriva „bombelor” de tip zip.
func (e *Engine) member(res *Result, name string, r io.Reader, depth int, bud *budget) {
	lim := min(e.cap, bud.bytes)
	if lim <= 0 {
		res.Limited = true
		return
	}
	h, m := sha256.New(), md5.New()
	tr := io.TeeReader(io.LimitReader(r, bud.bytes), io.MultiWriter(h, m))
	b, err := io.ReadAll(io.LimitReader(tr, lim))
	n := int64(len(b))
	if err == nil && n == lim { // restul nu îl ținem în memorie, dar îi calculăm amprenta
		var x int64
		x, err = io.Copy(io.Discard, tr)
		n += x
	}
	bud.bytes -= n
	if n == 0 {
		return
	}
	if err != nil || bud.bytes <= 0 {
		res.Limited = true
	} else if e.db.match(h.Sum(nil), m.Sum(nil)) {
		res.Level, res.Score, res.Name = Confirmed, 100, "Malware.Cunoscut"
		res.Reasons = []string{"Conține malware cunoscut: " + name}
		return
	}
	e.inspect(res, name, b, bytes.NewReader(b), int64(len(b)), depth+1, bud)
}

func (e *Engine) tarChecks(res *Result, r io.Reader, depth int, bud *budget) {
	// Limităm și octeții săriți, nu doar cei analizați.
	tr := tar.NewReader(io.LimitReader(r, 1<<30))
	for bud.entries > 0 && res.Level != Confirmed {
		h, err := tr.Next()
		if err != nil {
			if err != io.EOF {
				res.Limited = true
			}
			return
		}
		bud.entries--
		if h.Typeflag == tar.TypeReg {
			e.member(res, h.Name, tr, depth, bud)
		}
	}
}

func (e *Engine) zipChecks(res *Result, name string, zr *zip.Reader, depth int, bud *budget) {
	var manifest *zip.File
	dex, macro, locked := false, false, false
	for _, f := range zr.File {
		switch {
		case f.Name == "AndroidManifest.xml":
			manifest = f
		case strings.HasPrefix(f.Name, "classes") && strings.HasSuffix(f.Name, ".dex"):
			dex = true
		case strings.HasSuffix(strings.ToLower(f.Name), "vbaproject.bin"):
			macro = true
		}
		if f.Flags&1 != 0 {
			locked = true
		}
	}
	isAPK := manifest != nil && dex
	if isAPK && !locked {
		if r, err := manifest.Open(); err == nil {
			b, _ := io.ReadAll(io.LimitReader(r, 4<<20))
			r.Close()
			apkChecks(res, b)
		}
	}
	if macro {
		ext := strings.ToLower(path.Ext(name))
		if ext == ".docx" || ext == ".xlsx" || ext == ".pptx" {
			res.add("Office.MacroAscuns", "Document cu macrocomenzi ascunse sub o extensie obișnuită", 55)
		} else {
			res.add("", "Document cu macrocomenzi", 20)
		}
	}
	if locked {
		res.Limited = true
		for _, f := range zr.File {
			if runnable(f.Name) {
				res.add("", "Arhivă cu parolă care conține un program", 30)
				break
			}
		}
		return
	}
	if depth >= maxDepth {
		res.Limited = true
		return
	}
	for _, f := range zr.File {
		if res.Level == Confirmed {
			return
		}
		if f.FileInfo().IsDir() || f.UncompressedSize64 == 0 {
			continue
		}
		if bud.entries--; bud.entries <= 0 {
			res.Limited = true
			return
		}
		if isAPK {
			n := strings.ToLower(f.Name)
			if !(strings.HasSuffix(n, ".dex") || strings.HasSuffix(n, ".so") || strings.HasSuffix(n, ".apk") || strings.HasSuffix(n, ".jar")) {
				continue
			}
		}
		if r, err := f.Open(); err == nil {
			e.member(res, f.Name, r, depth, bud)
			r.Close()
		} else {
			res.Limited = true
		}
	}
}

func (e *Engine) applyRules(res *Result, k string, b []byte) {
	if k == "" || k == "zip" || k == "gz" || k == "tar" || k == "pdf" || k == "ole" {
		return
	}
	if k == "dex" {
		k = "apk"
	}
	l := bytes.ToLower(b)
	var wide []byte
	if k != "elf" {
		wide = bytes.ReplaceAll(l, []byte{0}, nil) // text UTF-16
	}
	for _, r := range e.rules {
		ok := false
		for _, t := range r.Types {
			ok = ok || t == k || t == "any"
		}
		if !ok {
			continue
		}
		n := 0
		for _, s := range r.Strings {
			if bytes.Contains(l, []byte(s)) || (wide != nil && bytes.Contains(wide, []byte(s))) {
				n++
			}
		}
		if n >= r.Min {
			res.add(r.ID, r.Desc, r.Score)
		}
	}
}

func runnable(n string) bool {
	switch strings.ToLower(path.Ext(n)) {
	case ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".js", ".jse", ".hta", ".lnk", ".ps1", ".msi", ".wsf", ".vbe", ".apk":
		return true
	}
	return false
}

func nameChecks(res *Result, name, k string) {
	name = path.Base(strings.ReplaceAll(name, "\\", "/"))
	l := strings.ToLower(name)
	if strings.ContainsAny(name, "\u202e\u202d\u2067") {
		res.add("Nume.Inversat", "Numele folosește caractere invizibile ca să ascundă extensia reală", 60)
	}
	docs := map[string]bool{".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".jpg": true, ".jpeg": true, ".png": true, ".txt": true, ".mp4": true, ".mp3": true, ".zip": true}
	ext := path.Ext(l)
	if runnable(l) && ext != ".js" && docs[path.Ext(strings.TrimRight(strings.TrimSuffix(l, ext), " "))] {
		res.add("Nume.DublaExtensie", "Program deghizat în document (dublă extensie): "+name, 60)
	}
	if k == "pe" && docs[ext] {
		res.add("Nume.Deghizat", "Program Windows cu extensie de document sau imagine", 60)
	}
}

func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var c [256]int
	for _, x := range b {
		c[x]++
	}
	e := 0.0
	for _, n := range c {
		if n > 0 {
			p := float64(n) / float64(len(b))
			e -= p * math.Log2(p)
		}
	}
	return e
}

func peChecks(res *Result, b []byte, size int64) {
	defer func() { recover() }()
	f, err := pe.NewFile(bytes.NewReader(b))
	if err != nil {
		return
	}
	const x, wr = 0x20000000, 0x80000000
	for _, s := range f.Sections {
		if s.Characteristics&x == 0 {
			continue
		}
		if s.Characteristics&wr != 0 && s.Size > 0 {
			res.add("", "Zonă de cod care se poate modifica singură", 15)
		}
		if d, err := s.Data(); err == nil && len(d) > 4096 && entropy(d) > 7.3 {
			res.add("", "Cod criptat sau împachetat", 20)
		}
	}
	syms, _ := f.ImportedSymbols()
	imp := map[string]bool{}
	for _, s := range syms {
		n, _, _ := strings.Cut(s, ":")
		imp[strings.TrimSuffix(strings.TrimSuffix(n, "W"), "A")] = true
	}
	if imp["WriteProcessMemory"] && imp["VirtualAllocEx"] && (imp["CreateRemoteThread"] || imp["QueueUserAPC"] || imp["SetThreadContext"]) {
		res.add("", "Poate injecta cod în alte programe", 25)
	}
	if imp["GetAsyncKeyState"] && imp["SetWindowsHookEx"] && (imp["InternetOpen"] || imp["WSAStartup"] || imp["HttpSendRequest"]) {
		res.add("", "Poate înregistra tastele și are acces la internet", 25)
	}
}

// ---- Android ----

// parseAXML scoate din manifestul binar permisiunile cerute și cele care protejează servicii.
func parseAXML(b []byte) (uses, guards map[string]bool) {
	uses, guards = map[string]bool{}, map[string]bool{}
	defer func() { recover() }()
	u16 := func(o int) int { return int(binary.LittleEndian.Uint16(b[o:])) }
	u32 := func(o int) int { return int(binary.LittleEndian.Uint32(b[o:])) }
	var strs []string
	get := func(i int) string {
		if i >= 0 && i < len(strs) {
			return strs[i]
		}
		return ""
	}
	for o := 8; o+8 <= len(b); {
		t, sz := u16(o), u32(o+4)
		if sz < 8 || o+sz > len(b) {
			return
		}
		switch t {
		case 1:
			n, utf8, start := u32(o+8), u32(o+16)&0x100 != 0, o+u32(o+20)
			for i := 0; i < n && i < 100000; i++ {
				p := start + u32(o+u16(o+2)+i*4)
				if utf8 {
					if b[p]&0x80 != 0 {
						p++
					}
					p++
					l := int(b[p])
					if l&0x80 != 0 {
						p++
						l = (l&0x7f)<<8 | int(b[p])
					}
					p++
					strs = append(strs, string(b[p:p+l]))
				} else {
					l := u16(p)
					p += 2
					if l&0x8000 != 0 {
						l = (l&0x7fff)<<16 | u16(p)
						p += 2
					}
					u := make([]uint16, 0, min(l, 4096))
					for j := 0; j < l && j < 4096; j++ {
						u = append(u, uint16(u16(p+j*2)))
					}
					strs = append(strs, string(utf16.Decode(u)))
				}
			}
		case 0x102:
			tag, at, as, n := get(u32(o+20)), o+16+u16(o+24), u16(o+26), u16(o+28)
			for i := 0; i < n; i++ {
				v := get(int(int32(u32(at + i*as + 8))))
				if s, ok := strings.CutPrefix(v, "android.permission."); ok {
					if strings.HasPrefix(tag, "uses-permission") {
						uses[s] = true
					} else {
						guards[s] = true
					}
				}
			}
		}
		o += sz
	}
	return
}

func apkChecks(res *Result, manifest []byte) {
	u, g := parseAXML(manifest)
	sms := u["RECEIVE_SMS"] || u["READ_SMS"]
	acc := g["BIND_ACCESSIBILITY_SERVICE"]
	overlay := u["SYSTEM_ALERT_WINDOW"]
	admin := g["BIND_DEVICE_ADMIN"]
	install := u["REQUEST_INSTALL_PACKAGES"]
	if sms && acc {
		res.add("Android.TiparBancar", "Citește SMS-uri și controlează ecranul (tipar de troian bancar)", 45)
	} else if acc {
		res.add("", "Poate controla ecranul prin Accesibilitate", 20)
	} else if sms {
		res.add("", "Poate citi SMS-uri (inclusiv coduri bancare)", 15)
	}
	if overlay && (acc || sms) {
		res.add("", "Poate afișa ferestre peste alte aplicații", 10)
	}
	if admin && (acc || sms) {
		res.add("", "Cere drepturi de administrator al telefonului", 15)
	}
	if install && (acc || sms) {
		res.add("", "Poate instala alte aplicații", 10)
	}
	if u["RECORD_AUDIO"] && u["ACCESS_BACKGROUND_LOCATION"] && u["READ_CALL_LOG"] && sms {
		res.add("Android.TiparSpion", "Microfon, locație, apeluri și SMS împreună (tipar de spionaj)", 40)
	}
}
