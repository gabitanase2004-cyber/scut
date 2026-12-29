// Scut: antivirus ușor, scris de la zero, doar cu biblioteca standard Go.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
)

const version = "1.1"

const help = `Scut ` + version + ` – antivirus ușor

  scut                      pornește interfața grafică
  scut scan CALE...         scanează fișiere sau foldere (--carantina mută malware-ul confirmat)
  scut update               actualizează semnăturile
  scut upgrade              instalează ultima versiune a programului
  scut import FIȘIER        adaugă semnături proprii (listă, CSV, ClamAV .hdb/.hsb)
  scut dns                  filtru DNS pentru router (--listen, --upstream)
  scut carantina            listează carantina
  scut restaureaza ID       readuce un fișier din carantină

Cod de ieșire la scan: 0 = curat, 1 = amenințări găsite, 2 = eroare
Folder de date: `

func main() {
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(120 << 20)
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "dns" {
		fs := flag.NewFlagSet("dns", flag.ExitOnError)
		l := fs.String("listen", "127.0.0.1:5353", "adresa pe care ascultă")
		u := fs.String("upstream", "9.9.9.9:53", "serverul DNS folosit pentru domeniile permise")
		fs.Parse(args[1:])
		fail(os.MkdirAll(dataDir(), 0o700))
		fail(runDNS(dataDir(), *l, *u))
		return
	}
	if len(args) > 0 && args[0] == "versiune" {
		fmt.Println(version)
		return
	}
	if len(args) > 0 && args[0] == "upgrade" {
		if strings.HasSuffix(asset, ".apk") {
			fail(errors.New("pe Android folosește butonul din aplicație"))
		}
		v, err := upgrade()
		fail(err)
		if v == "" {
			fmt.Println("Ai deja ultima versiune,", version)
		} else {
			fmt.Println("Instalată versiunea", v)
		}
		return
	}
	a, err := newApp(dataDir())
	fail(err)
	if a.warn != "" {
		fmt.Fprintln(os.Stderr, "Atenție:", a.warn)
	}
	if len(args) == 0 || args[0] == "gui" {
		a.notify = notifyUser
		fail(runGUI(a, !(len(args) > 1 && args[1] == "--fundal")))
		return
	}
	switch args[0] {
	case "scan":
		var roots []string
		q := false
		for _, x := range args[1:] {
			if x == "--carantina" {
				q = true
				continue
			}
			p, err := filepath.Abs(x)
			fail(err)
			_, err = os.Stat(p)
			fail(err)
			roots = append(roots, p)
		}
		if len(roots) == 0 {
			roots = quickRoots()
		}
		if a.db.count() == 0 {
			fmt.Println("Prima rulare, descarc semnăturile…")
			if err := a.db.update(); err != nil {
				fmt.Fprintln(os.Stderr, "Fără semnături, folosesc doar regulile proprii:", err)
			}
		}
		fail(a.scan(roots, false, false))
		for _, d := range a.dets {
			lv := "SUSPECT"
			if d.Level == Confirmed {
				lv = "MALWARE"
			}
			fmt.Printf("%s  %s  %s\n    %s\n", lv, d.Name, d.Path, strings.Join(d.Reasons, "; "))
		}
		n := len(a.dets)
		if q {
			for id, d := range a.dets {
				if d.Level == Confirmed {
					if err := a.quarantine(id); err != nil {
						fmt.Println("Nu am putut muta", d.Path+":", err)
					} else {
						fmt.Println("Mutat în carantină:", d.Path)
					}
				}
			}
		}
		fmt.Printf("%d fișiere verificate, %d amenințări, %d necitite, %d semnături\n", a.files.Load(), n, a.skipped.Load(), a.db.count())
		if n > 0 {
			os.Exit(1)
		}
	case "update":
		fail(a.db.update())
		fmt.Println(a.db.count(), "semnături")
	case "import":
		if len(args) != 2 {
			usage()
		}
		n, err := a.db.importFile(args[1])
		fail(err)
		fmt.Println(n, "semnături adăugate")
	case "carantina":
		for _, q := range a.qlist() {
			fmt.Println(q.ID, q.Name, q.Path)
		}
	case "restaureaza":
		if len(args) != 2 {
			usage()
		}
		fail(a.restore(args[1]))
		fmt.Println("Restaurat. Fișierul nu va mai fi semnalat.")
	default:
		usage()
	}
}

func usage() {
	fmt.Println(help+dataDir(), "\nSistem:", runtime.GOOS, runtime.GOARCH)
	os.Exit(2)
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "Eroare:", err)
		os.Exit(2)
	}
}
