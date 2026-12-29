//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
)

func hideWindow(*exec.Cmd) {}

// restart înlocuiește procesul curent cu versiunea nouă, cu aceleași argumente.
func restart() error {
	return syscall.Exec(exePath, append([]string{exePath}, os.Args[1:]...), append(os.Environ(), "SCUT_REPORNIRE=1"))
}

func lowPriority() { syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10) }

func openBrowser(url string) {
	if runtime.GOOS == "linux" {
		if c := exec.Command("xdg-open", url); c.Start() == nil {
			go c.Wait()
		}
	}
}

// Pe Android, partea Java citește această linie și afișează notificarea.
func notifyUser(d Detection) {
	c := strings.NewReplacer("\t", " ", "\n", " ")
	fmt.Printf("ALERTA\t%s\t%s\n", c.Replace(d.Name), c.Replace(d.Path))
}

func autostartOn() bool          { return false }
func setAutostart(on bool) error { return errors.New("disponibil doar pe Windows") }
