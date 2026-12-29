package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

func hideWindow(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

// restart pornește versiunea nouă, care așteaptă să se elibereze portul celei vechi.
func restart() error {
	c := exec.Command(exePath, "gui", "--fundal")
	c.Env = append(os.Environ(), "SCUT_REPORNIRE=1")
	hideWindow(c)
	if err := c.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}

var user32 = syscall.NewLazyDLL("user32.dll")
var kernel32 = syscall.NewLazyDLL("kernel32.dll")
var shell32 = syscall.NewLazyDLL("shell32.dll")

func lowPriority() {
	h, _, _ := kernel32.NewProc("GetCurrentProcess").Call()
	kernel32.NewProc("SetPriorityClass").Call(h, 0x4000) // BELOW_NORMAL
}

func openBrowser(url string) {
	op, _ := syscall.UTF16PtrFromString("open")
	u, _ := syscall.UTF16PtrFromString(url)
	shell32.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(op)), uintptr(unsafe.Pointer(u)), 0, 0, 1)
}

func notifyUser(d Detection) {
	go func() {
		t, _ := syscall.UTF16PtrFromString("Scut: amenințare găsită")
		m, _ := syscall.UTF16PtrFromString(fmt.Sprintf("%s\n\n%s\n\n%s", d.Name, d.Path, strings.Join(d.Reasons, "\n")))
		user32.NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x30|0x40000)
	}()
}

const runKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

func reg(args ...string) error {
	c := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "reg.exe"), args...)
	hideWindow(c)
	return c.Run()
}

var autostart = -1

func autostartOn() bool {
	if autostart < 0 {
		autostart = 0
		if reg("query", runKey, "/v", "Scut") == nil {
			autostart = 1
		}
	}
	return autostart == 1
}

func setAutostart(on bool) error {
	defer func() { autostart = -1 }()
	if !on {
		return reg("delete", runKey, "/v", "Scut", "/f")
	}
	p, err := os.Executable()
	if err != nil {
		return err
	}
	return reg("add", runKey, "/v", "Scut", "/t", "REG_SZ", "/d", `"`+p+`" gui --fundal`, "/f")
}
