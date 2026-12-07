//go:build windows

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func isRoot() bool { return windows.GetCurrentProcessToken().IsElevated() }

// replaceFile moves src over dst. A running dst can't be overwritten on
// Windows, but it can be renamed out of the way first.
func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	old := dst + ".old-" + fmt.Sprint(time.Now().UnixNano())
	if err := os.Rename(dst, old); err != nil {
		return err
	}
	scheduleDelete(old, "")
	return os.Rename(src, dst)
}

const envKey = `Environment`

func readUserPath() (string, uint32, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, envKey, registry.QUERY_VALUE)
	if err != nil {
		return "", registry.EXPAND_SZ, err
	}
	defer k.Close()
	v, typ, err := k.GetStringValue("Path")
	if errors.Is(err, registry.ErrNotExist) {
		return "", registry.EXPAND_SZ, nil
	}
	return v, typ, err
}

func writeUserPath(v string, typ uint32) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, envKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if typ == registry.SZ {
		err = k.SetStringValue("Path", v)
	} else {
		err = k.SetExpandStringValue("Path", v)
	}
	if err == nil {
		broadcastEnvChange()
	}
	return err
}

// broadcastEnvChange tells Explorer and new terminals that the user
// environment changed, as the System Properties dialog does.
func broadcastEnvChange() {
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001A
		smtoAbortIfHung = 0x0002
	)
	env, _ := syscall.UTF16PtrFromString("Environment")
	proc := windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")
	var result uintptr
	proc.Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(env)), smtoAbortIfHung, 5000, uintptr(unsafe.Pointer(&result)))
}

func splitPath(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ";") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func addToPath(e Env, dir string, m *Manifest) error {
	v, typ, err := readUserPath()
	if err != nil {
		return fmt.Errorf("read user PATH: %w", err)
	}
	for _, p := range splitPath(v) {
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(dir)) {
			m.UserPath = dir
			return nil
		}
	}
	if err := writeUserPath(strings.Join(append(splitPath(v), dir), ";"), typ); err != nil {
		return fmt.Errorf("update user PATH: %w", err)
	}
	m.UserPath = dir
	e.printf("Added %s to your user PATH. Open a new terminal to use poke.\n", dir)
	return nil
}

func removeFromPath(e Env, m *Manifest) error {
	dir := m.UserPath
	if dir == "" {
		dir = filepath.Dir(m.Binary)
	}
	v, typ, err := readUserPath()
	if err != nil {
		return fmt.Errorf("read user PATH: %w", err)
	}
	parts := splitPath(v)
	kept := parts[:0:0]
	for _, p := range parts {
		if !strings.EqualFold(filepath.Clean(p), filepath.Clean(dir)) {
			kept = append(kept, p)
		}
	}
	if len(kept) == len(parts) {
		return nil
	}
	if err := writeUserPath(strings.Join(kept, ";"), typ); err != nil {
		return fmt.Errorf("update user PATH: %w", err)
	}
	e.printf("Removed %s from your user PATH\n", dir)
	return nil
}

// removeBinary deletes the installed poke.exe. If it is the one running,
// Windows won't delete it, so it is deleted by a short-lived cmd process
// after this one exits.
func removeBinary(e Env, path string) error {
	err := os.Remove(path)
	switch {
	case err == nil:
		e.printf("Removed %s\n", path)
		return nil
	case errors.Is(err, fs.ErrNotExist):
		e.printf("%s is not there; nothing to remove.\n", path)
		return nil
	}
	if sameFile(e.Exe, path) {
		dir := ""
		if m, err := readManifest(e); err == nil && m.CreatedDir {
			dir = filepath.Dir(path)
		}
		if err := scheduleDelete(path, dir); err != nil {
			return fmt.Errorf("can't remove the running %s: %w", path, err)
		}
		e.printf("%s will be removed when this command exits.\n", path)
		return nil
	}
	return err
}

// scheduleDelete removes file (and dir, if empty and given) a moment after
// this process exits.
func scheduleDelete(file, dir string) error {
	script := fmt.Sprintf(`ping -n 3 127.0.0.1 >NUL & del /F /Q "%s"`, file)
	if dir != "" {
		script += fmt.Sprintf(` & rmdir "%s"`, dir)
	}
	cmd := exec.Command("cmd.exe", "/C", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.DETACHED_PROCESS}
	return cmd.Start()
}
