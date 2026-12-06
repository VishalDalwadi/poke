//go:build !windows

package install

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testEnv builds an Env with a fake home, a fake binary to install, and a
// PATH that does not include the install directory.
func testEnv(t *testing.T, shell string) (Env, *bytes.Buffer) {
	t.Helper()
	home := t.TempDir()
	exe := filepath.Join(t.TempDir(), "poke")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\necho poke\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	return Env{
		Exe:       exe,
		Home:      home,
		ConfigDir: filepath.Join(home, ".config", "poke"),
		Shell:     shell,
		PathEnv:   "/usr/bin:/bin",
		GOOS:      "linux",
		Out:       &out,
	}, &out
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallAndUninstallBash(t *testing.T) {
	e, out := testEnv(t, "/bin/bash")
	rc := filepath.Join(e.Home, ".bashrc")
	if err := os.WriteFile(rc, []byte("alias ll='ls -l'"), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := Install(e, Options{})
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(e.Home, ".local", "bin", "poke")
	if m.Binary != bin || !m.CreatedDir || m.RCFile != rc {
		t.Errorf("manifest %+v", m)
	}
	if got := read(t, bin); got != read(t, e.Exe) {
		t.Errorf("installed binary differs")
	}
	if info, _ := os.Stat(bin); info.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", info.Mode())
	}
	want := "alias ll='ls -l'\nexport PATH=\"" + filepath.Dir(bin) + "\":\"$PATH\" " + Marker + "\n"
	if got := read(t, rc); got != want {
		t.Errorf("bashrc:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(out.String(), "run it with sudo") {
		t.Errorf("no privilege hint for a non-root install:\n%s", out)
	}

	// Installing again changes nothing in the startup file.
	if _, err := Install(e, Options{}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(read(t, rc), Marker) != 1 {
		t.Errorf("PATH line duplicated:\n%s", read(t, rc))
	}

	if err := Uninstall(e); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Errorf("binary still there: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(bin)); !os.IsNotExist(err) {
		t.Errorf("created directory still there: %v", err)
	}
	if got := read(t, rc); got != "alias ll='ls -l'\n" {
		t.Errorf("bashrc after uninstall: %q", got)
	}
	if _, err := os.Stat(e.manifestPath()); !os.IsNotExist(err) {
		t.Errorf("manifest still there")
	}
}

func TestInstallDirAlreadyOnPath(t *testing.T) {
	e, _ := testEnv(t, "/bin/zsh")
	dir := filepath.Join(e.Home, "tools")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	e.PathEnv = dir + ":/usr/bin"
	m, err := Install(e, Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if m.RCFile != "" || m.CreatedDir {
		t.Errorf("manifest %+v", m)
	}
	if _, err := os.Stat(filepath.Join(e.Home, ".zshrc")); !os.IsNotExist(err) {
		t.Error(".zshrc written although the directory is on PATH")
	}
	if err := Uninstall(e); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Error("uninstall removed a directory it did not create")
	}
}

func TestFishAndNoPath(t *testing.T) {
	e, _ := testEnv(t, "/usr/bin/fish")
	if _, err := Install(e, Options{}); err != nil {
		t.Fatal(err)
	}
	fish := filepath.Join(e.Home, ".config", "fish", "conf.d", "poke.fish")
	if !strings.HasPrefix(read(t, fish), "fish_add_path ") {
		t.Errorf("poke.fish: %q", read(t, fish))
	}
	if err := Uninstall(e); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fish); !os.IsNotExist(err) {
		t.Error("poke.fish left behind")
	}

	e2, _ := testEnv(t, "/bin/bash")
	if m, err := Install(e2, Options{NoPath: true}); err != nil || m.RCFile != "" {
		t.Errorf("--no-path: %+v %v", m, err)
	}
}

func TestUninstallWithoutManifest(t *testing.T) {
	e, _ := testEnv(t, "/bin/bash")
	bin := filepath.Join(e.Home, ".local", "bin", "poke")
	os.MkdirAll(filepath.Dir(bin), 0o755)
	os.WriteFile(bin, []byte("x"), 0o755)
	rc := filepath.Join(e.Home, ".profile")
	os.WriteFile(rc, []byte("umask 022\nexport PATH=\"/x\":\"$PATH\" "+Marker+"\n"), 0o644)
	if err := Uninstall(e); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Error("binary left behind")
	}
	if got := read(t, rc); got != "umask 022\n" {
		t.Errorf(".profile: %q", got)
	}
}

func TestDefaultDir(t *testing.T) {
	e := Env{Home: "/home/u", GOOS: "linux"}
	if got := e.DefaultDir(); got != "/home/u/.local/bin" {
		t.Errorf("user: %s", got)
	}
	e.Root = true
	if got := e.DefaultDir(); got != "/usr/local/bin" {
		t.Errorf("root: %s", got)
	}
}

func TestCapData(t *testing.T) {
	// What setcap cap_net_admin,cap_net_raw,cap_perfmon,cap_bpf+ep writes.
	want := []byte{
		0x01, 0x00, 0x00, 0x02, // revision 2, effective
		0x00, 0x30, 0x00, 0x00, // permitted low: net_admin(12), net_raw(13)
		0x00, 0x00, 0x00, 0x00, // inheritable low
		0xc0, 0x00, 0x00, 0x00, // permitted high: perfmon(38), bpf(39)
		0x00, 0x00, 0x00, 0x00, // inheritable high
	}
	if got := capData(); !bytes.Equal(got, want) {
		t.Errorf("capData = % x, want % x", got, want)
	}
}
