// Package install puts the running poke binary somewhere on PATH, and takes
// it away again. It records what it changed in a small manifest so that
// uninstall undoes exactly that and nothing else.
package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Marker ends every line poke adds to a shell startup file.
const Marker = "# added by poke install"

// Env is the outside world install and uninstall act on. Defaults come
// from the running process; tests replace them.
type Env struct {
	// Exe is the binary to install. Default: the running executable.
	Exe string
	// Home is the user's home directory.
	Home string
	// ConfigDir holds the manifest. Default: os.UserConfigDir()/poke.
	ConfigDir string
	// Shell is $SHELL, used to pick the startup file.
	Shell string
	// PathEnv is $PATH.
	PathEnv string
	// GOOS is runtime.GOOS.
	GOOS string
	// Root is true when running as root (Unix) or elevated (Windows).
	Root bool
	// Out receives progress messages.
	Out io.Writer
}

// DefaultEnv returns the Env of the running process.
func DefaultEnv(out io.Writer) (Env, error) {
	exe, err := os.Executable()
	if err != nil {
		return Env{}, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		return Env{}, err
	}
	return Env{
		Exe:       exe,
		Home:      home,
		ConfigDir: filepath.Join(cfg, "poke"),
		Shell:     os.Getenv("SHELL"),
		PathEnv:   os.Getenv("PATH"),
		GOOS:      runtime.GOOS,
		Root:      isRoot(),
		Out:       out,
	}, nil
}

// Options control an install.
type Options struct {
	// Dir is the directory to install into. Empty means the default for
	// the platform and user.
	Dir string
	// NoPath leaves PATH alone.
	NoPath bool
	// NoCaps skips granting Linux capabilities when running as root.
	NoCaps bool
}

// Manifest records what an install changed.
type Manifest struct {
	// Binary is the installed file.
	Binary string `json:"binary"`
	// CreatedDir is true if install created the binary's directory.
	CreatedDir bool `json:"created_dir,omitempty"`
	// RCFile and RCLine are the shell startup file and the line added to
	// it, if any.
	RCFile string `json:"rc_file,omitempty"`
	RCLine string `json:"rc_line,omitempty"`
	// UserPath is the directory added to the Windows user PATH, if any.
	UserPath string `json:"user_path,omitempty"`
	// Capabilities lists the Linux file capabilities granted, if any.
	Capabilities []string `json:"capabilities,omitempty"`
}

func (e Env) exeName() string {
	if e.GOOS == "windows" {
		return "poke.exe"
	}
	return "poke"
}

func (e Env) manifestPath() string { return filepath.Join(e.ConfigDir, "install.json") }

// DefaultDir is where poke installs when no directory is given.
func (e Env) DefaultDir() string {
	switch {
	case e.GOOS == "windows":
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			base = filepath.Join(e.Home, "AppData", "Local")
		}
		return filepath.Join(base, "Programs", "poke")
	case e.Root:
		return "/usr/local/bin"
	}
	return filepath.Join(e.Home, ".local", "bin")
}

func (e Env) printf(format string, args ...any) {
	if e.Out != nil {
		fmt.Fprintf(e.Out, format, args...)
	}
}

func (e Env) onPath(dir string) bool {
	clean := filepath.Clean(dir)
	for _, p := range filepath.SplitList(e.PathEnv) {
		if p == "" {
			continue
		}
		if e.GOOS == "windows" {
			if strings.EqualFold(filepath.Clean(p), clean) {
				return true
			}
		} else if filepath.Clean(p) == clean {
			return true
		}
	}
	return false
}

// Install copies the binary into place, puts its directory on PATH and,
// on Linux as root, grants the capabilities poke uses.
func Install(e Env, opts Options) (Manifest, error) {
	dir := opts.Dir
	if dir == "" {
		dir = e.DefaultDir()
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return Manifest{}, err
	}
	m := Manifest{Binary: filepath.Join(dir, e.exeName())}
	// Reinstalling keeps track of what an earlier install changed.
	if prev, err := readManifest(e); err == nil && prev.Binary == m.Binary {
		m = prev
		m.Capabilities = nil
	}

	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return m, fmt.Errorf("create %s: %w", dir, err)
		}
		m.CreatedDir = true
	}
	if !sameFile(e.Exe, m.Binary) {
		if err := copyBinary(e.Exe, m.Binary); err != nil {
			return m, err
		}
	}
	e.printf("Installed %s\n", m.Binary)

	if !opts.NoPath {
		if err := addToPath(e, dir, &m); err != nil {
			return m, err
		}
	}

	if e.GOOS == "linux" {
		switch {
		case opts.NoCaps:
		case e.Root:
			if err := setCaps(m.Binary); err != nil {
				e.printf("Could not grant capabilities (%v); run poke with sudo instead.\n", err)
			} else {
				m.Capabilities = CapNames
				e.printf("Granted %s, so poke runs its checks without sudo.\n", strings.Join(CapNames, ", "))
			}
		default:
			e.printf("poke needs privileges for most checks: run it with sudo, or install as root to grant them once (sudo poke install).\n")
		}
	}

	if err := writeManifest(e, m); err != nil {
		return m, err
	}
	return m, nil
}

// Uninstall undoes what Install recorded. Without a manifest it removes the
// binary from the default directory and any line marked as poke's from the
// usual shell startup files.
func Uninstall(e Env) error {
	m, err := readManifest(e)
	if err != nil {
		m = Manifest{Binary: filepath.Join(e.DefaultDir(), e.exeName())}
		e.printf("No install record found; looking in %s.\n", filepath.Dir(m.Binary))
	}

	var errs []error
	if err := removeBinary(e, m.Binary); err != nil {
		errs = append(errs, err)
	}
	if m.CreatedDir {
		// Only removes the directory if it is empty.
		_ = os.Remove(filepath.Dir(m.Binary))
	}
	if err := removeFromPath(e, &m); err != nil {
		errs = append(errs, err)
	}
	if err := os.Remove(e.manifestPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	_ = os.Remove(e.ConfigDir)
	if len(errs) == 0 {
		e.printf("poke is uninstalled.\n")
	}
	return errors.Join(errs...)
}

func readManifest(e Env) (Manifest, error) {
	var m Manifest
	b, err := os.ReadFile(e.manifestPath())
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
}

func writeManifest(e Env, m Manifest) error {
	if err := os.MkdirAll(e.ConfigDir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(e.manifestPath(), append(b, '\n'), 0o644)
}

func sameFile(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

// copyBinary writes src to dst through a temporary file and a rename, so a
// running copy of dst is never left half written.
func copyBinary(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".poke-install-*")
	if err != nil {
		return fmt.Errorf("write to %s: %w", filepath.Dir(dst), err)
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceFile(tmp.Name(), dst); err != nil {
		return fmt.Errorf("install %s: %w", dst, err)
	}
	return nil
}

// rcFile picks the shell startup file to add PATH to.
func rcFile(e Env) (path, line string) {
	switch filepath.Base(e.Shell) {
	case "zsh":
		return filepath.Join(e.Home, ".zshrc"), ""
	case "bash":
		if e.GOOS == "darwin" {
			return filepath.Join(e.Home, ".bash_profile"), ""
		}
		return filepath.Join(e.Home, ".bashrc"), ""
	case "fish":
		return filepath.Join(e.Home, ".config", "fish", "conf.d", "poke.fish"), "fish"
	}
	return filepath.Join(e.Home, ".profile"), ""
}

func addToRC(e Env, dir string, m *Manifest) error {
	if e.onPath(dir) {
		return nil
	}
	file, kind := rcFile(e)
	line := fmt.Sprintf("export PATH=%q:\"$PATH\" %s", dir, Marker)
	if kind == "fish" {
		line = fmt.Sprintf("fish_add_path %q %s", dir, Marker)
	}
	existing, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if slices.Contains(strings.Split(string(existing), "\n"), line) {
		m.RCFile, m.RCLine = file, line
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	prefix := ""
	if len(existing) > 0 && !strings.HasSuffix(string(existing), "\n") {
		prefix = "\n"
	}
	if _, err := f.WriteString(prefix + line + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	m.RCFile, m.RCLine = file, line
	e.printf("Added %s to PATH in %s. Open a new shell to use poke.\n", dir, file)
	return nil
}

// removeFromRC removes poke's lines from the recorded startup file, or from
// the usual ones when there is no record.
func removeFromRC(e Env, m *Manifest) error {
	files := []string{m.RCFile}
	if m.RCFile == "" {
		files = []string{".zshrc", ".bashrc", ".bash_profile", ".profile"}
		for i, f := range files {
			files[i] = filepath.Join(e.Home, f)
		}
		files = append(files, filepath.Join(e.Home, ".config", "fish", "conf.d", "poke.fish"))
	}
	var errs []error
	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		kept := slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return strings.HasSuffix(l, Marker) })
		if len(kept) == len(lines) {
			continue
		}
		if strings.HasSuffix(file, "poke.fish") && strings.TrimSpace(strings.Join(kept, "\n")) == "" {
			errs = append(errs, os.Remove(file))
		} else {
			info, _ := os.Stat(file)
			errs = append(errs, os.WriteFile(file, []byte(strings.Join(kept, "\n")), info.Mode().Perm()))
		}
		e.printf("Removed poke's PATH line from %s\n", file)
	}
	return errors.Join(errs...)
}
