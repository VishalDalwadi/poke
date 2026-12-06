//go:build !windows

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

func isRoot() bool { return os.Geteuid() == 0 }

func replaceFile(src, dst string) error { return os.Rename(src, dst) }

func addToPath(e Env, dir string, m *Manifest) error { return addToRC(e, dir, m) }

func removeFromPath(e Env, m *Manifest) error { return removeFromRC(e, m) }

func removeBinary(e Env, path string) error {
	err := os.Remove(path)
	switch {
	case err == nil:
		e.printf("Removed %s\n", path)
		return nil
	case errors.Is(err, fs.ErrNotExist):
		e.printf("%s is not there; nothing to remove.\n", path)
		return nil
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("can't remove %s: permission denied (it was probably installed with sudo; run sudo poke uninstall)", path)
	}
	return err
}
