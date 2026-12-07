//go:build linux

package install

import "golang.org/x/sys/unix"

// setCaps grants CapNames to the file, like setcap ...+ep. It needs
// CAP_SETFCAP, which root has.
func setCaps(path string) error {
	return unix.Setxattr(path, "security.capability", capData(), 0)
}
