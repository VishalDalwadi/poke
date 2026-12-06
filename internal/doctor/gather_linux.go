//go:build linux

package doctor

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"

	"github.com/VishalDalwadi/poke/internal/report"
)

// Check runs every check on the running machine.
func Check(pokeVersion string) Result {
	s := System{UID: os.Geteuid()}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		s.CapEff, _ = parseCapEff(string(b))
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err == nil {
		s.Kernel = unix.ByteSliceToString(u.Release[:])
	}
	return Result{
		SchemaVersion: report.SchemaVersion,
		PokeVersion:   pokeVersion,
		Platform:      runtime.GOOS + "/" + runtime.GOARCH,
		Requirements:  CheckLinux(s),
	}
}
