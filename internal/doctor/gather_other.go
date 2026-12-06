//go:build !linux

package doctor

import (
	"runtime"

	"github.com/VishalDalwadi/poke/internal/report"
)

// Check reports that only Linux is supported for now.
func Check(pokeVersion string) Result {
	return Result{
		SchemaVersion: report.SchemaVersion,
		PokeVersion:   pokeVersion,
		Platform:      runtime.GOOS + "/" + runtime.GOARCH,
		Requirements: []report.Requirement{{
			Name: "platform", Status: report.StatusFail,
			Summary:  runtime.GOOS + " is not supported yet",
			Degrades: "only the end-to-end checks run; route, tunnel, firewall and path stages need Linux for now",
		}},
	}
}
