// Package doctor checks what poke needs from the machine it runs on:
// privileges, kernel features and tools. `poke doctor` prints the result;
// the probe and listen commands run the same checks quietly and note what is
// missing, then carry on with less detail.
package doctor

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/VishalDalwadi/poke/internal/report"
)

// Result is the outcome of all checks.
type Result struct {
	SchemaVersion int                  `json:"schema_version"`
	PokeVersion   string               `json:"poke_version"`
	Platform      string               `json:"platform"`
	Requirements  []report.Requirement `json:"requirements"`
}

// Missing returns the requirements that are not fully met.
func (r Result) Missing() []report.Requirement {
	var out []report.Requirement
	for _, req := range r.Requirements {
		if req.Status != report.StatusOK {
			out = append(out, req)
		}
	}
	return out
}

// Failed reports whether any requirement has status fail, meaning poke
// loses a capability rather than just some detail.
func (r Result) Failed() bool {
	for _, req := range r.Requirements {
		if req.Status == report.StatusFail {
			return true
		}
	}
	return false
}

// ExitCode is 0 when nothing is missing outright, else ExitUnsupported.
func (r Result) ExitCode() int {
	if r.Failed() {
		return report.ExitUnsupported
	}
	return report.ExitReachable
}

// WriteJSON writes the result as indented JSON.
func WriteJSON(w io.Writer, r Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteConsole writes the result as a short table followed by what is
// degraded and how to fix it.
func WriteConsole(w io.Writer, r Result) error {
	var err error
	printf := func(format string, args ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, args...)
		}
	}
	printf("poke doctor (%s, poke %s)\n", r.Platform, r.PokeVersion)
	for _, req := range r.Requirements {
		printf("  %-16s %-5s %s\n", req.Name, label(req.Status), req.Summary)
	}
	missing := r.Missing()
	if len(missing) == 0 {
		printf("All good: poke can use every check it has.\n")
		return err
	}
	printf("\n")
	for _, req := range missing {
		printf("%s: %s\n", req.Name, req.Degrades)
		if req.Fix != "" {
			printf("  fix: %s\n", req.Fix)
		}
	}
	return err
}

func label(s report.Status) string {
	switch s {
	case report.StatusFail:
		return "FAIL"
	case report.StatusWarn:
		return "WARN"
	}
	return string(s)
}
