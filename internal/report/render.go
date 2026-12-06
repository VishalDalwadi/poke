package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// WriteJSON writes the report as indented JSON followed by a newline.
func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// ConsoleOptions controls the console rendering.
type ConsoleOptions struct {
	// Verbose adds the evidence for each finding.
	Verbose bool
}

// WriteConsole writes the report in its short, human readable form.
func WriteConsole(w io.Writer, r *Report, opts ConsoleOptions) error {
	p := &printer{w: w}
	p.printf("poke %s\n", r.Probe.Input)
	if r.Mode == ModeListen {
		p.printf("  listened for poke's %s packets", r.Probe.Transport)
		if r.Probe.Port != 0 {
			p.printf(" to port %d", r.Probe.Port)
		}
		p.printf(" for %s\n", (time.Duration(r.DurationMillis) * time.Millisecond).Round(time.Second))
	} else {
		p.printf("  %s", describeProbe(r.Probe))
		p.printf("\n")
	}
	for _, f := range r.Findings {
		p.printf("  %-10s %-7s %s\n", f.Stage, statusLabel(f.Status), f.Summary)
		if opts.Verbose {
			if f.Confidence != "" {
				p.printf("  %-10s %-7s confidence: %s\n", "", "", f.Confidence)
			}
			for _, k := range sortedKeys(f.Evidence) {
				p.printf("  %-10s %-7s %s: %v\n", "", "", k, f.Evidence[k])
			}
		}
	}
	for _, h := range r.Hops {
		addr := h.Addr
		if addr == "" {
			addr = "*"
		}
		p.printf("  hop %-3d %-40s %s\n", h.TTL, addr, h.Reply)
	}
	p.printf("%s: %s\n", verdictLabel(r.Verdict), r.Cause)
	if r.Hint != "" {
		p.printf("  hint: %s\n", r.Hint)
	}
	if r.NextCommand != "" {
		p.printf("  next: %s\n", r.NextCommand)
	}
	var missing []string
	for _, req := range r.Environment {
		if req.Status == StatusFail {
			missing = append(missing, req.Name)
		}
	}
	if len(missing) > 0 {
		p.printf("  note: running with less detail, missing %s (see poke doctor)\n", strings.Join(missing, ", "))
	}
	return p.err
}

func describeProbe(p Probe) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s to %s", p.Template, p.Host)
	if p.Port != 0 {
		fmt.Fprintf(&b, " port %d", p.Port)
	}
	if p.Template != p.Transport {
		fmt.Fprintf(&b, " over %s", p.Transport)
	}
	if p.Family != "" && p.Family != "any" {
		fmt.Fprintf(&b, ", %s only", p.Family)
	}
	fmt.Fprintf(&b, ", timeout %s", p.Timeout)
	if p.Success != "" {
		fmt.Fprintf(&b, "\n  success: %s", p.Success)
	}
	return b.String()
}

func statusLabel(s Status) string {
	switch s {
	case StatusFail:
		return "FAIL"
	case StatusWarn:
		return "WARN"
	default:
		return string(s)
	}
}

func verdictLabel(v Verdict) string {
	switch v {
	case VerdictReachable:
		return "REACHABLE"
	case VerdictBlocked:
		return "BLOCKED"
	case VerdictUnreachableUnknown:
		return "UNREACHABLE"
	case VerdictNotRun:
		return "NOT RUN"
	default:
		return "ERROR"
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) printf(format string, args ...any) {
	if p.err != nil {
		return
	}
	_, p.err = fmt.Fprintf(p.w, format, args...)
}
