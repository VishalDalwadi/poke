package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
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
	// Width wraps long lines to this many columns; 0 does not wrap.
	Width int
	// Color adds ANSI colours to the status marks and the verdict.
	Color bool
}

// Status marks, one column wide.
const (
	markOK      = "✓"
	markWarn    = "!"
	markFail    = "✗"
	markUnknown = "?"
	markQuiet   = "·"
)

// Columns of a stage line: "  ✓ firewall   summary".
const (
	stageIndent = 2
	stageWidth  = 11
	textCol     = stageIndent + 2 + stageWidth
)

// WriteConsole writes the report in its short, human readable form: one
// header line, one block per pipeline stage with a status mark, the hops
// under the path stage, and the verdict in a block of its own.
func WriteConsole(w io.Writer, r *Report, opts ConsoleOptions) error {
	p := &printer{w: w, opts: opts}
	p.line(0, 0, header(r))
	if opts.Verbose && r.Probe.Success != "" && r.Mode != ModeListen {
		p.line(2, 2, p.dim("success: "+r.Probe.Success))
	}
	p.blank()

	groups := groupByStage(r.Findings)
	hopsShown := false
	for _, g := range groups {
		p.stage(g)
		if g.stage == StagePath && r.Mode == ModeProbe {
			p.hops(r.Hops, g)
			hopsShown = true
		}
	}
	if !hopsShown && len(r.Hops) > 0 {
		p.line(stageIndent+2, textCol, "hops")
		p.hops(r.Hops, stageGroup{})
	}

	p.blank()
	label := verdictLabel(r.Verdict)
	p.line(0, len(label)+2, p.verdictColor(r.Verdict, label)+"  "+r.Cause)
	hint, where := r.Hint, ""
	if r.NextCommand != "" {
		// A hint that only says where to run the next command gets the
		// command on a line of its own instead of repeating it.
		for _, prefix := range []string{"run " + r.NextCommand + " ", "run poke listen "} {
			if rest, ok := strings.CutPrefix(hint, prefix); ok {
				hint, where = "", rest
				break
			}
		}
	}
	switch {
	case where != "":
		p.line(2, 8, "hint: run "+where+":")
		p.line(8, 8, r.NextCommand)
	case r.NextCommand != "":
		text := "on the next machine on the path, run:"
		if hint != "" {
			text = strings.TrimSuffix(hint, ".") + ". Then, " + text
		}
		p.line(2, 8, "hint: "+text)
		p.line(8, 8, r.NextCommand)
	case hint != "":
		p.line(2, 8, "hint: "+hint)
	}
	var missing []string
	for _, req := range r.Environment {
		if req.Status == StatusFail {
			missing = append(missing, req.Name)
		}
	}
	if len(missing) > 0 {
		p.line(2, 8, p.dim("note: less detail than usual, missing "+strings.Join(missing, ", ")+" (see poke doctor)"))
	}
	if opts.Verbose && len(r.Environment) > 0 {
		p.blank()
		p.line(0, 0, "environment")
		for _, req := range r.Environment {
			p.line(stageIndent, textCol, p.mark(req.Status, false)+" "+pad(req.Name, stageWidth)+req.Summary)
		}
	}
	return p.err
}

func header(r *Report) string {
	pr := r.Probe
	if r.Mode == ModeListen {
		s := "poke listen · " + pr.Transport
		if pr.Port != 0 {
			s += fmt.Sprintf(" to port %d", pr.Port)
		}
		return s + " · " + (time.Duration(r.DurationMillis) * time.Millisecond).Round(time.Second).String()
	}
	parts := []string{"poke " + pr.Input}
	what := pr.Template
	if pr.Template != pr.Transport {
		what += " over " + pr.Transport
	}
	parts = append(parts, what)
	if pr.Family != "" && pr.Family != "any" {
		parts = append(parts, pr.Family+" only")
	}
	parts = append(parts, "timeout "+pr.Timeout)
	return strings.Join(parts, " · ")
}

type stageGroup struct {
	stage    Stage
	findings []Finding
}

// groupByStage collects consecutive findings of the same stage.
func groupByStage(fs []Finding) []stageGroup {
	var gs []stageGroup
	for _, f := range fs {
		if n := len(gs); n > 0 && gs[n-1].stage == f.Stage {
			gs[n-1].findings = append(gs[n-1].findings, f)
			continue
		}
		gs = append(gs, stageGroup{stage: f.Stage, findings: []Finding{f}})
	}
	return gs
}

// quiet reports whether every finding of the group only follows from the
// decisive one.
func (g stageGroup) quiet() bool {
	for _, f := range g.findings {
		if !f.Downstream {
			return false
		}
	}
	return len(g.findings) > 0
}

// worst is the most severe status in the group.
func (g stageGroup) worst() Status {
	w := g.findings[0].Status
	for _, f := range g.findings[1:] {
		if severity(f.Status) > severity(w) {
			w = f.Status
		}
	}
	return w
}

func (g stageGroup) mixed() bool {
	for _, f := range g.findings[1:] {
		if f.Status != g.findings[0].Status || f.Downstream != g.findings[0].Downstream {
			return true
		}
	}
	return false
}

// stage writes one stage: its mark and name, then its findings. A stage
// whose findings all share a status puts the first on the stage line and
// the rest under it; a stage with mixed statuses lists each finding with
// its own mark.
func (p *printer) stage(g stageGroup) {
	name := pad(string(g.stage), stageWidth)
	if g.mixed() {
		p.line(stageIndent, textCol, p.mark(g.worst(), false)+" "+strings.TrimRight(name, " "))
		for _, f := range g.findings {
			p.line(textCol, textCol+2, p.mark(f.Status, f.Downstream)+" "+p.summary(f))
			p.evidence(f, textCol+2)
		}
		return
	}
	quiet := g.quiet()
	for i, f := range g.findings {
		if i == 0 {
			p.line(stageIndent, textCol, p.mark(f.Status, quiet)+" "+name+p.summary(f))
		} else {
			p.line(textCol, textCol, p.summary(f))
		}
		p.evidence(f, textCol)
	}
}

func (p *printer) summary(f Finding) string {
	s := f.Summary
	if p.opts.Verbose && f.Confidence != "" && f.Confidence != ConfidenceCertain && f.Status != StatusSkipped {
		s += " (" + string(f.Confidence) + ")"
	}
	if f.Downstream && f.Status == StatusUnknown && f.Stage == StageApp {
		s += " (expected after the failure above)"
	}
	if f.Downstream || f.Status == StatusSkipped {
		return p.dim(s)
	}
	return s
}

// evidence writes a finding's evidence as key=value pairs, in verbose mode.
func (p *printer) evidence(f Finding, indent int) {
	if !p.opts.Verbose || len(f.Evidence) == 0 {
		return
	}
	pairs := make([]string, 0, len(f.Evidence))
	for _, k := range sortedKeys(f.Evidence) {
		pairs = append(pairs, k+"="+evidenceValue(f.Evidence[k]))
	}
	p.line(indent, indent, p.dim(strings.Join(pairs, " ")))
}

func evidenceValue(v any) string {
	var s string
	switch v := v.(type) {
	case string:
		s = v
	case []string:
		s = strings.Join(v, ",")
	case []any:
		parts := make([]string, len(v))
		for i, e := range v {
			parts[i] = fmt.Sprint(e)
		}
		s = strings.Join(parts, ",")
	default:
		s = fmt.Sprint(v)
	}
	if s == "" || strings.ContainsAny(s, " \t\"") {
		return fmt.Sprintf("%q", s)
	}
	return s
}

// hops writes the path probe's hops under the path stage, folding runs of
// silent hops into one line. Nothing is written when the path stage only
// reports a consequence of an earlier failure.
func (p *printer) hops(hs []Hop, g stageGroup) {
	if len(hs) == 0 || (len(g.findings) > 0 && g.quiet()) {
		return
	}
	indent := textCol
	if len(g.findings) > 0 && g.mixed() {
		indent += 2
	}
	type row struct{ ttl, addr, reply, rtt string }
	var rows []row
	for i := 0; i < len(hs); i++ {
		h := hs[i]
		if h.Addr == "" && h.Reply == "none" {
			j := i
			for j+1 < len(hs) && hs[j+1].Addr == "" && hs[j+1].Reply == "none" {
				j++
			}
			ttl := fmt.Sprint(h.TTL)
			if j > i {
				ttl = fmt.Sprintf("%d-%d", h.TTL, hs[j].TTL)
			}
			rows = append(rows, row{ttl, "*", "no answer", ""})
			i = j
			continue
		}
		addr := h.Addr
		if addr == "" {
			addr = "*"
		}
		rtt := ""
		if h.RTTMillis > 0 {
			rtt = formatMillis(h.RTTMillis)
		}
		rows = append(rows, row{fmt.Sprint(h.TTL), addr, h.Reply, rtt})
	}
	wTTL, wAddr, wReply := 0, 0, 0
	for _, r := range rows {
		wTTL = max(wTTL, len(r.ttl))
		wAddr = max(wAddr, len(r.addr))
		wReply = max(wReply, len(r.reply))
	}
	for _, r := range rows {
		s := pad(r.ttl, wTTL+2) + pad(r.addr, wAddr+2) + r.reply
		if r.rtt != "" {
			s = pad(s, wTTL+2+wAddr+2+wReply+2) + r.rtt
		}
		p.line(indent, indent, s)
	}
}

func formatMillis(ms float64) string {
	switch {
	case ms < 1:
		return fmt.Sprintf("%.0fµs", ms*1000)
	case ms < 10:
		return fmt.Sprintf("%.1fms", ms)
	default:
		return fmt.Sprintf("%.0fms", ms)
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

// pad right-pads s with spaces to n columns.
func pad(s string, n int) string {
	if w := utf8.RuneCountInString(s); w < n {
		return s + strings.Repeat(" ", n-w)
	}
	return s + " "
}

// ANSI colours.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
)

type printer struct {
	w    io.Writer
	opts ConsoleOptions
	err  error
}

func (p *printer) color(code, s string) string {
	if !p.opts.Color {
		return s
	}
	return code + s + ansiReset
}

func (p *printer) dim(s string) string { return p.color(ansiDim, s) }

func (p *printer) mark(s Status, quiet bool) string {
	if quiet {
		return p.dim(markQuiet)
	}
	switch s {
	case StatusOK:
		return p.color(ansiGreen, markOK)
	case StatusWarn:
		return p.color(ansiYellow, markWarn)
	case StatusFail:
		return p.color(ansiRed, markFail)
	case StatusUnknown:
		return p.color(ansiYellow, markUnknown)
	default:
		return p.dim(markQuiet)
	}
}

func (p *printer) verdictColor(v Verdict, label string) string {
	switch v {
	case VerdictReachable:
		return p.color(ansiBold+ansiGreen, label)
	case VerdictBlocked, VerdictError:
		return p.color(ansiBold+ansiRed, label)
	case VerdictUnreachableUnknown:
		return p.color(ansiBold+ansiYellow, label)
	default:
		return p.color(ansiBold, label)
	}
}

func (p *printer) blank() { p.write("\n") }

// line writes s indented by first columns, wrapping continuation lines to
// the configured width with an indent of rest columns.
func (p *printer) line(first, rest int, s string) {
	lines := wrap(s, p.opts.Width, first, rest)
	for i, l := range lines {
		ind := first
		if i > 0 {
			ind = rest
		}
		p.write(strings.Repeat(" ", ind) + l + "\n")
	}
}

func (p *printer) write(s string) {
	if p.err != nil {
		return
	}
	_, p.err = io.WriteString(p.w, s)
}

// wrap splits s into lines that fit width once indented (first for the
// first line, rest for the others). Words longer than a line are kept
// whole. Width 0 or a too narrow width returns s unchanged.
func wrap(s string, width, first, rest int) []string {
	if width <= 0 || width-max(first, rest) < 20 || visibleLen(s)+first <= width {
		return []string{s}
	}
	var lines []string
	var cur strings.Builder
	curLen := 0
	limit := width - first
	for _, word := range strings.Split(s, " ") {
		wl := visibleLen(word)
		if curLen > 0 && curLen+1+wl > limit {
			lines = append(lines, cur.String())
			cur.Reset()
			curLen = 0
			limit = width - rest
		}
		if curLen > 0 {
			cur.WriteByte(' ')
			curLen++
		}
		cur.WriteString(word)
		curLen += wl
	}
	lines = append(lines, cur.String())
	// Keep colour codes balanced on every line.
	if strings.Contains(s, "\x1b[") {
		for i := range lines {
			if i > 0 {
				if code := lastOpen(lines[i-1]); code != "" {
					lines[i] = code + lines[i]
				}
			}
		}
	}
	return lines
}

// lastOpen returns the escape sequence that is still in effect at the end of
// s, if any.
func lastOpen(s string) string {
	i := strings.LastIndex(s, "\x1b[")
	if i < 0 {
		return ""
	}
	j := strings.IndexByte(s[i:], 'm')
	if j < 0 {
		return ""
	}
	code := s[i : i+j+1]
	if code == ansiReset {
		return ""
	}
	return code
}

// visibleLen counts the runes of s that take a column, skipping ANSI
// escape sequences.
func visibleLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			if j := strings.IndexByte(s[i:], 'm'); j >= 0 {
				i += j + 1
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
		n++
	}
	return n
}
