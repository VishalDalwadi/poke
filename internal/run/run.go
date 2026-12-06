// Package run executes a probe: it runs the pipeline stages in order and
// assembles the report.
package run

import (
	"context"
	"net"
	"slices"
	"time"

	"github.com/VishalDalwadi/poke/internal/check"
	"github.com/VishalDalwadi/poke/internal/localpath"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/resolve"
	"github.com/VishalDalwadi/poke/internal/target"
)

// Options configure a run.
type Options struct {
	PokeVersion string
	// Resolver defaults to net.DefaultResolver.
	Resolver resolve.Resolver
	// Net defaults to platform.Default().
	Net platform.Net
	// Check is passed to the application check; PokeVersion is filled in.
	Check check.Env
}

// Probe runs every implemented stage for p and returns the report. The
// whole run is bounded by p.Timeout.
//
// Stages keep running after one finds a problem, because later stages add
// evidence. The verdict comes from the application check if it succeeded;
// otherwise from the earliest stage that found a cause.
func Probe(ctx context.Context, p *target.Probe, opts Options) *report.Report {
	started := time.Now()
	r := report.New(report.ModeProbe, opts.PokeVersion)
	r.Probe = p.Report()
	r.StartedAt = started.UTC()
	defer func() { r.DurationMillis = float64(time.Since(started).Microseconds()) / 1000 }()

	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()

	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	nw := opts.Net
	if nw == nil {
		nw = platform.Default()
	}

	res := resolve.Resolve(ctx, resolver, p)
	r.Add(res.Finding)
	if !res.Addr.IsValid() {
		r.Verdict, r.Cause = res.Verdict, res.Cause
		return r
	}

	local := localpath.Check(nw, res.Addr)

	env := opts.Check
	env.PokeVersion = opts.PokeVersion
	app := check.Run(ctx, env, p, res.Addr)

	// The neighbour entry is only meaningful once the kernel has tried to
	// send something, so it is read after the application check.
	if app.Verdict != report.VerdictReachable {
		localpath.CheckNeighbor(nw, &local)
	}

	for _, f := range local.Findings {
		r.Add(f)
	}
	r.Add(app.Finding)
	sortByStage(r.Findings)

	switch {
	case app.Verdict == report.VerdictReachable:
		r.Verdict, r.Cause, r.Hint = app.Verdict, app.Cause, app.Hint
	case local.Blocked():
		r.Verdict, r.Cause, r.Hint = local.Verdict, local.Cause, local.Hint
	default:
		r.Verdict, r.Cause, r.Hint = app.Verdict, app.Cause, app.Hint
	}
	if r.Verdict == report.VerdictUnreachableUnknown {
		r.NextCommand = p.ListenCommand()
	}
	return r
}

// sortByStage orders findings by pipeline stage, keeping the order of
// findings within a stage.
func sortByStage(fs []report.Finding) {
	rank := map[report.Stage]int{}
	for i, s := range report.Stages {
		rank[s] = i
	}
	slices.SortStableFunc(fs, func(a, b report.Finding) int { return rank[a.Stage] - rank[b.Stage] })
}
