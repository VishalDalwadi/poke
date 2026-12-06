// Package run executes a probe: it runs the pipeline stages in order and
// assembles the report.
package run

import (
	"context"
	"net"
	"time"

	"github.com/VishalDalwadi/poke/internal/check"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/resolve"
	"github.com/VishalDalwadi/poke/internal/target"
)

// Options configure a run.
type Options struct {
	PokeVersion string
	// Resolver defaults to net.DefaultResolver.
	Resolver resolve.Resolver
	// Check is passed to the application check; PokeVersion is filled in.
	Check check.Env
}

// Probe runs every implemented stage for p and returns the report. The
// whole run is bounded by p.Timeout.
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
	res := resolve.Resolve(ctx, resolver, p)
	r.Add(res.Finding)
	if !res.Addr.IsValid() {
		r.Verdict, r.Cause = res.Verdict, res.Cause
		return r
	}

	env := opts.Check
	env.PokeVersion = opts.PokeVersion
	cr := check.Run(ctx, env, p, res.Addr)
	r.Add(cr.Finding)
	r.Verdict, r.Cause, r.Hint = cr.Verdict, cr.Cause, cr.Hint
	if r.Verdict == report.VerdictUnreachableUnknown {
		r.NextCommand = p.ListenCommand()
	}
	return r
}
