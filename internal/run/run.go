// Package run executes a probe: it runs the pipeline stages in order and
// assembles the report.
package run

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"syscall"
	"time"

	"github.com/VishalDalwadi/poke/internal/check"
	"github.com/VishalDalwadi/poke/internal/firewall"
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
	// NoTrace turns off firewall tracing and the eBPF drop watcher.
	NoTrace bool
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

	flow := platform.Flow{Proto: string(p.Transport()), Remote: res.Addr, RemotePort: p.Port}
	tr := startTracing(nw, flow, opts.NoTrace)

	env := opts.Check
	env.PokeVersion = opts.PokeVersion
	app := check.Run(ctx, env, p, res.Addr)

	fw := firewall.Analyze(tr.stop(nw))

	// The neighbour entry is only meaningful once the kernel has tried to
	// send something, so it is read after the application check.
	if app.Verdict != report.VerdictReachable {
		localpath.CheckNeighbor(nw, &local)
	}

	for _, f := range local.Findings {
		r.Add(f)
	}
	for _, f := range fw.Findings {
		r.Add(f)
	}
	r.Add(app.Finding)
	sortByStage(r.Findings)

	if app.Verdict == report.VerdictReachable {
		// The traffic got through, so anything dropped on the way (a
		// retransmission, say) did not stop it.
		for i, f := range r.Findings {
			if f.Status == report.StatusFail && (f.Stage == report.StageKernel || f.Stage == report.StageFirewall) {
				r.Findings[i].Status = report.StatusWarn
			}
		}
	}
	switch {
	case app.Verdict == report.VerdictReachable:
		r.Verdict, r.Cause, r.Hint = app.Verdict, app.Cause, app.Hint
	case local.Blocked():
		r.Verdict, r.Cause, r.Hint = local.Verdict, local.Cause, local.Hint
	case fw.Verdict != "":
		r.Verdict, r.Cause, r.Hint = fw.Verdict, fw.Cause, fw.Hint
	default:
		r.Verdict, r.Cause, r.Hint = app.Verdict, app.Cause, app.Hint
	}
	if r.Verdict == report.VerdictUnreachableUnknown {
		r.NextCommand = p.ListenCommand()
	}
	return r
}

// tracing holds the firewall trace and drop watch running around the
// application check.
type tracing struct {
	in    firewall.Input
	trace platform.TraceSession
	drops platform.DropSession
}

func startTracing(nw platform.Net, flow platform.Flow, off bool) *tracing {
	t := &tracing{in: firewall.Input{Flow: flow}}
	if off {
		t.in.Skipped = "--no-trace given"
		return t
	}
	if ft, ok := nw.(platform.FirewallTracer); ok {
		t.trace, t.in.TraceErr = ft.TraceFirewall(flow)
	} else {
		t.in.TraceErr = platform.ErrUnsupported
	}
	if dw, ok := nw.(platform.DropWatcher); ok {
		t.drops, t.in.DropErr = dw.WatchDrops(flow)
	} else {
		t.in.DropErr = platform.ErrUnsupported
	}
	t.in.TraceErr = explainPermission(t.in.TraceErr, "CAP_NET_ADMIN")
	t.in.DropErr = explainPermission(t.in.DropErr, "CAP_BPF and CAP_PERFMON")
	return t
}

func (t *tracing) stop(nw platform.Net) firewall.Input {
	if t.trace != nil {
		t.in.Events, t.in.TraceErr = t.trace.Stop()
	}
	if t.drops != nil {
		t.in.Drops, t.in.DropErr = t.drops.Stop()
	}
	if t.in.Skipped == "" {
		if ct, ok := nw.(platform.Conntrack); ok {
			t.in.Conntrack, t.in.ConntrackErr = ct.ConntrackLookup(t.in.Flow)
		}
	}
	return t.in
}

func explainPermission(err error, caps string) error {
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return fmt.Errorf("permission denied: needs root or %s (see poke doctor)", caps)
	}
	return err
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
