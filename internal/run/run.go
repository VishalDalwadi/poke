// Package run executes a probe: it runs the pipeline stages in order and
// assembles the report.
package run

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/VishalDalwadi/poke/internal/check"
	"github.com/VishalDalwadi/poke/internal/firewall"
	"github.com/VishalDalwadi/poke/internal/localpath"
	"github.com/VishalDalwadi/poke/internal/pathprobe"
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
	// NoPath turns off the hop-by-hop path probe.
	NoPath bool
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

	// The path probe's sockets are opened here, on the calling goroutine,
	// so they live in the same network namespace as everything else.
	sess, skipPath := startPath(p, res.Addr, local, opts)

	flow := platform.Flow{Proto: string(p.Transport()), Remote: res.Addr, RemotePort: p.Port}
	tr := startTracing(nw, flow, opts.NoTrace)
	if sess != nil {
		tr.in.IgnorePort = sess.LocalPort()
		tr.in.IgnoreStrayEchoReplies = p.Transport() == target.ICMP
	}

	pathDone := make(chan pathprobe.Result, 1)
	if sess != nil {
		go func() { pathDone <- sess.Run(ctx) }()
	}

	env := opts.Check
	env.PokeVersion = opts.PokeVersion
	app := check.Run(ctx, env, p, res.Addr)

	var path pathprobe.Analysis
	if sess != nil {
		path = pathprobe.Analyze(<-pathDone)
	} else {
		path = pathprobe.Skipped(skipPath)
	}

	fw := firewall.Analyze(tr.stop(nw))

	// The neighbour entry is only meaningful once the kernel has tried to
	// send something, so it is read after the application check.
	if app.Verdict != report.VerdictReachable {
		localpath.CheckNeighbor(nw, &local)
		if local.Blocked() && sess != nil {
			path = pathprobe.Skipped("the traffic never left this machine (see the interface findings)")
		}
	}

	for _, f := range local.Findings {
		r.Add(f)
	}
	for _, f := range fw.Findings {
		r.Add(f)
	}
	for _, f := range path.Findings {
		r.Add(f)
	}
	r.Hops = append(r.Hops, path.Hops...)
	r.Add(app.Finding)
	sortByStage(r.Findings)

	if app.Verdict == report.VerdictReachable {
		// The traffic got through, so anything dropped on the way (a
		// retransmission, say, or path probes a router filters) did not
		// stop it.
		for i, f := range r.Findings {
			if f.Status != report.StatusFail {
				continue
			}
			switch f.Stage {
			case report.StageKernel, report.StageFirewall:
				r.Findings[i].Status = report.StatusWarn
			case report.StagePath:
				r.Findings[i].Status = report.StatusWarn
				r.Findings[i].Summary += " (the application check got through, so something on the way filters or rate-limits the TTL-limited probes or their ICMP replies)"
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
	case path.Verdict == report.VerdictBlocked:
		r.Verdict, r.Cause, r.Hint = path.Verdict, path.Cause, path.Hint
	case app.Verdict == report.VerdictUnreachableUnknown && path.Silent:
		r.Verdict, r.Cause, r.Hint = app.Verdict, path.Cause, path.Hint
	default:
		r.Verdict, r.Cause, r.Hint = app.Verdict, app.Cause, app.Hint
	}
	if r.Verdict == report.VerdictUnreachableUnknown {
		r.NextCommand = p.ListenCommand()
	}
	return r
}

// startPath opens the path probe's sockets, or says why it won't run.
func startPath(p *target.Probe, addr netip.Addr, local localpath.Result, opts Options) (*pathprobe.Session, string) {
	switch {
	case opts.NoPath:
		return nil, "--no-path given"
	case local.Blocked():
		return nil, "the traffic cannot leave this machine (see the route and interface findings)"
	case local.Route.Type == platform.RouteLocal || addr.IsLoopback():
		return nil, "the target is this machine"
	}
	payload := check.PathPayload(p, opts.PokeVersion)
	sess, err := pathprobe.Start(pathprobe.Request{
		Proto:         string(p.Transport()),
		Remote:        addr,
		Port:          p.Port,
		Payload:       payload,
		ReplyEchoesID: payload != nil,
	})
	if err != nil {
		return nil, explainPermission(err, "CAP_NET_RAW").Error()
	}
	return sess, ""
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
