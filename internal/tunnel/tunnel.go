// Package tunnel inspects the interface traffic leaves by when it is a
// tunnel. Inspectors are registered by interface kind; WireGuard is the
// only one so far. An interface of a tunnel kind poke can't inspect gets a
// finding that says so.
package tunnel

import (
	"fmt"
	"net/netip"

	"github.com/VishalDalwadi/poke/internal/localpath"
	"github.com/VishalDalwadi/poke/internal/pathprobe"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
)

// Result is what an inspector found.
type Result struct {
	Findings []report.Finding
	// Verdict, Cause and Hint are set when the tunnel explains why the
	// traffic does not get through.
	Verdict report.Verdict
	Cause   string
	Hint    string
	// NextCommand is the command to run on the far end, if any.
	NextCommand string
}

func (r *Result) add(f report.Finding) { r.Findings = append(r.Findings, f) }

func (r *Result) set(v report.Verdict, cause, hint string) {
	if r.Verdict == "" {
		r.Verdict, r.Cause, r.Hint = v, cause, hint
	}
}

// OuterProbe is the outer flow of a tunnel: the encapsulated packets'
// destination, from the tunnel's own port and with its firewall mark.
type OuterProbe struct {
	Req pathprobe.Request
	// MTUSize is the size of a full outer packet (tunnel MTU plus
	// encapsulation overhead). 0 skips the path MTU probe.
	MTUSize int
}

// OuterResult is what the run learned about the outer flow.
type OuterResult struct {
	// Local is the local path check of the outer destination, with the
	// tunnel's firewall mark.
	Local localpath.Result
	// Path is the hop-by-hop probe of the outer flow; PathErr is set if it
	// didn't run.
	Path    *pathprobe.Result
	PathErr error
	// MTU is the full-size probe; nil if it didn't run.
	MTU *pathprobe.Result
}

// Inspector checks one tunnel interface around the application check.
type Inspector interface {
	// Before checks configuration and state before any traffic is sent.
	Before() Result
	// Outer returns the outer flow to probe while the application check
	// runs, if there is one.
	Outer() (OuterProbe, bool)
	// After re-reads the tunnel's state once the traffic was sent and
	// explains it with the outer probe's results (nil if none ran).
	After(outer *OuterResult) Result
}

// Factory makes an inspector for link, or returns ok=false when the link
// is not the factory's kind of tunnel after all (a TUN device that is not
// WireGuard, say).
type Factory func(nw platform.Net, link platform.Link, dest netip.Addr) (Inspector, bool)

var factories = map[string][]Factory{}

// Register adds a factory for an interface kind.
func Register(kind string, f Factory) { factories[kind] = append(factories[kind], f) }

// tunnelKinds are kinds that are tunnels, inspected or not.
var tunnelKinds = map[string]bool{
	"wireguard": true, "tun": true, "gre": true, "gretap": true, "ip6gre": true, "ip6gretap": true,
	"ipip": true, "sit": true, "ip6tnl": true, "vti": true, "vti6": true, "xfrm": true,
	"vxlan": true, "geneve": true, "l2tp": true,
}

// New returns the inspector for link, or nil with a finding when the link
// is a tunnel poke can't inspect, or nil and no finding when it is not a
// tunnel.
func New(nw platform.Net, link platform.Link, dest netip.Addr) (Inspector, []report.Finding) {
	for _, f := range factories[link.Kind] {
		if in, ok := f(nw, link, dest); ok {
			return in, nil
		}
	}
	if !tunnelKinds[link.Kind] {
		return nil, nil
	}
	return nil, []report.Finding{{Stage: report.StageTunnel, Status: report.StatusUnknown, Confidence: report.ConfidenceUnknown,
		Summary:  fmt.Sprintf("%s is a %s tunnel; poke can't inspect that kind yet", link.Name, link.Kind),
		Evidence: map[string]any{"interface": link.Name, "kind": link.Kind}}}
}

// OuterNet looks routes up with mark, as the tunnel's own packets are.
func OuterNet(nw platform.Net, mark uint32) platform.Net {
	if mark == 0 {
		return nw
	}
	return markedNet{nw, mark}
}

type markedNet struct {
	platform.Net
	mark uint32
}

func (m markedNet) RouteGet(dst netip.Addr) (platform.Route, error) {
	if mr, ok := m.Net.(platform.MarkedRouter); ok {
		return mr.RouteGetMark(dst, m.mark)
	}
	return m.Net.RouteGet(dst)
}
