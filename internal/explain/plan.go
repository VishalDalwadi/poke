// Package explain turns what poke knows into words: the plan for a run
// before any traffic is sent (EXPLAIN), and later the verdict, cause and hint
// after the checks have run (EXPLAIN ANALYZE).
package explain

import (
	"fmt"

	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

// PlanOptions are the settings that change what a run would do.
type PlanOptions struct {
	// NoTrace means poke must not add firewall trace rules or load eBPF.
	NoTrace bool
	// NoPath means poke must not send the hop-by-hop path probe.
	NoPath bool
}

// Plan describes, one finding per stage, what a run would do for the probe
// without doing it. Every finding has status skipped.
func Plan(p *target.Probe, opts PlanOptions) []report.Finding {
	var out []report.Finding
	add := func(stage report.Stage, format string, args ...any) {
		out = append(out, report.Finding{
			Stage:      stage,
			Status:     report.StatusSkipped,
			Confidence: report.ConfidenceUnknown,
			Summary:    fmt.Sprintf(format, args...),
		})
	}

	if p.NeedsResolve() {
		switch p.Family {
		case target.FamilyIPv4:
			add(report.StageResolve, "would resolve %s to an IPv4 address", p.Host)
		case target.FamilyIPv6:
			add(report.StageResolve, "would resolve %s to an IPv6 address", p.Host)
		default:
			add(report.StageResolve, "would resolve %s and pick an address in the system's preferred order", p.Host)
		}
	} else {
		add(report.StageResolve, "nothing to resolve: %s is an IP address", p.Host)
	}

	add(report.StageRoute, "would look up the route, policy rules and source address for the destination")
	add(report.StageInterface, "would check the egress interface's state, MTU and next hop, and inspect it if it is a WireGuard tunnel, bridge or veth")
	add(report.StageTunnel, "if the egress interface is a WireGuard tunnel, would check which peer's AllowedIPs carry the destination, its endpoint and handshake, and probe the outer path to the endpoint hop by hop, with a full-size packet for the path MTU")

	if opts.NoTrace {
		add(report.StageFirewall, "firewall not checked: --no-trace given")
		add(report.StageKernel, "kernel drops not checked: --no-trace given")
	} else {
		add(report.StageFirewall, "would trace the probe through nftables or iptables to find the rule or policy that decides its fate")
		add(report.StageKernel, "would watch for kernel drops of the probe's flow with eBPF")
	}

	switch {
	case opts.NoPath:
		add(report.StagePath, "path not probed: --no-path given")
	case p.Transport() == target.ICMP:
		add(report.StagePath, "would send marked ICMP echo requests with TTL 1, 2, 3, ... and record each hop")
	case p.Transport() == target.TCP:
		add(report.StagePath, "would send marked TCP SYNs to port %d with TTL 1, 2, 3, ... and record each hop", p.Port)
	case p.Transport() == target.UDP:
		add(report.StagePath, "would send marked UDP datagrams to port %d with TTL 1, 2, 3, ... and record each hop", p.Port)
	}

	add(report.StageApp, "would count it a success on %s", p.Template.Success)
	return out
}
