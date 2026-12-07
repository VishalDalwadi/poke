// Package virtual explains virtual interfaces on the way out: a bridge
// and the port (and container) the target is behind, the other end of a
// veth pair, and macvlan/ipvlan interfaces, whose parent can't reach them.
package virtual

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/VishalDalwadi/poke/internal/localpath"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/workload"
)

// Result is the virtual stage's contribution.
type Result struct {
	Findings []report.Finding
	// Verdict, Cause and Hint are set when a virtual interface explains
	// why the traffic can't get through.
	Verdict report.Verdict
	Cause   string
	Hint    string
}

func (r *Result) add(st report.Status, conf report.Confidence, summary string, ev map[string]any) {
	r.Findings = append(r.Findings, report.Finding{Stage: report.StageVirtual, Status: st, Confidence: conf, Summary: summary, Evidence: ev})
}

func (r *Result) block(cause, hint string) {
	if r.Verdict == "" {
		r.Verdict, r.Cause, r.Hint = report.VerdictBlocked, cause, hint
	}
}

// Check inspects the egress interface of local's route for dest. Call it
// after traffic was sent, so the neighbour and bridge tables are filled.
func Check(ctx context.Context, nw platform.Net, local localpath.Result, dest netip.Addr, namer workload.Namer) Result {
	var r Result
	v, ok := nw.(platform.Virtual)
	if !ok || local.Link.Index == 0 {
		return r
	}
	c := checker{ctx: ctx, nw: nw, v: v, namer: namer, link: local.Link, dest: dest}
	nextHop := dest
	if local.Route.Gateway.IsValid() {
		nextHop = local.Route.Gateway
	}
	c.children(&r)
	switch local.Link.Kind {
	case "bridge":
		c.bridge(&r, nextHop)
	case "veth":
		c.veth(&r, local.Link, "")
	case "macvlan", "macvtap", "ipvlan":
		r.add(report.StatusOK, report.ConfidenceCertain,
			fmt.Sprintf("%s is a %s interface: it reaches the outside through its parent, but not the parent's own addresses", local.Link.Name, local.Link.Kind), nil)
	}
	return r
}

type checker struct {
	ctx   context.Context
	nw    platform.Net
	v     platform.Virtual
	namer workload.Namer
	link  platform.Link
	dest  netip.Addr
}

// where describes the namespace and processes of a peer.
func (c *checker) where(p platform.Peer) string {
	if p.SameNamespace {
		return "in this network namespace"
	}
	s := "in " + p.Namespace
	if len(p.Procs) > 0 {
		pr := p.Procs[0]
		s += fmt.Sprintf(" (%s", pr.Comm)
		if pr.Workload != "" {
			s += ", " + workload.Describe(c.ctx, c.namer, pr.Workload)
		}
		s += ")"
	}
	return s
}

func peerEvidence(p platform.Peer) map[string]any {
	ev := map[string]any{"peer": p.Link.Name, "peer_up": p.Link.AdminUp && p.Link.Carrier}
	if !p.SameNamespace {
		ev["namespace"] = p.Namespace
	}
	var addrs []string
	for _, a := range p.Addrs {
		addrs = append(addrs, a.String())
	}
	if len(addrs) > 0 {
		ev["peer_addrs"] = addrs
	}
	if len(p.Procs) > 0 {
		ev["pid"] = p.Procs[0].PID
		if p.Procs[0].Workload != "" {
			ev["workload"] = p.Procs[0].Workload
		}
	}
	return ev
}

func peerDown(p platform.Peer) bool { return !p.Link.AdminUp || !p.Link.Carrier }

func (c *checker) veth(r *Result, link platform.Link, via string) {
	p, err := c.v.VethPeer(link.Index)
	if err != nil {
		r.add(report.StatusUnknown, report.ConfidenceUnknown, fmt.Sprintf("could not find the other end of veth %s: %v", link.Name, err), nil)
		return
	}
	if p.Link.Name == "" {
		r.add(report.StatusUnknown, report.ConfidenceUnknown, fmt.Sprintf("the other end of veth %s is in a network namespace poke can't see (%s)", link.Name, p.Namespace), nil)
		return
	}
	ev := peerEvidence(p)
	if peerDown(p) {
		r.add(report.StatusFail, report.ConfidenceCertain, fmt.Sprintf("%sthe other end of veth %s, %s %s, is down", via, link.Name, p.Link.Name, c.where(p)), ev)
		r.block(fmt.Sprintf("the other end of veth %s (%s %s) is down, so nothing behind it gets the traffic", link.Name, p.Link.Name, c.where(p)),
			fmt.Sprintf("bring %s up inside that namespace (ip link set %s up), or restart the container", p.Link.Name, p.Link.Name))
		return
	}
	r.add(report.StatusOK, report.ConfidenceCertain, fmt.Sprintf("%sveth %s leads to %s %s", via, link.Name, p.Link.Name, c.where(p)), ev)
}

func (c *checker) bridge(r *Result, nextHop netip.Addr) {
	b := c.link
	nf := c.v.BridgeNetfilter()
	ports, err := c.v.BridgePorts(b.Index)
	if err != nil {
		r.add(report.StatusUnknown, report.ConfidenceUnknown, fmt.Sprintf("could not list the ports of bridge %s: %v", b.Name, err), nil)
		return
	}
	ev := map[string]any{"bridge": b.Name, "ports": len(ports)}
	if nf.Loaded {
		ev["br_netfilter_iptables"] = nf.IPTables
		ev["br_netfilter_ip6tables"] = nf.IP6Tables
	}
	up := 0
	for _, p := range ports {
		if p.Link.AdminUp && p.Link.Carrier && p.State == "forwarding" {
			up++
		}
	}
	if up == 0 {
		r.add(report.StatusFail, report.ConfidenceCertain, fmt.Sprintf("bridge %s has no port that is up and forwarding (%d ports)", b.Name, len(ports)), ev)
		r.block(fmt.Sprintf("bridge %s has no port that is up and forwarding, so nothing behind it can get the traffic", b.Name),
			fmt.Sprintf("check the interfaces enslaved to %s (bridge link show), and the containers or VMs behind them", b.Name))
		return
	}
	n, err := c.nw.Neighbor(b.Index, nextHop)
	if err != nil || n.HardwareAddr == "" {
		// Nothing answered ARP/NDP. Look for the address on the far end
		// of the bridge's veth ports instead: that names the container
		// even when it is down.
		for _, p := range ports {
			if p.Link.Kind != "veth" {
				continue
			}
			peer, err := c.v.VethPeer(p.Link.Index)
			if err != nil {
				continue
			}
			for _, a := range peer.Addrs {
				if a.Addr() == nextHop {
					ev["port"], ev["port_state"] = p.Link.Name, p.State
					r.add(report.StatusOK, report.ConfidenceCertain,
						fmt.Sprintf("%s is configured on %s %s, behind port %s of bridge %s (%s), but did not answer ARP/NDP", nextHop, peer.Link.Name, c.where(peer), p.Link.Name, b.Name, p.State), ev)
					c.veth(r, p.Link, "")
					return
				}
			}
		}
		r.add(report.StatusUnknown, report.ConfidenceUnknown,
			fmt.Sprintf("bridge %s: %s has no resolved MAC address and is on none of its veth ports, so poke can't tell where it is", b.Name, nextHop), ev)
		return
	}
	port, found, err := c.v.BridgePortFor(b.Index, n.HardwareAddr)
	switch {
	case err != nil:
		r.add(report.StatusUnknown, report.ConfidenceUnknown, fmt.Sprintf("could not read the forwarding database of bridge %s: %v", b.Name, err), ev)
		return
	case !found:
		r.add(report.StatusUnknown, report.ConfidenceLikely,
			fmt.Sprintf("bridge %s has not learned which port %s (%s) is behind", b.Name, nextHop, n.HardwareAddr), ev)
		return
	}
	ev["port"], ev["port_state"], ev["mac"] = port.Link.Name, port.State, n.HardwareAddr
	if port.State != "forwarding" {
		r.add(report.StatusFail, report.ConfidenceCertain,
			fmt.Sprintf("%s is behind port %s of bridge %s, which is in STP state %s", nextHop, port.Link.Name, b.Name, port.State), ev)
		r.block(fmt.Sprintf("bridge %s port %s, where %s is, is in STP state %s: only forwarding ports pass traffic", b.Name, port.Link.Name, nextHop, port.State),
			"check spanning tree on the bridge (bridge link show); a port stays in listening/learning for the forward delay after it comes up")
		return
	}
	r.add(report.StatusOK, report.ConfidenceCertain,
		fmt.Sprintf("%s is behind port %s of bridge %s (forwarding)", nextHop, port.Link.Name, b.Name), ev)
	if port.Link.Kind == "veth" {
		c.veth(r, port.Link, "")
	}
}

// children finds macvlan/ipvlan interfaces on the egress link that own
// the destination: the parent can't reach them, which is the classic
// "host can't talk to its macvlan containers".
func (c *checker) children(r *Result) {
	kids, err := c.v.LinkChildren(c.link.Index)
	if err != nil {
		return
	}
	for _, k := range kids {
		for _, a := range k.Addrs {
			if a.Addr() != c.dest {
				continue
			}
			ev := peerEvidence(k)
			ev["mode"] = k.Mode
			r.add(report.StatusFail, report.ConfidenceCertain,
				fmt.Sprintf("%s belongs to %s interface %s %s, a child of %s", c.dest, k.Mode, k.Link.Name, c.where(k), c.link.Name), ev)
			kind := strings.Fields(k.Mode)[0]
			mode := "bridge"
			if kind == "ipvlan" {
				mode = "l2"
			}
			r.block(fmt.Sprintf("%s is on %s interface %s, which sits on %s: Linux does not pass traffic between a %s interface and its parent, so this machine can't reach it through %s",
				c.dest, kind, k.Link.Name, c.link.Name, kind, c.link.Name),
				fmt.Sprintf("give this machine its own %s interface on %s (ip link add %s-shim link %s type %s mode %s, with an address and a route to %s through it)",
					kind, c.link.Name, kind, c.link.Name, kind, mode, c.dest))
			return
		}
	}
}
