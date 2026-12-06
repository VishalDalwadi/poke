// Package firewall turns what the kernel reported about a flow (nftables
// trace events, eBPF drop events, conntrack entries) into findings that
// name the rule, policy or kernel check responsible.
package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
)

// Input is everything the trace collected.
type Input struct {
	Flow platform.Flow
	// Events and TraceErr come from the firewall tracer. TraceErr set
	// means tracing didn't run.
	Events   []platform.FirewallEvent
	TraceErr error
	// Drops and DropErr come from the drop watcher.
	Drops   []platform.Drop
	DropErr error
	// Conntrack and ConntrackErr come from the conntrack lookup.
	Conntrack    []platform.ConntrackEntry
	ConntrackErr error
	// Skipped is set when tracing was turned off (--no-trace).
	Skipped string
	// IgnorePort is a local port whose packets are left out: the path
	// probe's, whose replies the kernel drops on purpose (no socket).
	IgnorePort uint16
	// IgnoreStrayEchoReplies leaves out echo replies no socket wanted:
	// the ICMP path probe sends from a raw socket, so the kernel's ping
	// code finds no socket for its replies and drops them.
	IgnoreStrayEchoReplies bool
}

// Result is the analysis.
type Result struct {
	Findings []report.Finding
	// Verdict, Cause and Hint are set when a drop on this machine was
	// observed.
	Verdict report.Verdict
	Cause   string
	Hint    string
}

func (r *Result) add(f report.Finding) { r.Findings = append(r.Findings, f) }

func (r *Result) block(cause, hint string) {
	if r.Verdict == "" {
		r.Verdict, r.Cause, r.Hint = report.VerdictBlocked, cause, hint
	}
}

// Analyze explains the collected data.
func Analyze(in Input) Result {
	var res Result
	if in.Skipped != "" {
		res.add(report.Finding{Stage: report.StageFirewall, Status: report.StatusSkipped, Confidence: report.ConfidenceUnknown,
			Summary: "firewall not traced: " + in.Skipped})
		res.add(report.Finding{Stage: report.StageKernel, Status: report.StatusSkipped, Confidence: report.ConfidenceUnknown,
			Summary: "kernel drops not watched: " + in.Skipped})
		return res
	}
	if in.IgnorePort != 0 {
		in.Events = slices.DeleteFunc(slices.Clone(in.Events), func(ev platform.FirewallEvent) bool { return ignored(ev.Packet, in.IgnorePort) })
		in.Drops = slices.DeleteFunc(slices.Clone(in.Drops), func(d platform.Drop) bool { return ignored(d.Packet, in.IgnorePort) })
	}
	if in.IgnoreStrayEchoReplies {
		in.Drops = slices.DeleteFunc(slices.Clone(in.Drops), func(d platform.Drop) bool {
			return d.Reason == "NO_SOCKET" && d.Packet.Direction == platform.Incoming && (d.Packet.ICMPType == 0 || d.Packet.ICMPType == 129)
		})
	}
	firewallFindings(&res, in)
	conntrackFinding(&res, in)
	kernelFindings(&res, in)
	return res
}

// ignored reports whether p belongs to the local port port.
func ignored(p platform.Packet, port uint16) bool {
	if p.Direction == platform.Incoming {
		return p.DstPort == port
	}
	return p.SrcPort == port
}

func endpoint(a netip.Addr, port uint16) string {
	if port == 0 {
		return a.String()
	}
	return netip.AddrPortFrom(a, port).String()
}

func what(dir platform.Direction, f platform.Flow) string {
	if f.Listen {
		if dir == platform.Incoming {
			return fmt.Sprintf("packets poke sent to %s port %d", f.Proto, f.RemotePort)
		}
		return fmt.Sprintf("replies from %s port %d", f.Proto, f.RemotePort)
	}
	if dir == platform.Incoming {
		return "replies from " + endpoint(f.Remote, f.RemotePort)
	}
	return "outgoing packets to " + endpoint(f.Remote, f.RemotePort)
}

// isIptablesNFT guesses whether a table belongs to iptables-nft, which
// creates ip/ip6 tables with the classic names and upper-case chains.
func isIptablesNFT(ev platform.FirewallEvent) bool {
	switch ev.Table {
	case "filter", "nat", "mangle", "raw", "security":
	default:
		return false
	}
	return (ev.Family == "ip" || ev.Family == "ip6") && ev.Chain == strings.ToUpper(ev.Chain)
}

func describe(ev platform.FirewallEvent) string {
	loc := fmt.Sprintf("table %s %s, chain %s", ev.Family, ev.Table, ev.Chain)
	if ev.Kind == "policy" {
		return fmt.Sprintf("the %s policy of chain %s (table %s %s): no rule accepted them first", ev.Verdict, ev.Chain, ev.Family, ev.Table)
	}
	if ev.RuleText != "" {
		return fmt.Sprintf("rule `%s` (%s, handle %d)", ev.RuleText, loc, ev.Handle)
	}
	return fmt.Sprintf("rule handle %d (%s)", ev.Handle, loc)
}

func firewallFindings(res *Result, in Input) {
	if in.TraceErr != nil {
		res.add(report.Finding{Stage: report.StageFirewall, Status: report.StatusUnknown, Confidence: report.ConfidenceUnknown,
			Summary: "could not trace the firewall: " + in.TraceErr.Error(), Evidence: map[string]any{"error": in.TraceErr.Error()}})
		return
	}
	if len(in.Events) == 0 {
		res.add(report.Finding{Stage: report.StageFirewall, Status: report.StatusOK, Confidence: report.ConfidenceLikely,
			Summary: "no nftables chain on this machine saw the traffic, so nothing here filtered it"})
		return
	}

	// The first drop decides a packet's fate; report the first drop per
	// direction, and the chains each direction passed through.
	firstDrop := map[platform.Direction]*platform.FirewallEvent{}
	chains := map[platform.Direction][]string{}
	seen := map[string]bool{}
	for i, ev := range in.Events {
		dir := ev.Packet.Direction
		name := fmt.Sprintf("%s %s/%s", ev.Family, ev.Table, ev.Chain)
		if !seen[string(dir)+name] {
			seen[string(dir)+name] = true
			chains[dir] = append(chains[dir], name)
		}
		if ev.Verdict == "drop" && firstDrop[dir] == nil {
			firstDrop[dir] = &in.Events[i]
		}
	}

	for _, dir := range []platform.Direction{platform.Outgoing, platform.Incoming} {
		ev := firstDrop[dir]
		if ev == nil {
			continue
		}
		action := "drops"
		if strings.Contains(ev.RuleText, "reject") {
			action = "rejects"
		}
		evidence := map[string]any{
			"backend": ev.Backend, "family": ev.Family, "table": ev.Table, "chain": ev.Chain,
			"kind": ev.Kind, "verdict": ev.Verdict, "direction": string(dir),
		}
		if ev.Handle != 0 {
			evidence["handle"] = ev.Handle
		}
		if ev.RuleText != "" {
			evidence["rule"] = ev.RuleText
		}
		past := map[string]string{"drops": "dropped", "rejects": "rejected"}[action]
		summary := fmt.Sprintf("%s %s the %s: %s", ev.Backend, past, what(dir, in.Flow), describe(*ev))
		res.add(report.Finding{Stage: report.StageFirewall, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary: summary, Evidence: evidence})

		hint := fmt.Sprintf("change or remove it; see it with: nft -a list chain %s %s %s", ev.Family, ev.Table, ev.Chain)
		if ev.Kind == "policy" {
			hint = fmt.Sprintf("add a rule to chain %s that accepts this traffic, or change the chain's policy", ev.Chain)
		}
		if isIptablesNFT(*ev) {
			cmd := "iptables"
			if ev.Family == "ip6" {
				cmd = "ip6tables"
			}
			hint = fmt.Sprintf("this is an %s rule; see it with: %s -t %s -S %s", cmd, cmd, ev.Table, ev.Chain)
		}
		res.block(fmt.Sprintf("the firewall on this machine %s the %s: %s", action, what(dir, in.Flow), describe(*ev)), hint)
	}
	if len(firstDrop) > 0 {
		return
	}

	evidence := map[string]any{}
	parts := []string{}
	if c := chains[platform.Outgoing]; len(c) > 0 {
		evidence["outgoing_chains"] = c
		parts = append(parts, "outgoing through "+strings.Join(c, ", "))
	}
	if c := chains[platform.Incoming]; len(c) > 0 {
		evidence["reply_chains"] = c
		parts = append(parts, "replies through "+strings.Join(c, ", "))
	}
	res.add(report.Finding{Stage: report.StageFirewall, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
		Summary: "nftables let the traffic through (" + strings.Join(parts, "; ") + ")", Evidence: evidence})
}

func conntrackFinding(res *Result, in Input) {
	if in.ConntrackErr != nil || len(in.Conntrack) == 0 {
		return
	}
	e := in.Conntrack[0]
	evidence := map[string]any{
		"original": e.OrigSrc.String() + " -> " + e.OrigDst.String(),
		"reply":    e.ReplySrc.String() + " -> " + e.ReplyDst.String(),
		"assured":  e.Assured,
	}
	if e.State != "" {
		evidence["state"] = e.State
	}
	if e.Mark != 0 {
		evidence["mark"] = "0x" + strconv.FormatUint(uint64(e.Mark), 16)
	}
	var nat []string
	if e.ReplySrc != e.OrigDst {
		nat = append(nat, fmt.Sprintf("destination NAT: %s is really %s", e.OrigDst, e.ReplySrc))
	}
	if e.ReplyDst != e.OrigSrc {
		nat = append(nat, fmt.Sprintf("source NAT: it leaves as %s", e.ReplyDst))
	}
	summary := fmt.Sprintf("conntrack tracks %s -> %s", e.OrigSrc, e.OrigDst)
	if e.State != "" {
		summary += " (" + e.State + ")"
	}
	if len(nat) > 0 {
		summary += "; " + strings.Join(nat, "; ")
		evidence["nat"] = nat
	}
	res.add(report.Finding{Stage: report.StageFirewall, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
		Summary: summary, Evidence: evidence})
}

// benign are drop reasons that are normal housekeeping, not a problem
// with the traffic: buffers freed when a socket closes, duplicates, and
// segments for connections that are already gone.
var benign = map[string]bool{
	"SKB_CONSUMED": true, "NOT_DROPPED_YET": true, "QUEUE_PURGE": true, "SOCKET_CLOSE": true,
	"TCP_CLOSE": true, "TCP_RESET": true, "TCP_OLD_DATA": true, "TCP_OLD_ACK": true, "TCP_TOO_OLD_ACK": true,
	"TCP_OLD_SEQUENCE": true, "TCP_OFOMERGE": true, "DUP_FRAG": true,
}

// reasonText explains a kernel drop reason in a sentence fragment and
// says whether it is a cause worth reporting as the verdict. It returns
// "" for benign reasons.
func reasonText(d platform.Drop, flow platform.Flow) (string, bool) {
	if benign[d.Reason] {
		return "", false
	}
	switch d.Reason {
	case "NETFILTER_DROP":
		return "a netfilter rule (nftables or iptables) dropped them", true
	case "IP_RPFILTER":
		return "the reverse path filter (rp_filter) dropped them: they arrived on an interface this machine would not use to reach their sender", true
	case "NO_SOCKET":
		if flow.Listen {
			if d.Packet.Direction == platform.Incoming {
				return fmt.Sprintf("nothing on this machine listens on %s port %d", flow.Proto, flow.RemotePort), true
			}
			return "", false
		}
		if d.Packet.Direction == platform.Incoming {
			return "no socket wanted them: they arrived after poke gave up, or from an address or port it did not expect", false
		}
		return fmt.Sprintf("nothing on this machine listens on %s", endpoint(flow.Remote, flow.RemotePort)), true
	case "NEIGH_FAILED", "NEIGH_QUEUEFULL", "NEIGH_DEAD":
		return "the next hop never answered ARP/NDP", true
	case "IP_NOROUTES", "IP_OUTNOROUTES", "IP_INNOROUTES":
		return "there was no route for them", true
	case "IP_LOCAL_SOURCE", "IP_INVALID_SOURCE", "IP_LOCALNET", "IP_INVALID_DEST", "OTHERHOST":
		return "their addresses are not acceptable here (" + d.Reason + ", a martian or misaddressed packet)", true
	case "BPF_CGROUP_EGRESS":
		return "a cgroup eBPF program dropped them (for example systemd's IPAddressDeny or a container runtime's network policy)", true
	case "SOCKET_FILTER":
		return "a socket filter (BPF attached to the socket) dropped them", true
	case "TC_EGRESS", "TC_INGRESS", "TC_CHAIN_NOTFOUND", "TC_RECLASSIFY_LOOP":
		return "a tc (traffic control) filter dropped them (" + d.Reason + ")", true
	case "QDISC_DROP", "QDISC_OVERLIMIT", "QDISC_CONGESTED", "CAKE_FLOOD", "FQ_BAND_LIMIT", "FQ_HORIZON_LIMIT", "FQ_FLOW_LIMIT":
		return "the interface's queueing discipline dropped them (" + d.Reason + "): congestion or a rate limit", true
	case "SECURITY_HOOK":
		return "a security module (SELinux, AppArmor or another LSM) dropped them", true
	case "XDP":
		return "an XDP program on the interface dropped them", true
	case "IPV6DISABLED":
		return "IPv6 is disabled on the interface", true
	case "TCP_LISTEN_OVERFLOW":
		return "the listening socket's accept queue is full: the service is not accepting connections fast enough", true
	case "PKT_TOO_SMALL", "IP_INHDR", "IP_CSUM", "TCP_CSUM", "UDP_CSUM", "IP_INADDRERRORS":
		return "they were malformed or carried a bad address (" + d.Reason + ")", true
	case "FRAG_REASM_TIMEOUT", "FRAG_TOO_FAR", "PKT_TOO_BIG":
		return "they were too big or badly fragmented (" + d.Reason + "): an MTU problem", true
	case "SOCKET_RCVBUFF", "PROTO_MEM", "SOCKET_BACKLOG":
		return "the receiving socket was out of buffer space (" + d.Reason + ")", true
	case "XFRM_POLICY":
		return "an IPsec (xfrm) policy dropped them", true
	case "NOT_SPECIFIED", "":
		return "the kernel freed them without giving a reason", false
	}
	return "the kernel dropped them (" + d.Reason + ")", true
}

func kernelFindings(res *Result, in Input) {
	if in.DropErr != nil {
		res.add(report.Finding{Stage: report.StageKernel, Status: report.StatusUnknown, Confidence: report.ConfidenceUnknown,
			Summary: "could not watch for kernel drops: " + in.DropErr.Error(), Evidence: map[string]any{"error": in.DropErr.Error()}})
		return
	}
	relevant := 0
	for _, d := range in.Drops {
		if !benign[d.Reason] {
			relevant++
		}
	}
	if relevant == 0 {
		res.add(report.Finding{Stage: report.StageKernel, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
			Summary: "the kernel on this machine dropped none of these packets"})
		return
	}
	type key struct {
		dir    platform.Direction
		reason string
	}
	counts := map[key]int{}
	var order []platform.Drop
	for _, d := range in.Drops {
		if benign[d.Reason] {
			continue
		}
		k := key{d.Packet.Direction, d.Reason}
		if counts[k] == 0 {
			order = append(order, d)
		}
		counts[k]++
	}
	for _, d := range order {
		k := key{d.Packet.Direction, d.Reason}
		text, isCause := reasonText(d, in.Flow)
		evidence := map[string]any{"reason": d.Reason, "direction": string(d.Packet.Direction), "count": counts[k]}
		if d.Location != "" {
			evidence["location"] = d.Location
		}
		if d.Interface != "" {
			evidence["interface"] = d.Interface
		}
		status := report.StatusFail
		if !isCause {
			status = report.StatusWarn
		}
		n := ""
		if counts[k] > 1 {
			n = fmt.Sprintf(" (%d packets)", counts[k])
		}
		res.add(report.Finding{Stage: report.StageKernel, Status: status, Confidence: report.ConfidenceCertain,
			Summary:  fmt.Sprintf("the kernel dropped %s%s: %s", what(d.Packet.Direction, in.Flow), n, text),
			Evidence: evidence})
		if isCause {
			hint := ""
			switch d.Reason {
			case "NETFILTER_DROP":
				hint = "the firewall trace did not attribute this drop; if this machine uses iptables-legacy, check iptables-legacy -S"
			case "NO_SOCKET":
				hint = "start the service, or check which address and port it listens on (ss -ltnup)"
			case "IP_RPFILTER":
				hint = "set net.ipv4.conf.<interface>.rp_filter=2 (loose), or fix the routing so replies come back the way traffic leaves"
			}
			cause := fmt.Sprintf("the kernel on this machine dropped the %s: %s", what(d.Packet.Direction, in.Flow), text)
			if d.Reason == "NO_SOCKET" && d.Packet.Direction == platform.Outgoing {
				cause = text + " (the kernel found no socket for the connection)"
			}
			res.block(cause, hint)
		}
	}
}
