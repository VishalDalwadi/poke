package listen

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/VishalDalwadi/poke/internal/firewall"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/workload"
)

// result is the analysis of one conversation.
type result struct {
	findings []report.Finding
	verdict  report.Verdict
	cause    string
	hint     string
	next     string
}

func (r *result) add(stage report.Stage, st report.Status, conf report.Confidence, summary string, ev map[string]any) {
	r.findings = append(r.findings, report.Finding{Stage: stage, Status: st, Confidence: conf, Summary: summary, Evidence: ev})
}

func (r *result) set(v report.Verdict, cause, hint string) {
	if r.verdict == "" {
		r.verdict, r.cause, r.hint = v, cause, hint
	}
}

func (s *Session) what() string {
	if s.opts.Proto == "icmp" {
		return "ICMP echo requests"
	}
	return fmt.Sprintf("%s packets to port %d", s.opts.Proto, s.opts.Port)
}

func (s *Session) analyze(r *report.Report, events []platform.FirewallEvent, drops []platform.Drop) {
	convs := s.convs()
	if len(convs) == 0 {
		took := time.Since(s.started).Round(time.Second)
		r.Add(report.Finding{Stage: report.StageInterface, Status: report.StatusFail, Confidence: report.ConfidenceUnknown,
			Summary: fmt.Sprintf("no poke %s arrived in %s", s.what(), took)})
		r.Verdict = report.VerdictUnreachableUnknown
		r.Cause = fmt.Sprintf("no poke %s arrived on this machine while it listened: they are dropped before it, or take another path; dropped elsewhere, no data", s.what())
		r.Hint = "check that poke <target> ran while this listened, and that this machine is on its path (the hops poke <target> lists)"
		r.MarkFirstFailure()
		return
	}
	var last result
	for _, c := range convs {
		res := s.analyzeConv(c, len(convs) > 1, events, drops)
		for _, f := range res.findings {
			r.Add(f)
		}
		last = res
	}
	r.Verdict, r.Cause, r.Hint, r.NextCommand = last.verdict, last.cause, last.hint, last.next
	r.MarkFirstFailure()
}

func (s *Session) isLocal(a netip.Addr) bool {
	rt, err := s.nw.RouteGet(a)
	return err == nil && rt.Type == platform.RouteLocal
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Session) analyzeConv(c *conv, many bool, events []platform.FirewallEvent, drops []platform.Drop) result {
	var res result
	pre := ""
	if many {
		pre = "from " + c.peer.String() + ": "
	}
	add := func(stage report.Stage, st report.Status, conf report.Confidence, summary string, ev map[string]any) {
		res.add(stage, st, conf, pre+summary, ev)
	}

	// What arrived.
	ifaces := map[string]int{}
	arrived, forwardable, maxTTL, forwarded := 0, 0, 0, 0
	markers := map[string]bool{}
	var flows []string
	var outIface string
	var outKey flowKey
	var replies []reply
	var errs []icmpErr
	for _, f := range c.flows {
		for i, n := range f.in {
			ifaces[i] += n
		}
		arrived += f.arrived
		forwardable += f.forwardable
		maxTTL = max(maxTTL, f.maxTTL)
		if f.marker != "" {
			markers[f.marker] = true
		}
		flows = append(flows, f.key.String())
		if f.forwarded > 0 {
			forwarded += f.forwarded
			outIface, outKey = f.outIface, f.outKey
		}
		replies = append(replies, f.replies...)
		errs = append(errs, f.errs...)
	}
	inNames := keys(ifaces)
	markText := "unmarked (matched by --all)"
	if len(markers) > 0 {
		markText = "marked by " + strings.Join(keys(markers), ", ")
	}
	ev := map[string]any{"source": c.peer.String(), "destination": c.dst.String(), "interfaces": inNames, "packets": arrived, "max_ttl_left": maxTTL, "flows": flows}
	st, conf := report.StatusOK, report.ConfidenceCertain
	if markers[markSYNSeq] && !markers[markSYN] {
		st, conf = report.StatusWarn, report.ConfidenceLikely
	}
	add(report.StageInterface, st, conf,
		fmt.Sprintf("poke's %s from %s arrived on %s (%d packets, TTL left up to %d; %s)", s.what(), c.peer, strings.Join(inNames, ", "), arrived, maxTTL, markText), ev)

	// The firewall and kernel, for this source's packets.
	var evs []platform.FirewallEvent
	for _, e := range events {
		if e.Packet.Src == c.peer || e.Packet.Dst == c.peer {
			evs = append(evs, e)
		}
	}
	ttlOne := false
	for _, f := range c.flows {
		ttlOne = ttlOne || f.arrived > f.forwardable
	}
	var drs []platform.Drop
	for _, d := range drops {
		if d.Packet.Src != c.peer && d.Packet.Dst != c.peer {
			continue
		}
		// The path probe's packets that arrive with TTL 1 are dropped
		// with time exceeded; that is how it works, not a problem.
		if ttlOne && d.Reason == "IP_INHDR" && d.Location == "ip_forward" {
			continue
		}
		drs = append(drs, d)
	}
	local := s.isLocal(c.dst)
	if !local {
		s.forwardingOff(&res, c, add, inNames)
	}
	in := firewall.Input{Flow: s.tflow, Events: evs, TraceErr: s.traceErr, Drops: drs, DropErr: s.dropErr}
	if s.opts.NoTrace {
		in.Skipped = "--no-trace given"
	}
	fw := firewall.Analyze(in)
	res.findings = append(res.findings, fw.Findings...)
	if fw.Verdict != "" {
		res.set(fw.Verdict, fw.Cause, fw.Hint)
	}

	// ICMP errors this machine sent about the packets, other than the
	// time exceeded the path probe's last steps get.
	for _, e := range errs {
		if !e.outgoing || isTimeExceeded(e) {
			continue
		}
		add(report.StageFirewall, report.StatusFail, report.ConfidenceCertain,
			fmt.Sprintf("this machine rejected them with %s (sent to %s via %s)", e.what, c.peer, e.iface),
			map[string]any{"icmp_type": e.typ, "icmp_code": e.code})
		res.set(report.VerdictBlocked, fmt.Sprintf("this machine rejects poke's %s from %s with %s", s.what(), c.peer, e.what),
			"the firewall findings name the rule when tracing ran; otherwise check nft list ruleset or iptables -S")
		break
	}

	if local {
		s.destination(&res, c, add, ifaces, replies)
	} else {
		s.forwarder(&res, c, add, inNames, forwardable, forwarded, outIface, outKey, replies, errs)
	}
	return res
}

type addFunc func(stage report.Stage, st report.Status, conf report.Confidence, summary string, ev map[string]any)

func (s *Session) destination(res *result, c *conv, add addFunc, ifaces map[string]int, replies []reply) {
	if s.opts.Proto != "icmp" {
		ls, err := s.listeners()
		var match []platform.Listener
		for _, l := range ls {
			if a := l.Addr.Addr(); a.IsUnspecified() || a.Unmap() == c.dst {
				match = append(match, l)
			}
		}
		switch {
		case err != nil:
			add(report.StageApp, report.StatusUnknown, report.ConfidenceUnknown, "could not list listening sockets: "+err.Error(), nil)
		case len(match) == 0:
			ev := map[string]any{}
			if len(ls) > 0 {
				var other []string
				for _, l := range ls {
					other = append(other, l.Addr.String())
				}
				ev["listening_elsewhere"] = other
			}
			add(report.StageApp, report.StatusFail, report.ConfidenceCertain,
				fmt.Sprintf("nothing listens on %s", netip.AddrPortFrom(c.dst, s.opts.Port)), ev)
			res.set(report.VerdictBlocked, fmt.Sprintf("poke's packets reach this machine, but nothing listens on %s port %d at %s", s.opts.Proto, s.opts.Port, c.dst),
				"start the service, or check which address and port it listens on (ss -ltnup)")
		default:
			for _, l := range match {
				if l.Workload != "" {
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					l.Workload = workload.Describe(ctx, s.opts.Namer, l.Workload)
					cancel()
				}
				add(report.StageApp, report.StatusOK, report.ConfidenceCertain, describeListener(l), listenerEvidence(l))
			}
		}
	}

	kinds := map[string]bool{}
	var via []string
	for _, r := range replies {
		if r.outgoing {
			kinds[r.kind] = true
			via = append(via, r.iface)
		}
	}
	good := kinds["tcp SYN-ACK"] || kinds["icmp echo reply"]
	for k := range kinds {
		if strings.HasPrefix(k, "udp") {
			good = true
		}
	}
	switch {
	case good:
		add(report.StageApp, report.StatusOK, report.ConfidenceCertain,
			fmt.Sprintf("this machine answered %s with %s via %s", c.peer, strings.Join(keys(kinds), ", "), strings.Join(dedup(via), ", ")), nil)
		res.set(report.VerdictReachable, fmt.Sprintf("poke's %s from %s arrive and are answered (%s)", s.what(), c.peer, strings.Join(keys(kinds), ", ")), "")
	case kinds["tcp RST"]:
		add(report.StageApp, report.StatusFail, report.ConfidenceCertain, fmt.Sprintf("this machine answered %s with RST: the port is closed", c.peer), nil)
		res.set(report.VerdictBlocked, fmt.Sprintf("this machine refuses tcp port %d (RST): nothing accepts connections there", s.opts.Port),
			"start the service, or check which address and port it listens on (ss -ltnup)")
	default:
		add(report.StageApp, report.StatusFail, report.ConfidenceCertain, fmt.Sprintf("this machine sent no reply to %s", c.peer), nil)
		res.set(report.VerdictUnreachableUnknown, fmt.Sprintf("poke's %s from %s arrive, but this machine sent no reply and no trace says why", s.what(), c.peer),
			"for UDP, the service may ignore payloads it doesn't understand; otherwise run with root so the firewall and kernel can be traced")
	}

	// Which way do replies leave? If not the way the packets came in, a
	// stateful firewall or reverse path filter on the way back may drop
	// them.
	if rt, err := s.nw.RouteGet(c.peer); err == nil && rt.LinkIndex != 0 {
		out := s.ifname(rt.LinkIndex)
		ev := map[string]any{"reply_interface": out, "arrival_interfaces": keys(ifaces)}
		if rt.Gateway.IsValid() {
			ev["gateway"] = rt.Gateway.String()
		}
		if _, ok := ifaces[out]; ok {
			add(report.StageRoute, report.StatusOK, report.ConfidenceCertain, fmt.Sprintf("replies to %s leave via %s, the interface its packets came in on", c.peer, out), ev)
		} else {
			add(report.StageRoute, report.StatusWarn, report.ConfidenceLikely,
				fmt.Sprintf("replies to %s leave via %s, but its packets came in on %s: asymmetric routing, which a stateful firewall or reverse path filter on the way back may drop", c.peer, out, strings.Join(keys(ifaces), ", ")), ev)
		}
	}
}

// forwardingOff checks that the interfaces the packets came in on forward.
func (s *Session) forwardingOff(res *result, c *conv, add addFunc, inNames []string) {
	if fw, ok := s.nw.(platform.Forwarding); ok {
		for _, i := range inNames {
			on, err := fw.Forwarding(i, c.dst.Is6())
			if err != nil || on {
				continue
			}
			fam := "ipv4"
			if c.dst.Is6() {
				fam = "ipv6"
			}
			add(report.StageRoute, report.StatusFail, report.ConfidenceCertain,
				fmt.Sprintf("IP forwarding is off on %s (net.%s.conf.%s.forwarding = 0)", i, fam, i), nil)
			res.set(report.VerdictBlocked, fmt.Sprintf("this machine is not the destination (%s) and does not forward: IP forwarding is off on %s", c.dst, i),
				fmt.Sprintf("sysctl -w net.%s.conf.%s.forwarding=1 (and net.%s.conf.all.forwarding=1)", fam, i, fam))
		}
	}
}

func (s *Session) forwarder(res *result, c *conv, add addFunc, inNames []string, forwardable, forwarded int, outIface string, outKey flowKey, replies []reply, errs []icmpErr) {
	rt, err := s.nw.RouteGet(c.dst)
	switch {
	case err != nil:
		add(report.StageRoute, report.StatusFail, report.ConfidenceCertain, fmt.Sprintf("this machine has no route to %s: %v", c.dst, err), nil)
		res.set(report.VerdictBlocked, fmt.Sprintf("this machine forwards for %s but has no route to %s", c.peer, c.dst), "add a route to it")
	default:
		via := ""
		if rt.Gateway.IsValid() {
			via = " via " + rt.Gateway.String()
		}
		add(report.StageRoute, report.StatusOK, report.ConfidenceCertain, fmt.Sprintf("route to %s:%s dev %s (%s)", c.dst, via, s.ifname(rt.LinkIndex), rt.Type), nil)
	}

	switch {
	case forwarded > 0:
		nat := ""
		ev := map[string]any{"interface": outIface, "as": outKey.String()}
		for _, f := range c.flows {
			if f.forwarded > 0 && f.outKey != f.key {
				nat = fmt.Sprintf(", rewritten by NAT from %s to %s", f.key, f.outKey)
				ev["nat"] = true
			}
		}
		add(report.StageInterface, report.StatusOK, report.ConfidenceCertain,
			fmt.Sprintf("forwarded %d of them via %s%s", forwarded, outIface, nat), ev)
	case forwardable == 0:
		add(report.StageInterface, report.StatusUnknown, report.ConfidenceCertain,
			"every packet arrived with TTL 1 (the last steps of the path probe), so there was nothing to forward", nil)
	default:
		add(report.StageInterface, report.StatusFail, report.ConfidenceCertain,
			fmt.Sprintf("none of the %d packets that could go on was forwarded", forwardable), nil)
		res.set(report.VerdictUnreachableUnknown, fmt.Sprintf("this machine received poke's %s from %s for %s but did not forward them, and no trace says why", s.what(), c.peer, c.dst),
			"run with root so the firewall and kernel can be traced (poke doctor)")
	}

	for _, e := range errs {
		if e.outgoing || isTimeExceeded(e) {
			continue
		}
		add(report.StagePath, report.StatusFail, report.ConfidenceCertain,
			fmt.Sprintf("%s answered the forwarded packets with %s", e.from, e.what), map[string]any{"icmp_type": e.typ, "icmp_code": e.code})
		res.set(report.VerdictBlocked, fmt.Sprintf("this machine forwards poke's %s, and %s answers them with %s", s.what(), e.from, e.what),
			fmt.Sprintf("run poke listen on %s", e.from))
		break
	}

	back, on := map[string]bool{}, map[string]bool{}
	for _, r := range replies {
		if r.outgoing {
			on[r.kind] = true
		} else {
			back[r.kind] = true
		}
	}
	if forwarded == 0 {
		return
	}
	listenNext := fmt.Sprintf("poke %s", s.command())
	switch {
	case len(back) > 0 && len(on) > 0:
		add(report.StagePath, report.StatusOK, report.ConfidenceCertain,
			fmt.Sprintf("replies came back (%s) and were forwarded on to %s", strings.Join(keys(back), ", "), c.peer), nil)
		res.set(report.VerdictReachable, fmt.Sprintf("this machine forwards poke's %s from %s to %s, and the replies back", s.what(), c.peer, c.dst), "")
	case len(back) > 0:
		add(report.StagePath, report.StatusFail, report.ConfidenceCertain,
			fmt.Sprintf("replies came back (%s) but were not forwarded on to %s", strings.Join(keys(back), ", "), c.peer), nil)
		res.set(report.VerdictBlocked, fmt.Sprintf("replies to %s arrive on this machine but are not forwarded back", c.peer),
			"check the FORWARD rules for the reply direction, and conntrack state")
	default:
		add(report.StagePath, report.StatusUnknown, report.ConfidenceUnknown,
			"nothing came back: the packets are dropped beyond this machine, or the destination did not answer; dropped elsewhere, no data", nil)
		res.set(report.VerdictUnreachableUnknown,
			fmt.Sprintf("this machine forwards poke's %s via %s, but nothing comes back; dropped elsewhere, no data", s.what(), outIface),
			"run "+listenNext+" on the next machine toward "+c.dst.String())
		res.next = listenNext
	}
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func (s *Session) listeners() ([]platform.Listener, error) {
	sk, ok := s.nw.(platform.Sockets)
	if !ok {
		return nil, platform.ErrUnsupported
	}
	return sk.Listeners(s.opts.Proto, s.opts.Port)
}

func describeListener(l platform.Listener) string {
	if l.PID == 0 {
		return fmt.Sprintf("a %s socket listens on %s (owner not found)", l.Proto, l.Addr)
	}
	who := fmt.Sprintf("%s (pid %d", l.Comm, l.PID)
	if l.Exe != "" {
		who += ", " + l.Exe
	}
	if l.Workload != "" {
		who += ", " + l.Workload
	}
	return fmt.Sprintf("%s) listens on %s", who, l.Addr)
}

func listenerEvidence(l platform.Listener) map[string]any {
	ev := map[string]any{"addr": l.Addr.String(), "proto": l.Proto}
	if l.PID != 0 {
		ev["pid"], ev["exe"], ev["comm"] = l.PID, l.Exe, l.Comm
	}
	if l.Workload != "" {
		ev["workload"] = l.Workload
	}
	return ev
}
