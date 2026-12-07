// Package localpath is the local half of the pipeline: which route the
// kernel picks for the destination (after policy rules), the egress
// interface's state, and whether the next hop answers ARP/NDP.
package localpath

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
)

const mainTable = 254

// Result is the outcome of the local path checks.
type Result struct {
	Findings []report.Finding
	// Verdict and Cause are set when a check found a cause that stops the
	// traffic on this machine.
	Verdict report.Verdict
	Cause   string
	Hint    string
	// Route and Link are what the kernel chose, for later stages. Link is
	// zero if the route has no egress interface.
	Route platform.Route
	Link  platform.Link
}

// Blocked reports whether a local cause stops the traffic.
func (r *Result) Blocked() bool { return r.Verdict != "" }

func (r *Result) add(f report.Finding) { r.Findings = append(r.Findings, f) }

func (r *Result) block(cause, hint string) {
	if r.Verdict == "" {
		r.Verdict, r.Cause, r.Hint = report.VerdictBlocked, cause, hint
	}
}

// Check runs the route and interface checks for dst.
func Check(n platform.Net, dst netip.Addr) Result {
	var res Result
	route, err := n.RouteGet(dst)
	switch {
	case errors.Is(err, platform.ErrUnsupported):
		res.add(report.Finding{Stage: report.StageRoute, Status: report.StatusSkipped, Confidence: report.ConfidenceUnknown,
			Summary: "route checks are not supported on this platform yet"})
		return res
	case errors.Is(err, platform.ErrNoRoute):
		if down, ok := downConnectedLink(n, dst); ok {
			res.add(report.Finding{Stage: report.StageRoute, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
				Summary:  fmt.Sprintf("no route to %s: %s, which is on that network, is down", dst, down.Name),
				Evidence: map[string]any{"destination": dst.String(), "interface": down.Name, "admin_up": down.AdminUp, "carrier": down.Carrier}})
			res.block(fmt.Sprintf("%s is on the network of %s, but %s is down, so the kernel removed its routes", down.Name, dst, down.Name),
				fmt.Sprintf("bring it up: ip link set %s up", down.Name))
			return res
		}
		res.add(report.Finding{Stage: report.StageRoute, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary:  fmt.Sprintf("no route to %s", dst),
			Evidence: map[string]any{"destination": dst.String()}})
		res.block(fmt.Sprintf("this machine has no route to %s: none of the routing tables its policy rules consult covers it", dst),
			fmt.Sprintf("add a route that covers %s, or a default route", dst))
		return res
	case err != nil:
		res.add(report.Finding{Stage: report.StageRoute, Status: report.StatusUnknown, Confidence: report.ConfidenceUnknown,
			Summary: "could not look up the route: " + err.Error(), Evidence: map[string]any{"error": err.Error()}})
		return res
	}
	res.Route = route

	evidence := routeEvidence(route)
	if route.Type == platform.RouteLocal {
		// The kernel reports local routes oddly (often as table main); the
		// table and rule add nothing here.
		delete(evidence, "table")
		delete(evidence, "protocol")
	} else if rule, ok := selectingRule(n, route); ok {
		evidence["rule"] = fmt.Sprintf("%d: %s", rule.Priority, rule.Selector)
	}
	where := fmt.Sprintf("table %s", platform.TableName(route.Table))
	if route.Prefix.IsValid() {
		where = fmt.Sprintf("%s in %s", route.Prefix, where)
	}

	switch route.Type {
	case platform.RouteLocal:
		res.add(report.Finding{Stage: report.StageRoute, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
			Summary: fmt.Sprintf("%s is an address of this machine; the traffic never leaves it", dst), Evidence: evidence})
		return res
	case platform.RouteBlackhole, platform.RouteUnreachable, platform.RouteProhibit:
		effect := map[platform.RouteType]string{
			platform.RouteBlackhole:   "discards the traffic silently",
			platform.RouteUnreachable: "rejects the traffic with 'network unreachable'",
			platform.RouteProhibit:    "rejects the traffic with 'administratively prohibited'",
		}[route.Type]
		res.add(report.Finding{Stage: report.StageRoute, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary: fmt.Sprintf("the route for %s is a %s route (%s)", dst, route.Type, where), Evidence: evidence})
		res.block(fmt.Sprintf("a %s route on this machine (%s) %s", route.Type, where, effect),
			"remove the route if it is not intended, or add a more specific route for the destination")
		return res
	}

	link, err := n.LinkByIndex(route.LinkIndex)
	if err != nil {
		res.add(report.Finding{Stage: report.StageRoute, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
			Summary: routeSummary(dst, route, "", where), Evidence: evidence})
		res.add(report.Finding{Stage: report.StageInterface, Status: report.StatusUnknown, Confidence: report.ConfidenceUnknown,
			Summary: fmt.Sprintf("could not read interface %d: %v", route.LinkIndex, err)})
		return res
	}
	res.Link = link
	evidence["interface"] = link.Name
	summary := routeSummary(dst, route, link.Name, where)
	if r, ok := evidence["rule"]; ok && route.Table != mainTable {
		summary += fmt.Sprintf(", chosen by rule %q", r)
	}
	res.add(report.Finding{Stage: report.StageRoute, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
		Summary: summary, Evidence: evidence})

	checkLink(&res, n, link, route)
	checkReplyPath(&res, n, route, link)
	return res
}

// checkReplyPath predicts whether the reverse path filter lets replies in
// on the interface the traffic leaves by. Policy routing can make the
// reverse lookup pick another interface, and strict rp_filter then drops
// every reply.
func checkReplyPath(res *Result, n platform.Net, route platform.Route, link platform.Link) {
	rc, ok := n.(platform.ReplyPathChecker)
	if !ok || route.Type != platform.RouteUnicast || !route.Src.IsValid() || res.Blocked() {
		return
	}
	err := rc.CheckReplyPath(route.Src, route.Dst, link.Index)
	if !errors.Is(err, platform.ErrReplyFiltered) {
		return
	}
	res.add(report.Finding{Stage: report.StageRoute, Status: report.StatusFail, Confidence: report.ConfidenceLikely,
		Summary:  fmt.Sprintf("replies from %s arriving on %s would fail the reverse path filter", route.Dst, link.Name),
		Evidence: map[string]any{"interface": link.Name, "reply_from": route.Dst.String(), "reply_to": route.Src.String()}})
	res.block(fmt.Sprintf("traffic to %s leaves by %s, but this machine would route traffic to %s some other way, so the reverse path filter (rp_filter) drops the replies when they arrive on %s",
		route.Dst, link.Name, route.Dst, link.Name),
		fmt.Sprintf("set net.ipv4.conf.%s.rp_filter=2 (loose), or add a policy rule so the reverse lookup also uses this route", link.Name))
}

// downConnectedLink finds an interface that is down and has an address on
// dst's network.
func downConnectedLink(n platform.Net, dst netip.Addr) (platform.Link, bool) {
	links, err := n.ConnectedLinks(dst)
	if err != nil {
		return platform.Link{}, false
	}
	for _, l := range links {
		if !l.AdminUp {
			return l, true
		}
	}
	return platform.Link{}, false
}

func routeEvidence(r platform.Route) map[string]any {
	e := map[string]any{
		"type":     string(r.Type),
		"table":    platform.TableName(r.Table),
		"protocol": r.Protocol,
	}
	if r.Prefix.IsValid() {
		e["prefix"] = r.Prefix.String()
	}
	if r.Gateway.IsValid() {
		e["gateway"] = r.Gateway.String()
	}
	if r.Src.IsValid() {
		e["source"] = r.Src.String()
	}
	if r.MTU != 0 {
		e["route_mtu"] = r.MTU
	}
	return e
}

func routeSummary(dst netip.Addr, r platform.Route, dev, where string) string {
	var b strings.Builder
	b.WriteString(dst.String())
	if r.Gateway.IsValid() {
		b.WriteString(" via " + r.Gateway.String())
	}
	if dev != "" {
		b.WriteString(" dev " + dev)
	}
	if r.Src.IsValid() {
		b.WriteString(" src " + r.Src.String())
	}
	if !r.Gateway.IsValid() {
		b.WriteString(", on-link")
	}
	fmt.Fprintf(&b, " (%s)", where)
	return b.String()
}

// selectingRule finds the first policy rule that would send an unmarked,
// locally generated packet to the route's table. It is a best effort
// reconstruction for the explanation: the kernel's own lookup already
// decided the route.
func selectingRule(n platform.Net, route platform.Route) (platform.Rule, bool) {
	rules, err := n.Rules(route.Dst.Is6())
	if err != nil {
		return platform.Rule{}, false
	}
	for _, r := range rules {
		match := (!r.Src.IsValid() || (route.Src.IsValid() && r.Src.Contains(route.Src))) &&
			(!r.Dst.IsValid() || r.Dst.Contains(route.Dst)) &&
			r.Mark == 0 && // our packets carry no fwmark
			(r.IifName == "" || r.IifName == "lo") &&
			r.OifName == ""
		if r.Invert {
			match = !match
		}
		if !match {
			continue
		}
		if r.Action != "lookup" {
			return platform.Rule{}, false
		}
		if r.Table == route.Table {
			return r, true
		}
		// A rule with suppress_prefixlength may have declined its table;
		// keep looking. Without it, the first matching lookup rule whose
		// table has a route wins, which we can't see here, so keep looking
		// for the table the kernel actually used.
	}
	return platform.Rule{}, false
}

func checkLink(res *Result, n platform.Net, link platform.Link, route platform.Route) {
	evidence := map[string]any{
		"name":     link.Name,
		"kind":     link.Kind,
		"state":    string(link.State),
		"mtu":      link.MTU,
		"admin_up": link.AdminUp,
		"carrier":  link.Carrier,
	}
	if link.Master != "" {
		evidence["master"] = link.Master
	}
	if route.Dst.Is4() {
		if rp, err := n.RPFilter(link.Name); err == nil {
			evidence["rp_filter"] = map[int]string{0: "off", 1: "strict", 2: "loose"}[rp]
		}
	}

	switch {
	case !link.AdminUp:
		res.add(report.Finding{Stage: report.StageInterface, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary: fmt.Sprintf("%s is administratively down", link.Name), Evidence: evidence})
		res.block(fmt.Sprintf("the egress interface %s is down", link.Name), fmt.Sprintf("bring it up: ip link set %s up", link.Name))
		return
	case !link.Carrier && (link.State == platform.LinkDown || link.State == platform.LinkLowerLayerDown):
		why := "the cable is unplugged, the switch port is down, or the underlying device is down"
		switch link.Kind {
		case "veth":
			why = "its veth peer is down or in a namespace that is gone"
		case "bridge":
			why = "no port of the bridge is up"
		}
		res.add(report.Finding{Stage: report.StageInterface, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary: fmt.Sprintf("%s is up but has no carrier", link.Name), Evidence: evidence})
		res.block(fmt.Sprintf("the egress interface %s has no carrier: %s", link.Name, why), "")
		return
	}

	desc := kindName(link.Kind)
	if link.Master != "" {
		desc += ", in " + link.Master
	}
	res.add(report.Finding{Stage: report.StageInterface, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
		Summary: fmt.Sprintf("%s is up (%s, mtu %d)", link.Name, desc, link.MTU), Evidence: evidence})
}

func kindName(kind string) string {
	switch kind {
	case "device", "":
		return "physical or virtual NIC"
	case "wireguard":
		return "WireGuard"
	case "veth":
		return "veth pair"
	case "tun":
		return "tun/tap"
	}
	return kind
}

// CheckNeighbor reports the state of the next hop's ARP/NDP entry. Run it
// after traffic has been sent, so the kernel has tried to resolve it. It
// returns false when there is nothing to check (no-ARP links, local or
// reject routes).
func CheckNeighbor(n platform.Net, res *Result) bool {
	if res.Link.Index == 0 || res.Link.NoARP || res.Route.Type != platform.RouteUnicast {
		return false
	}
	hop := res.Route.Gateway
	role := "gateway"
	if !hop.IsValid() {
		hop, role = res.Route.Dst, "destination (on-link)"
	}
	neigh, err := n.Neighbor(res.Link.Index, hop)
	if err != nil {
		return false
	}
	proto := "ARP"
	if hop.Is6() {
		proto = "NDP"
	}
	evidence := map[string]any{"next_hop": hop.String(), "role": role, "state": string(neigh.State), "interface": res.Link.Name}
	if neigh.HardwareAddr != "" {
		evidence["mac"] = neigh.HardwareAddr
	}
	f := report.Finding{Stage: report.StageInterface, Evidence: evidence}
	switch neigh.State {
	case platform.NeighFailed:
		f.Status, f.Confidence = report.StatusFail, report.ConfidenceCertain
		f.Summary = fmt.Sprintf("the %s %s did not answer %s on %s", role, hop, proto, res.Link.Name)
		res.add(f)
		res.block(fmt.Sprintf("the %s %s does not answer %s on %s, so nothing can be sent to it", role, hop, proto, res.Link.Name),
			fmt.Sprintf("check that %s is up and on the same network (VLAN, subnet) as %s", hop, res.Link.Name))
	case platform.NeighIncomplete:
		f.Status, f.Confidence = report.StatusUnknown, report.ConfidenceLikely
		f.Summary = fmt.Sprintf("%s for the %s %s is still unanswered", proto, role, hop)
		res.add(f)
	case platform.NeighNone:
		f.Status, f.Confidence = report.StatusUnknown, report.ConfidenceUnknown
		f.Summary = fmt.Sprintf("no %s entry for the %s %s", proto, role, hop)
		res.add(f)
	default:
		f.Status, f.Confidence = report.StatusOK, report.ConfidenceCertain
		f.Summary = fmt.Sprintf("the %s %s is at %s (%s)", role, hop, neigh.HardwareAddr, neigh.State)
		res.add(f)
	}
	return true
}
