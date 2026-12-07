//go:build linux

package platform

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Default returns the platform implementation for this OS.
func Default() Net { return NewLinux() }

// Linux implements Net, FirewallTracer, DropWatcher and Conntrack with
// netlink, nftables tracing and eBPF.
type Linux struct {
	h *netlink.Handle
	// NSFD is the network namespace to work in, -1 for the current one.
	NSFD int
	// ProcRoot is prepended to /proc paths; empty means "/".
	ProcRoot string
}

// NewLinux returns a Linux implementation for the current network
// namespace.
func NewLinux() *Linux {
	return &Linux{h: &netlink.Handle{}, NSFD: -1}
}

// NewLinuxAt returns a Linux implementation working in the network
// namespace nsFD through handle h.
func NewLinuxAt(h *netlink.Handle, nsFD int) *Linux {
	return &Linux{h: h, NSFD: nsFD}
}

func family(ipv6 bool) int {
	if ipv6 {
		return netlink.FAMILY_V6
	}
	return netlink.FAMILY_V4
}

func toAddr(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

func toPrefix(n *net.IPNet) netip.Prefix {
	if n == nil {
		return netip.Prefix{}
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(toAddr(n.IP), ones)
}

func routeType(t int) RouteType {
	switch t {
	case unix.RTN_UNICAST:
		return RouteUnicast
	case unix.RTN_LOCAL:
		return RouteLocal
	case unix.RTN_BLACKHOLE:
		return RouteBlackhole
	case unix.RTN_UNREACHABLE:
		return RouteUnreachable
	case unix.RTN_PROHIBIT:
		return RouteProhibit
	case unix.RTN_THROW:
		return RouteThrow
	}
	return RouteOther
}

// RouteGet implements Net.
func (l *Linux) RouteGet(dst netip.Addr) (Route, error) { return l.RouteGetMark(dst, 0) }

// RouteGetMark implements MarkedRouter.
func (l *Linux) RouteGetMark(dst netip.Addr, mark uint32) (Route, error) {
	routes, err := l.h.RouteGetWithOptions(dst.AsSlice(), &netlink.RouteGetOptions{Mark: mark})
	if err != nil {
		// Reject routes make RTM_GETROUTE fail with an errno matching the
		// route type: EINVAL for blackhole, EACCES for prohibit and
		// EHOSTUNREACH for unreachable. A missing route gives ENETUNREACH.
		// Look for a reject route covering dst before calling it missing.
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EACCES) ||
			errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
			if r, ok := l.findRejectRoute(dst); ok {
				return r, nil
			}
		}
		if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
			return Route{}, ErrNoRoute
		}
		return Route{}, fmt.Errorf("route get %s: %w", dst, err)
	}
	if len(routes) == 0 {
		return Route{}, ErrNoRoute
	}
	nr := routes[0]
	// connect() and sendto() look the route up again once the source
	// address is chosen, so source-based policy rules apply to the real
	// traffic. Do the same.
	if nr.Src != nil && nr.Type == unix.RTN_UNICAST {
		if again, err := l.h.RouteGetWithOptions(dst.AsSlice(), &netlink.RouteGetOptions{SrcAddr: nr.Src, Mark: mark}); err == nil && len(again) > 0 {
			src, proto := nr.Src, nr.Protocol
			nr = again[0]
			if nr.Src == nil {
				nr.Src = src
			}
			if nr.Protocol == 0 {
				nr.Protocol = proto
			}
		}
	}
	r := Route{
		Dst:       dst,
		Type:      routeType(nr.Type),
		Table:     nr.Table,
		Gateway:   toAddr(nr.Gw),
		Src:       toAddr(nr.Src),
		LinkIndex: nr.LinkIndex,
		MTU:       nr.MTU,
		Protocol:  nr.Protocol.String(),
	}
	r.Prefix = l.matchPrefix(dst, nr.Table, nr.LinkIndex)
	return r, nil
}

// matchPrefix finds the most specific route in table that covers dst.
// RTM_GETROUTE reports the destination itself, not the route that matched.
func (l *Linux) matchPrefix(dst netip.Addr, table, linkIndex int) netip.Prefix {
	routes, err := l.h.RouteListFiltered(family(dst.Is6()), &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return netip.Prefix{}
	}
	best := netip.Prefix{}
	for _, r := range routes {
		p := toPrefix(r.Dst)
		if !p.IsValid() {
			p = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
			if dst.Is6() {
				p = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
			}
		}
		if !p.Contains(dst) || (linkIndex != 0 && r.LinkIndex != 0 && r.LinkIndex != linkIndex) {
			continue
		}
		if !best.IsValid() || p.Bits() > best.Bits() {
			best = p
		}
	}
	return best
}

// findRejectRoute looks for a blackhole, unreachable or prohibit route
// covering dst in any table, preferring the most specific.
func (l *Linux) findRejectRoute(dst netip.Addr) (Route, bool) {
	routes, err := l.h.RouteListFiltered(family(dst.Is6()), &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return Route{}, false
	}
	var best *netlink.Route
	var bestPrefix netip.Prefix
	for i, r := range routes {
		t := routeType(r.Type)
		if t != RouteBlackhole && t != RouteUnreachable && t != RouteProhibit {
			continue
		}
		p := toPrefix(r.Dst)
		if !p.IsValid() {
			p = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
			if dst.Is6() {
				p = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
			}
		}
		if p.Contains(dst) && (best == nil || p.Bits() > bestPrefix.Bits()) {
			best, bestPrefix = &routes[i], p
		}
	}
	if best == nil {
		return Route{}, false
	}
	return Route{Dst: dst, Type: routeType(best.Type), Table: best.Table, Prefix: bestPrefix, Protocol: best.Protocol.String()}, true
}

// Rules implements Net.
func (l *Linux) Rules(ipv6 bool) ([]Rule, error) {
	rules, err := l.h.RuleList(family(ipv6))
	if err != nil {
		return nil, err
	}
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		rule := Rule{
			Priority:          r.Priority,
			Table:             r.Table,
			SuppressPrefixlen: r.SuppressPrefixlen,
			Invert:            r.Invert,
			Src:               toPrefix(r.Src),
			Dst:               toPrefix(r.Dst),
			IifName:           r.IifName,
			OifName:           r.OifName,
			Action:            "lookup",
		}
		if r.Mark != 0 {
			rule.Mark = r.Mark
			if r.Mask != nil {
				rule.Mask = *r.Mask
			} else {
				rule.Mask = 0xffffffff
			}
		}
		switch r.Type {
		case unix.FR_ACT_BLACKHOLE:
			rule.Action = "blackhole"
		case unix.FR_ACT_UNREACHABLE:
			rule.Action = "unreachable"
		case unix.FR_ACT_PROHIBIT:
			rule.Action = "prohibit"
		}
		rule.Selector = selector(rule)
		out = append(out, rule)
	}
	return out, nil
}

func selector(r Rule) string {
	var b strings.Builder
	if r.Invert {
		b.WriteString("not ")
	}
	if r.Src.IsValid() {
		b.WriteString("from " + r.Src.String())
	} else {
		b.WriteString("from all")
	}
	if r.Dst.IsValid() {
		b.WriteString(" to " + r.Dst.String())
	}
	if r.Mark != 0 {
		fmt.Fprintf(&b, " fwmark %#x", r.Mark)
		if r.Mask != 0xffffffff {
			fmt.Fprintf(&b, "/%#x", r.Mask)
		}
	}
	if r.IifName != "" {
		b.WriteString(" iif " + r.IifName)
	}
	if r.OifName != "" {
		b.WriteString(" oif " + r.OifName)
	}
	if r.Action == "lookup" {
		b.WriteString(" lookup " + TableName(r.Table))
	} else {
		b.WriteString(" " + r.Action)
	}
	if r.SuppressPrefixlen >= 0 {
		fmt.Fprintf(&b, " suppress_prefixlength %d", r.SuppressPrefixlen)
	}
	return b.String()
}

// LinkByIndex implements Net.
func (l *Linux) LinkByIndex(index int) (Link, error) {
	nl, err := l.h.LinkByIndex(index)
	if err != nil {
		return Link{}, err
	}
	a := nl.Attrs()
	link := Link{
		Index:   a.Index,
		Name:    a.Name,
		Kind:    nl.Type(),
		AdminUp: a.Flags&net.FlagUp != 0,
		Carrier: a.RawFlags&unix.IFF_LOWER_UP != 0,
		State:   LinkState(strings.ToLower(a.OperState.String())),
		MTU:     a.MTU,
		NoARP:   a.RawFlags&unix.IFF_NOARP != 0 || a.Flags&net.FlagLoopback != 0 || a.Flags&net.FlagPointToPoint != 0,
	}
	if tt, ok := nl.(*netlink.Tuntap); ok {
		link.Kind = "tun"
		if tt.Mode == netlink.TUNTAP_MODE_TAP {
			link.Kind = "tap"
		}
	}
	if a.MasterIndex != 0 {
		if m, err := l.h.LinkByIndex(a.MasterIndex); err == nil {
			link.Master = m.Attrs().Name
		}
	}
	return link, nil
}

// Neighbor implements Net.
func (l *Linux) Neighbor(linkIndex int, addr netip.Addr) (Neighbor, error) {
	neighs, err := l.h.NeighList(linkIndex, family(addr.Is6()))
	if err != nil {
		return Neighbor{}, err
	}
	for _, n := range neighs {
		if toAddr(n.IP) != addr {
			continue
		}
		return Neighbor{Addr: addr, State: neighState(n.State), HardwareAddr: n.HardwareAddr.String()}, nil
	}
	return Neighbor{Addr: addr, State: NeighNone}, nil
}

func neighState(s int) NeighState {
	switch {
	case s&netlink.NUD_PERMANENT != 0:
		return NeighPermanent
	case s&netlink.NUD_NOARP != 0:
		return NeighNoARP
	case s&netlink.NUD_REACHABLE != 0:
		return NeighReachable
	case s&netlink.NUD_STALE != 0:
		return NeighStale
	case s&netlink.NUD_DELAY != 0:
		return NeighDelay
	case s&netlink.NUD_PROBE != 0:
		return NeighProbe
	case s&netlink.NUD_INCOMPLETE != 0:
		return NeighIncomplete
	case s&netlink.NUD_FAILED != 0:
		return NeighFailed
	}
	return NeighNone
}

// ConnectedLinks implements Net.
func (l *Linux) ConnectedLinks(addr netip.Addr) ([]Link, error) {
	addrs, err := l.h.AddrList(nil, family(addr.Is6()))
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var out []Link
	for _, a := range addrs {
		if seen[a.LinkIndex] || !toPrefix(a.IPNet).Masked().Contains(addr) {
			continue
		}
		seen[a.LinkIndex] = true
		if link, err := l.LinkByIndex(a.LinkIndex); err == nil {
			out = append(out, link)
		}
	}
	return out, nil
}

// RPFilter implements Net.
func (l *Linux) RPFilter(linkName string) (int, error) {
	read := func(name string) (int, error) {
		b, err := os.ReadFile(l.ProcRoot + "/proc/sys/net/ipv4/conf/" + name + "/rp_filter")
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(string(b)))
	}
	all, err := read("all")
	if err != nil {
		return 0, err
	}
	iface, err := read(linkName)
	if err != nil {
		return 0, err
	}
	return max(all, iface), nil
}

// CheckReplyPath implements ReplyPathChecker. It asks the kernel for the
// input route of a reply (`ip route get <local> from <remote> iif <dev>`),
// which runs the same reverse path check as a real packet. The kernel
// answers EXDEV, or EINVAL on newer kernels, when rp_filter rejects it; an
// EINVAL is only taken as a reverse path failure when the reverse lookup
// (as the kernel does it: no mark, uid 0) leaves by another interface.
func (l *Linux) CheckReplyPath(local, remote netip.Addr, linkIndex int) error {
	link, err := l.h.LinkByIndex(linkIndex)
	if err != nil {
		return err
	}
	_, err = l.h.RouteGetWithOptions(local.AsSlice(), &netlink.RouteGetOptions{
		SrcAddr: remote.AsSlice(),
		Iif:     link.Attrs().Name,
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, syscall.EXDEV):
		return ErrReplyFiltered
	case errors.Is(err, syscall.EINVAL):
		uid := uint32(0)
		rev, rerr := l.h.RouteGetWithOptions(remote.AsSlice(), &netlink.RouteGetOptions{SrcAddr: local.AsSlice(), UID: &uid})
		if rerr != nil || len(rev) == 0 || rev[0].LinkIndex != linkIndex {
			return ErrReplyFiltered
		}
	}
	return err
}

// Forwarding implements Forwarding.
func (l *Linux) Forwarding(linkName string, ipv6 bool) (bool, error) {
	fam := "ipv4"
	if ipv6 {
		fam = "ipv6"
	}
	b, err := os.ReadFile(l.ProcRoot + "/proc/sys/net/" + fam + "/conf/" + linkName + "/forwarding")
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(b)) != "0", nil
}
