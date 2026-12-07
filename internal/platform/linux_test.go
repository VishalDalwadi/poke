//go:build linux

package platform

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/VishalDalwadi/poke/internal/netnstest"
)

func inNetns(t *testing.T, f func(l *Linux, h *netlink.Handle)) {
	netnstest.Run(t, func(ns netnstest.NS) { f(NewLinuxAt(ns.H, ns.FD), ns.H) })
}

var (
	must     = netnstest.Must
	ipnet    = netnstest.Net
	vethPair = netnstest.VethPair
)

func TestRouteGetUnicastAndPrefix(t *testing.T) {
	inNetns(t, func(l *Linux, h *netlink.Handle) {
		v0 := vethPair(t, h)
		must(t, h.RouteAdd(&netlink.Route{Dst: ipnet("10.50.0.0/16"), Gw: net.ParseIP("10.9.0.2"), LinkIndex: v0.Attrs().Index}))

		r, err := l.RouteGet(netip.MustParseAddr("10.50.1.2"))
		must(t, err)
		if r.Type != RouteUnicast || r.Gateway != netip.MustParseAddr("10.9.0.2") || r.Src != netip.MustParseAddr("10.9.0.1") ||
			r.Prefix != netip.MustParsePrefix("10.50.0.0/16") || r.Table != 254 || r.LinkIndex != v0.Attrs().Index {
			t.Errorf("route %+v", r)
		}

		link, err := l.LinkByIndex(r.LinkIndex)
		must(t, err)
		if link.Name != "veth0" || link.Kind != "veth" || !link.AdminUp || !link.Carrier || link.NoARP {
			t.Errorf("link %+v", link)
		}

		if _, err := l.RouteGet(netip.MustParseAddr("192.0.2.1")); err != ErrNoRoute {
			t.Errorf("no route: err %v, want ErrNoRoute", err)
		}
	})
}

func TestRouteGetRejectRoutes(t *testing.T) {
	inNetns(t, func(l *Linux, h *netlink.Handle) {
		vethPair(t, h)
		must(t, h.RouteAdd(&netlink.Route{Dst: ipnet("10.60.0.0/16"), Type: unix.RTN_BLACKHOLE}))
		must(t, h.RouteAdd(&netlink.Route{Dst: ipnet("10.61.0.0/16"), Type: unix.RTN_PROHIBIT}))
		must(t, h.RouteAdd(&netlink.Route{Dst: ipnet("10.62.0.0/16"), Type: unix.RTN_UNREACHABLE}))
		for ip, want := range map[string]RouteType{"10.60.0.1": RouteBlackhole, "10.61.0.1": RouteProhibit, "10.62.0.1": RouteUnreachable} {
			r, err := l.RouteGet(netip.MustParseAddr(ip))
			if err != nil || r.Type != want || !r.Prefix.Contains(netip.MustParseAddr(ip)) {
				t.Errorf("%s: route %+v err %v, want %s", ip, r, err, want)
			}
		}
	})
}

func TestPolicyRules(t *testing.T) {
	inNetns(t, func(l *Linux, h *netlink.Handle) {
		v0 := vethPair(t, h)
		must(t, h.RouteAdd(&netlink.Route{Dst: ipnet("0.0.0.0/0"), Gw: net.ParseIP("10.9.0.3"), LinkIndex: v0.Attrs().Index, Table: 100}))
		rule := netlink.NewRule()
		rule.Priority, rule.Table, rule.Dst = 1000, 100, ipnet("10.70.0.0/16")
		must(t, h.RuleAdd(rule))
		mark := netlink.NewRule()
		mark.Priority, mark.Table, mark.Mark, mark.Invert = 1001, 100, 0xca6c, true
		must(t, h.RuleAdd(mark))

		r, err := l.RouteGet(netip.MustParseAddr("10.70.0.9"))
		must(t, err)
		if r.Table != 100 || r.Gateway != netip.MustParseAddr("10.9.0.3") {
			t.Errorf("route %+v", r)
		}
		rules, err := l.Rules(false)
		must(t, err)
		found := map[string]bool{}
		for _, ru := range rules {
			found[ru.Selector] = true
		}
		for _, want := range []string{"from all to 10.70.0.0/16 lookup 100", "not from all fwmark 0xca6c lookup 100", "from all lookup main"} {
			if !found[want] {
				t.Errorf("rule %q not found in %v", want, found)
			}
		}
	})
}

func TestNeighborAndConnectedLinks(t *testing.T) {
	inNetns(t, func(l *Linux, h *netlink.Handle) {
		v0 := vethPair(t, h)
		idx := v0.Attrs().Index
		mac, _ := net.ParseMAC("02:00:00:00:00:09")
		must(t, h.NeighAdd(&netlink.Neigh{LinkIndex: idx, IP: net.ParseIP("10.9.0.9"), HardwareAddr: mac, State: netlink.NUD_PERMANENT}))

		n, err := l.Neighbor(idx, netip.MustParseAddr("10.9.0.9"))
		if err != nil || n.State != NeighPermanent || n.HardwareAddr != "02:00:00:00:00:09" {
			t.Errorf("neighbor %+v err %v", n, err)
		}
		n, err = l.Neighbor(idx, netip.MustParseAddr("10.9.0.77"))
		if err != nil || n.State != NeighNone {
			t.Errorf("missing neighbor %+v err %v", n, err)
		}

		must(t, h.LinkSetDown(v0))
		if _, err := l.RouteGet(netip.MustParseAddr("10.9.0.5")); err != ErrNoRoute {
			t.Errorf("route via a down link: err %v, want ErrNoRoute", err)
		}
		links, err := l.ConnectedLinks(netip.MustParseAddr("10.9.0.5"))
		if err != nil || len(links) != 1 || links[0].Name != "veth0" || links[0].AdminUp {
			t.Errorf("connected links %+v err %v", links, err)
		}
	})
}

func TestCheckReplyPathStrictRPFilter(t *testing.T) {
	inNetns(t, func(l *Linux, h *netlink.Handle) {
		v0 := vethPair(t, h)
		// 10.70.0.0/16 is routed via dummy1 (a second veth pair). A reply
		// from 10.70.0.9 arriving on veth0 instead fails the strict reverse
		// path check; arriving on dummy1 it passes.
		must(t, h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "dummy1"}, PeerName: "dummy1p"}))
		d1, _ := h.LinkByName("dummy1")
		d1p, _ := h.LinkByName("dummy1p")
		must(t, h.LinkSetUp(d1))
		must(t, h.LinkSetUp(d1p))
		time.Sleep(100 * time.Millisecond)
		netnstest.Addr(t, h, d1, "10.8.0.1/24")
		must(t, h.RouteAdd(&netlink.Route{Dst: ipnet("10.70.0.0/16"), Gw: net.ParseIP("10.8.0.2"), LinkIndex: d1.Attrs().Index}))
		for _, f := range []string{"all", "veth0", "dummy1"} {
			must(t, os.WriteFile("/proc/sys/net/ipv4/conf/"+f+"/rp_filter", []byte("1"), 0o644))
		}
		local, remote := netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("10.70.0.9")
		if err := l.CheckReplyPath(local, remote, v0.Attrs().Index); err != ErrReplyFiltered {
			t.Errorf("reply on veth0: err %v, want ErrReplyFiltered", err)
		}
		if err := l.CheckReplyPath(netip.MustParseAddr("10.8.0.1"), remote, d1.Attrs().Index); err != nil {
			t.Errorf("reply on dummy1: err %v, want nil", err)
		}
		must(t, os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte("0"), 0o644))
		must(t, os.WriteFile("/proc/sys/net/ipv4/conf/veth0/rp_filter", []byte("0"), 0o644))
		if err := l.CheckReplyPath(local, remote, v0.Attrs().Index); err != nil {
			t.Errorf("rp_filter off: err %v, want nil", err)
		}
	})
}

func TestRouteGetFollowsSourceRouting(t *testing.T) {
	inNetns(t, func(l *Linux, h *netlink.Handle) {
		v0 := vethPair(t, h)
		must(t, h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "alt0"}, PeerName: "alt1"}))
		a0, _ := h.LinkByName("alt0")
		a1, _ := h.LinkByName("alt1")
		must(t, h.LinkSetUp(a0))
		must(t, h.LinkSetUp(a1))
		time.Sleep(100 * time.Millisecond)
		netnstest.Addr(t, h, a0, "10.8.0.1/24")
		// Main routes 10.70.0.0/16 via veth0, picking source 10.9.0.1; a
		// rule for that source sends it to table 200, via alt0. A connect()
		// redoes the lookup with the chosen source, so traffic really
		// leaves by alt0.
		must(t, h.RouteAdd(&netlink.Route{Dst: ipnet("10.70.0.0/16"), Gw: net.ParseIP("10.9.0.3"), LinkIndex: v0.Attrs().Index}))
		must(t, h.RouteAdd(&netlink.Route{Dst: ipnet("10.70.0.0/16"), Gw: net.ParseIP("10.8.0.2"), LinkIndex: a0.Attrs().Index, Table: 200}))
		rule := netlink.NewRule()
		rule.Priority, rule.Table, rule.Src = 1000, 200, ipnet("10.9.0.1/32")
		must(t, h.RuleAdd(rule))
		r, err := l.RouteGet(netip.MustParseAddr("10.70.0.9"))
		must(t, err)
		if r.LinkIndex != a0.Attrs().Index || r.Table != 200 {
			t.Errorf("route %+v, want table 200 via alt0", r)
		}
	})
}
