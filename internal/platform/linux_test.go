//go:build linux

package platform

import (
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/VishalDalwadi/poke/internal/netnstest"
)

func inNetns(t *testing.T, f func(l *Linux, h *netlink.Handle)) {
	netnstest.Run(t, func(h *netlink.Handle) { f(NewLinux(h), h) })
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
