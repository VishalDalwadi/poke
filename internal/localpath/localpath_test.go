package localpath

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
)

type fakeNet struct {
	route     platform.Route
	routeErr  error
	rules     []platform.Rule
	links     map[int]platform.Link
	neigh     map[netip.Addr]platform.Neighbor
	connected []platform.Link
	rp        int
	replyErr  error
}

func (f *fakeNet) CheckReplyPath(netip.Addr, netip.Addr, int) error { return f.replyErr }

func (f *fakeNet) RouteGet(netip.Addr) (platform.Route, error) { return f.route, f.routeErr }
func (f *fakeNet) Rules(bool) ([]platform.Rule, error)         { return f.rules, nil }
func (f *fakeNet) LinkByIndex(i int) (platform.Link, error)    { return f.links[i], nil }
func (f *fakeNet) RPFilter(string) (int, error)                { return f.rp, nil }
func (f *fakeNet) ConnectedLinks(netip.Addr) ([]platform.Link, error) {
	return f.connected, nil
}
func (f *fakeNet) Neighbor(_ int, a netip.Addr) (platform.Neighbor, error) {
	if n, ok := f.neigh[a]; ok {
		return n, nil
	}
	return platform.Neighbor{Addr: a, State: platform.NeighNone}, nil
}

var (
	dst  = netip.MustParseAddr("10.20.0.5")
	gw   = netip.MustParseAddr("192.168.1.1")
	src  = netip.MustParseAddr("192.168.1.10")
	eth0 = platform.Link{Index: 2, Name: "eth0", Kind: "device", AdminUp: true, Carrier: true, State: platform.LinkUp, MTU: 1500}
	wg0  = platform.Link{Index: 5, Name: "wg0", Kind: "wireguard", AdminUp: true, Carrier: true, State: platform.LinkUnknown, MTU: 1420, NoARP: true}
)

func viaEth0() *fakeNet {
	return &fakeNet{
		route: platform.Route{Dst: dst, Type: platform.RouteUnicast, Table: 254, Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: gw, Src: src, LinkIndex: 2},
		rules: []platform.Rule{{Priority: 0, Table: 255, Action: "lookup", Selector: "from all lookup local"}, {Priority: 32766, Table: 254, Action: "lookup", Selector: "from all lookup main"}},
		links: map[int]platform.Link{2: eth0, 5: wg0},
	}
}

func stages(res Result) map[report.Stage][]report.Finding {
	m := map[report.Stage][]report.Finding{}
	for _, f := range res.Findings {
		m[f.Stage] = append(m[f.Stage], f)
	}
	return m
}

func TestHealthyPath(t *testing.T) {
	n := viaEth0()
	n.neigh = map[netip.Addr]platform.Neighbor{gw: {Addr: gw, State: platform.NeighReachable, HardwareAddr: "02:00:00:00:00:01"}}
	res := Check(n, dst)
	if res.Blocked() {
		t.Fatalf("blocked: %s", res.Cause)
	}
	route := stages(res)[report.StageRoute][0]
	if route.Summary != "10.20.0.5 via 192.168.1.1 dev eth0 src 192.168.1.10 (0.0.0.0/0 in table main)" {
		t.Errorf("route summary %q", route.Summary)
	}
	if route.Evidence["rule"] != "32766: from all lookup main" {
		t.Errorf("rule %v", route.Evidence["rule"])
	}
	if !CheckNeighbor(n, &res) || res.Blocked() {
		t.Fatal("neighbour check")
	}
	last := res.Findings[len(res.Findings)-1]
	if last.Status != report.StatusOK || !strings.Contains(last.Summary, "02:00:00:00:00:01") {
		t.Errorf("neighbour finding %+v", last)
	}
}

func TestNoRoute(t *testing.T) {
	res := Check(&fakeNet{routeErr: platform.ErrNoRoute}, dst)
	if !res.Blocked() || !strings.Contains(res.Cause, "no route to 10.20.0.5") {
		t.Errorf("cause %q", res.Cause)
	}
}

func TestNoRouteBecauseLinkDown(t *testing.T) {
	down := eth0
	down.AdminUp, down.Carrier, down.State = false, false, platform.LinkDown
	res := Check(&fakeNet{routeErr: platform.ErrNoRoute, connected: []platform.Link{down}}, dst)
	if !res.Blocked() || !strings.Contains(res.Cause, "eth0 is down") || !strings.Contains(res.Hint, "ip link set eth0 up") {
		t.Errorf("cause %q hint %q", res.Cause, res.Hint)
	}
}

func TestRejectRoutes(t *testing.T) {
	for typ, want := range map[platform.RouteType]string{
		platform.RouteBlackhole:   "discards the traffic silently",
		platform.RouteUnreachable: "network unreachable",
		platform.RouteProhibit:    "administratively prohibited",
	} {
		n := &fakeNet{route: platform.Route{Dst: dst, Type: typ, Table: 254, Prefix: netip.MustParsePrefix("10.20.0.0/16")}}
		res := Check(n, dst)
		if !res.Blocked() || !strings.Contains(res.Cause, want) || !strings.Contains(res.Cause, "10.20.0.0/16 in table main") {
			t.Errorf("%s: cause %q", typ, res.Cause)
		}
	}
}

func TestPolicyRoutingIntoWireGuard(t *testing.T) {
	n := viaEth0()
	n.route = platform.Route{Dst: dst, Type: platform.RouteUnicast, Table: 51820, Prefix: netip.MustParsePrefix("0.0.0.0/0"), Src: netip.MustParseAddr("10.99.0.2"), LinkIndex: 5}
	n.rules = []platform.Rule{
		{Priority: 0, Table: 255, Action: "lookup", Selector: "from all lookup local"},
		{Priority: 32764, Table: 254, Action: "lookup", SuppressPrefixlen: 0, Selector: "from all lookup main suppress_prefixlength 0"},
		{Priority: 32765, Table: 51820, Action: "lookup", Invert: true, Mark: 0xca6c, Mask: 0xffffffff, Selector: "not from all fwmark 0xca6c lookup 51820"},
		{Priority: 32766, Table: 254, Action: "lookup", Selector: "from all lookup main"},
	}
	res := Check(n, dst)
	route := stages(res)[report.StageRoute][0]
	if !strings.Contains(route.Summary, "dev wg0") || !strings.Contains(route.Summary, `chosen by rule "32765: not from all fwmark 0xca6c lookup 51820"`) {
		t.Errorf("route summary %q", route.Summary)
	}
	iface := stages(res)[report.StageInterface][0]
	if !strings.Contains(iface.Summary, "WireGuard") {
		t.Errorf("interface summary %q", iface.Summary)
	}
	if CheckNeighbor(n, &res) {
		t.Error("neighbour check should skip no-ARP links")
	}
}

func TestLinkProblems(t *testing.T) {
	n := viaEth0()
	l := eth0
	l.AdminUp = false
	n.links[2] = l
	if res := Check(n, dst); !res.Blocked() || !strings.Contains(res.Cause, "eth0 is down") {
		t.Errorf("admin down: %q", res.Cause)
	}

	l = eth0
	l.Kind, l.Carrier, l.State = "veth", false, platform.LinkLowerLayerDown
	n.links[2] = l
	if res := Check(n, dst); !res.Blocked() || !strings.Contains(res.Cause, "veth peer is down") {
		t.Errorf("no carrier: %q", res.Cause)
	}
}

func TestNeighborFailed(t *testing.T) {
	n := viaEth0()
	n.neigh = map[netip.Addr]platform.Neighbor{gw: {Addr: gw, State: platform.NeighFailed}}
	res := Check(n, dst)
	CheckNeighbor(n, &res)
	if !res.Blocked() || !strings.Contains(res.Cause, "gateway 192.168.1.1 does not answer ARP on eth0") {
		t.Errorf("cause %q", res.Cause)
	}
}

func TestUnsupported(t *testing.T) {
	res := Check(&fakeNet{routeErr: platform.ErrUnsupported}, dst)
	if res.Blocked() || len(res.Findings) != 1 || res.Findings[0].Status != report.StatusSkipped {
		t.Errorf("%+v", res)
	}
}

func TestReplyPathFiltered(t *testing.T) {
	n := viaEth0()
	n.replyErr = platform.ErrReplyFiltered
	res := Check(n, dst)
	if !res.Blocked() || !strings.Contains(res.Cause, "reverse path filter (rp_filter) drops the replies when they arrive on eth0") || !strings.Contains(res.Hint, "rp_filter=2") {
		t.Errorf("cause %q hint %q", res.Cause, res.Hint)
	}
	n.replyErr = nil
	if res := Check(n, dst); res.Blocked() {
		t.Errorf("blocked without a reply path problem: %q", res.Cause)
	}
}
