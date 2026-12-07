//go:build linux

package run

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/VishalDalwadi/poke/internal/netnstest"
	"github.com/VishalDalwadi/poke/internal/report"
)

func findings(r *report.Report, stage report.Stage) string {
	var b strings.Builder
	for _, f := range r.Findings {
		if f.Stage == stage {
			b.WriteString(string(f.Status) + ": " + f.Summary + "\n")
		}
	}
	return b.String()
}

func listenIn(t *testing.T, ns, home netnstest.NS, addr string) {
	t.Helper()
	ns.Do(home, func() {
		ln, err := net.Listen("tcp", addr)
		netnstest.Must(t, err)
		t.Cleanup(func() { ln.Close() })
	})
}

func TestTunnelUp(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		tn := netnstest.NewTunnel(t, ns, 0)
		listenIn(t, tn.Server, ns, "10.99.0.2:9000")
		r := probeIn(t, ns, "10.99.0.2:9000", 4*time.Second)
		tf := findings(r, report.StageTunnel)
		if r.Verdict != report.VerdictReachable || !strings.Contains(tf, "ok: WireGuard "+tn.C.Name+" sends 10.99.0.2 to peer") ||
			!strings.Contains(tf, "ok: the tunnel to peer") || !strings.Contains(tf, "outer path: 10.2.0.2 via 10.1.0.2") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, tf)
		}
		if strings.Contains(tf, "warn") || strings.Contains(tf, "fail") {
			t.Errorf("unexpected tunnel findings:\n%s", tf)
		}
	})
}

func TestTunnelNoPeerForDestination(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		tn := netnstest.NewTunnel(t, ns, 0)
		netnstest.Must(t, ns.H.RouteAdd(&netlink.Route{Dst: netnstest.Net("10.98.0.0/24"), LinkIndex: tn.C.Link.Attrs().Index}))
		r := probeIn(t, ns, "10.98.0.5:80", 2*time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "no peer there has it in its AllowedIPs") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, findings(r, report.StageTunnel))
		}
	})
}

func TestTunnelOuterPathDropped(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		tn := netnstest.NewTunnel(t, ns, 0)
		nftIn(t, tn.Router, ns, "table inet f { chain pass { type filter hook forward priority 0; udp dport 51820 drop; }; }")
		r := probeIn(t, ns, "10.99.0.2:9000", 4*time.Second)
		if r.Verdict != report.VerdictUnreachableUnknown || !strings.Contains(r.Cause, "sent handshake initiations to peer") ||
			!strings.Contains(r.Cause, "Outer path: goes dark after hop 1 (10.1.0.2)") || r.NextCommand != "poke listen --proto udp --port 51820" {
			t.Errorf("verdict %s cause %q next %q\n%s", r.Verdict, r.Cause, r.NextCommand, findings(r, report.StageTunnel))
		}
	})
}

func TestTunnelOuterPathRejected(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		tn := netnstest.NewTunnel(t, ns, 0)
		nftIn(t, tn.Router, ns, "table inet f { chain pass { type filter hook forward priority 0; udp dport 51820 reject with icmpx admin-prohibited; }; }")
		r := probeIn(t, ns, "10.99.0.2:9000", 4*time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "on the outer path, hop 1 (10.1.0.2) rejected udp/51820 to 10.2.0.2") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, findings(r, report.StageTunnel))
		}
	})
}

func TestTunnelEndpointNotListening(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		netnstest.NewTunnel(t, ns, 51999)
		r := probeIn(t, ns, "10.99.0.2:9000", 4*time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "nothing listens on UDP port 51999") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, findings(r, report.StageTunnel))
		}
	})
}

func TestTunnelMTUTooBigForOuterPath(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		tn := netnstest.NewTunnel(t, ns, 0)
		for _, end := range []struct {
			ns   netnstest.NS
			name string
		}{{tn.Router, "b1"}, {tn.Server, "c0"}} {
			l, err := end.ns.H.LinkByName(end.name)
			netnstest.Must(t, err)
			netnstest.Must(t, end.ns.H.LinkSetMTU(l, 1400))
		}
		listenIn(t, tn.Server, ns, "10.99.0.2:9000")
		r := probeIn(t, ns, "10.99.0.2:9000", 4*time.Second)
		tf := findings(r, report.StageTunnel)
		if r.Verdict != report.VerdictReachable || !strings.Contains(tf, "warn: the outer path MTU is 1400 (hop 1, 10.1.0.2, said so)") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, tf)
		}
	})
}

func TestTunnelRoutingLoop(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		tn := netnstest.NewTunnel(t, ns, 0)
		netnstest.Must(t, ns.H.RouteAdd(&netlink.Route{Dst: netnstest.Net("10.2.0.2/32"), LinkIndex: tn.C.Link.Attrs().Index}))
		r := probeIn(t, ns, "10.99.0.2:9000", 3*time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "routing loop: the route to the WireGuard endpoint 10.2.0.2 goes into "+tn.C.Name) {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, findings(r, report.StageTunnel))
		}
	})
}
