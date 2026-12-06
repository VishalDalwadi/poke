//go:build linux

package run

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/VishalDalwadi/poke/internal/netnstest"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

func probeIn(t *testing.T, h *netlink.Handle, input string, timeout time.Duration) *report.Report {
	t.Helper()
	p, err := target.Parse(input, target.Options{Timeout: timeout})
	netnstest.Must(t, err)
	return Probe(context.Background(), p, Options{PokeVersion: "test", Net: platform.NewLinux(h)})
}

func TestBlackholeRouteIsTheCause(t *testing.T) {
	netnstest.Run(t, func(h *netlink.Handle) {
		netnstest.VethPair(t, h)
		netnstest.Must(t, h.RouteAdd(&netlink.Route{Dst: netnstest.Net("10.60.0.0/16"), Type: unix.RTN_BLACKHOLE}))
		r := probeIn(t, h, "10.60.0.1:80", time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "blackhole route on this machine (10.60.0.0/16 in table main)") {
			t.Errorf("verdict %s cause %q", r.Verdict, r.Cause)
		}
	})
}

func TestDownInterfaceIsTheCause(t *testing.T) {
	netnstest.Run(t, func(h *netlink.Handle) {
		v0 := netnstest.VethPair(t, h)
		netnstest.Must(t, h.LinkSetDown(v0))
		r := probeIn(t, h, "udp://10.9.0.7:53", time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "veth0 is down") {
			t.Errorf("verdict %s cause %q", r.Verdict, r.Cause)
		}
	})
}

func TestUnansweredARPIsTheCause(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for ARP to fail")
	}
	netnstest.Run(t, func(h *netlink.Handle) {
		v0 := netnstest.VethPair(t, h)
		netnstest.Must(t, h.RouteAdd(&netlink.Route{Dst: netnstest.Net("10.50.0.0/16"), Gw: net.ParseIP("10.9.0.2"), LinkIndex: v0.Attrs().Index}))
		// ARP gives up after 3 probes one second apart.
		r := probeIn(t, h, "10.50.0.1:80", 4*time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "gateway 10.9.0.2 does not answer ARP on veth0") {
			t.Errorf("verdict %s cause %q\nfindings %+v", r.Verdict, r.Cause, r.Findings)
		}
	})
}
