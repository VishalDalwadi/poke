//go:build linux

package run

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/VishalDalwadi/poke/internal/netnstest"
	"github.com/VishalDalwadi/poke/internal/report"
)

func TestContainerBehindBridge(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		br := netnstest.Bridge(t, ns, "10.88.0.1/24")
		c1 := netnstest.AttachContainer(t, ns, br, "vc1", "10.88.0.2/24", "10.88.0.1")
		netnstest.AttachContainer(t, ns, br, "vc2", "10.88.0.3/24", "10.88.0.1")
		listenIn(t, c1.NS, ns, "10.88.0.2:80")
		r := probeIn(t, ns, "10.88.0.2:80", 2*time.Second)
		vf := findings(r, report.StageVirtual)
		if r.Verdict != report.VerdictReachable || !strings.Contains(vf, "10.88.0.2 is behind port vc1 of bridge br0 (forwarding)") ||
			!strings.Contains(vf, fmt.Sprintf("veth vc1 leads to eth0 in netns of pid %d (sleep", c1.PID)) {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, vf)
		}
	})
}

func TestContainerInterfaceDown(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for ARP to fail")
	}
	netnstest.Run(t, func(ns netnstest.NS) {
		br := netnstest.Bridge(t, ns, "10.88.0.1/24")
		c1 := netnstest.AttachContainer(t, ns, br, "vc1", "10.88.0.2/24", "10.88.0.1")
		netnstest.AttachContainer(t, ns, br, "vc2", "10.88.0.3/24", "10.88.0.1")
		eth, err := c1.H.LinkByName("eth0")
		netnstest.Must(t, err)
		netnstest.Must(t, c1.H.LinkSetDown(eth))
		r := probeIn(t, ns, "10.88.0.2:80", 4*time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "the other end of veth vc1 (eth0 in netns of pid") || !strings.Contains(r.Cause, "is down") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, findings(r, report.StageVirtual))
		}
	})
}

func TestMacvlanChildUnreachableFromParent(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for ARP to fail")
	}
	netnstest.Run(t, func(ns netnstest.NS) {
		// m0 is the parent; its veth peer gives it carrier.
		other := netnstest.Peer(t)
		netnstest.Must(t, ns.H.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "m0"}, PeerName: "m1", PeerNamespace: netlink.NsFd(other.FD)}))
		m0, err := ns.H.LinkByName("m0")
		netnstest.Must(t, err)
		netnstest.Addr(t, ns.H, m0, "10.77.0.1/24")
		netnstest.Must(t, ns.H.LinkSetUp(m0))
		m1, err := other.H.LinkByName("m1")
		netnstest.Must(t, err)
		netnstest.Must(t, other.H.LinkSetUp(m1))

		box := netnstest.Peer(t)
		netnstest.Must(t, ns.H.LinkAdd(&netlink.Macvlan{LinkAttrs: netlink.LinkAttrs{Name: "mv0", ParentIndex: m0.Attrs().Index}, Mode: netlink.MACVLAN_MODE_BRIDGE}))
		mv, err := ns.H.LinkByName("mv0")
		netnstest.Must(t, err)
		netnstest.Must(t, ns.H.LinkSetNsFd(mv, box.FD))
		mv, err = box.H.LinkByName("mv0")
		netnstest.Must(t, err)
		netnstest.Addr(t, box.H, mv, "10.77.0.5/24")
		netnstest.Must(t, box.H.LinkSetUp(mv))
		time.Sleep(100 * time.Millisecond)

		r := probeIn(t, ns, "10.77.0.5:80", 4*time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "10.77.0.5 is on macvlan interface mv0, which sits on m0") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, findings(r, report.StageVirtual))
		}
	})
}
