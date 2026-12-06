//go:build linux

// Package netnstest runs tests inside a fresh Linux network namespace, so
// they can build real topologies (veth pairs, routes, rules) without
// touching the host. Tests using it are skipped when not run as root.
package netnstest

import (
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// NS is a network namespace created for a test.
type NS struct {
	// H is a netlink handle bound to the namespace.
	H *netlink.Handle
	// FD is the namespace's file descriptor.
	FD int
}

// Run calls f on a locked OS thread that is inside a new, empty network
// namespace with lo up. Sockets opened by f on that goroutine live in the
// namespace. f must not start goroutines that open sockets.
func Run(t *testing.T, f func(ns NS)) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		orig.Close()
		runtime.UnlockOSThread()
		t.Skipf("can't create a network namespace: %v", err)
	}
	defer func() {
		// Only unlock the thread if we got back to the original namespace;
		// otherwise let it die with the goroutine.
		if netns.Set(orig) == nil {
			runtime.UnlockOSThread()
		}
		ns.Close()
		orig.Close()
	}()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	lo, err := h.LinkByName("lo")
	Must(t, err)
	Must(t, h.LinkSetUp(lo))
	f(NS{H: h, FD: int(ns)})
}

// Must fails the test on error.
func Must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Addr adds an address in CIDR form to a link.
func Addr(t *testing.T, h *netlink.Handle, link netlink.Link, cidr string) {
	t.Helper()
	a, err := netlink.ParseAddr(cidr)
	Must(t, err)
	Must(t, h.AddrAdd(link, a))
}

// Net parses a CIDR into a *net.IPNet.
func Net(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return n
}

// VethPair creates veth0 with 10.9.0.1/24 and its peer veth1 without an
// address, brings both up, waits for carrier and returns veth0. Nothing
// answers ARP for other addresses on 10.9.0.0/24.
func VethPair(t *testing.T, h *netlink.Handle) netlink.Link {
	t.Helper()
	Must(t, h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}))
	v0, err := h.LinkByName("veth0")
	Must(t, err)
	v1, err := h.LinkByName("veth1")
	Must(t, err)
	Addr(t, h, v0, "10.9.0.1/24")
	Must(t, h.LinkSetUp(v0))
	Must(t, h.LinkSetUp(v1))
	for range 100 {
		l, err := h.LinkByName("veth0")
		if err == nil && l.Attrs().RawFlags&unix.IFF_LOWER_UP != 0 {
			// Give IPv4 a moment to install the connected route.
			time.Sleep(20 * time.Millisecond)
			return l
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("veth0 never got carrier")
	return nil
}
