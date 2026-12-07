//go:build linux

// Package netnstest runs tests inside a fresh Linux network namespace, so
// they can build real topologies (veth pairs, routes, rules) without
// touching the host. Tests using it are skipped when not run as root.
package netnstest

import (
	"net"
	"os"
	"os/exec"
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

// Peer creates another network namespace with lo up, without moving the
// calling thread into it. Call it from inside Run. The namespace goes away
// when the test ends.
func Peer(t *testing.T) NS {
	t.Helper()
	cur, err := netns.Get()
	Must(t, err)
	defer cur.Close()
	ns, err := netns.New()
	if err != nil {
		t.Fatalf("create a network namespace: %v", err)
	}
	if err := netns.Set(cur); err != nil {
		// The thread is stuck in the wrong namespace; nothing else in
		// the test can be trusted.
		panic(err)
	}
	h, err := netlink.NewHandleAt(ns)
	Must(t, err)
	t.Cleanup(func() {
		h.Close()
		ns.Close()
	})
	lo, err := h.LinkByName("lo")
	Must(t, err)
	Must(t, h.LinkSetUp(lo))
	return NS{H: h, FD: int(ns)}
}

// Do runs f with the calling thread in ns, then moves it back to home.
// Sockets f opens stay in ns; programs it starts run in ns.
func (ns NS) Do(home NS, f func()) {
	if err := netns.Set(netns.NsHandle(ns.FD)); err != nil {
		panic(err)
	}
	defer func() {
		if err := netns.Set(netns.NsHandle(home.FD)); err != nil {
			panic(err)
		}
	}()
	f()
}

// Sysctl writes a sysctl in ns, such as "net/ipv4/ip_forward".
func (ns NS) Sysctl(t *testing.T, home NS, key, value string) {
	t.Helper()
	ns.Do(home, func() {
		Must(t, os.WriteFile("/proc/sys/"+key, []byte(value), 0o644))
	})
}

// Routed is a client, a router and a server:
//
//	client 10.1.0.1/24 (a0) -- (b0) 10.1.0.2/24 router 10.2.0.1/24 (b1) -- (c0) 10.2.0.2/24 server
//
// The client and server route everything through the router, which
// forwards. Call it from inside Run: the namespace Run created is the
// client.
type Routed struct {
	Client, Router, Server NS
}

// NewRouted builds the topology.
func NewRouted(t *testing.T, client NS) Routed {
	t.Helper()
	r := Routed{Client: client, Router: Peer(t), Server: Peer(t)}
	pair(t, client, "a0", "10.1.0.1/24", r.Router, "b0", "10.1.0.2/24")
	pair(t, r.Router, "b1", "10.2.0.1/24", r.Server, "c0", "10.2.0.2/24")
	r.Router.Sysctl(t, client, "net/ipv4/ip_forward", "1")
	Must(t, client.H.RouteAdd(&netlink.Route{Gw: net.ParseIP("10.1.0.2")}))
	Must(t, r.Server.H.RouteAdd(&netlink.Route{Gw: net.ParseIP("10.2.0.1")}))
	return r
}

// pair creates a veth pair between two namespaces, with addresses, and
// waits until both ends are up.
func pair(t *testing.T, a NS, aName, aAddr string, b NS, bName, bAddr string) {
	t.Helper()
	Must(t, a.H.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: aName}, PeerName: bName, PeerNamespace: netlink.NsFd(b.FD)}))
	for _, end := range []struct {
		ns         NS
		name, addr string
	}{{a, aName, aAddr}, {b, bName, bAddr}} {
		l, err := end.ns.H.LinkByName(end.name)
		Must(t, err)
		Addr(t, end.ns.H, l, end.addr)
		Must(t, end.ns.H.LinkSetUp(l))
	}
	for _, end := range []struct {
		ns   NS
		name string
	}{{a, aName}, {b, bName}} {
		up := false
		for range 100 {
			l, err := end.ns.H.LinkByName(end.name)
			if err == nil && l.Attrs().RawFlags&unix.IFF_LOWER_UP != 0 {
				up = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !up {
			t.Fatalf("%s never got carrier", end.name)
		}
	}
	time.Sleep(20 * time.Millisecond)
}

// Go runs f on a new goroutine whose thread is in ns, and returns a
// function that waits for f to return. The thread is thrown away after.
func Go(ns NS, f func()) (wait func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		// Never unlock: the thread is in another namespace, so it must
		// die with this goroutine.
		if err := netns.Set(netns.NsHandle(ns.FD)); err != nil {
			panic(err)
		}
		f()
	}()
	return func() { <-done }
}

// Container is a network namespace attached to a host bridge by a veth
// pair, like a Docker container: eth0 inside, HostEnd on the bridge.
type Container struct {
	NS
	HostEnd string
	// PID is a process running inside, so the namespace has an owner.
	PID int
}

// Bridge creates bridge br0 with addr (CIDR) in host and returns it.
func Bridge(t *testing.T, host NS, addr string) netlink.Link {
	t.Helper()
	Must(t, host.H.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}))
	br, err := host.H.LinkByName("br0")
	Must(t, err)
	Addr(t, host.H, br, addr)
	Must(t, host.H.LinkSetUp(br))
	return br
}

// AttachContainer creates a namespace with eth0 (addr, default route via
// gw) whose veth peer hostEnd is enslaved to br, and starts a sleep
// process in it.
func AttachContainer(t *testing.T, host NS, br netlink.Link, hostEnd, addr, gw string) Container {
	t.Helper()
	c := Container{NS: Peer(t), HostEnd: hostEnd}
	Must(t, host.H.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostEnd, MasterIndex: br.Attrs().Index}, PeerName: "eth0", PeerNamespace: netlink.NsFd(c.FD)}))
	he, err := host.H.LinkByName(hostEnd)
	Must(t, err)
	Must(t, host.H.LinkSetMaster(he, br))
	Must(t, host.H.LinkSetUp(he))
	eth, err := c.H.LinkByName("eth0")
	Must(t, err)
	Addr(t, c.H, eth, addr)
	Must(t, c.H.LinkSetUp(eth))
	Must(t, c.H.RouteAdd(&netlink.Route{Gw: net.ParseIP(gw)}))
	c.Do(host, func() {
		cmd := exec.Command("sleep", "60")
		Must(t, cmd.Start())
		c.PID = cmd.Process.Pid
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	})
	// Wait for the bridge port to forward (no STP, so it is immediate
	// once the link has carrier).
	for range 100 {
		l, err := host.H.LinkByName(hostEnd)
		if err == nil && l.Attrs().RawFlags&unix.IFF_LOWER_UP != 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	return c
}
