//go:build linux

package netnstest

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WG is a userspace WireGuard device (wireguard-go) running inside a test
// namespace. The kernel in CI may lack the WireGuard module; wgctrl reads
// a userspace device through its UAPI socket the same way.
type WG struct {
	Name string
	Key  wgtypes.Key
	Dev  *device.Device
	Link netlink.Link
}

// WGPeer configures one peer of a WG.
type WGPeer struct {
	Public     wgtypes.Key
	Endpoint   string // host:port, empty for none
	AllowedIPs []string
	Keepalive  int
}

// NewWG creates a WireGuard device called name in ns (the calling thread
// must be in home), with addr (CIDR) on it and the given listen port and
// firewall mark. Names must be unique across the test run: the UAPI socket
// lives in /var/run/wireguard, which namespaces don't separate.
func NewWG(t *testing.T, ns, home NS, name, addr string, port int, mark uint32, mtu int) *WG {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	Must(t, err)
	w := &WG{Name: name, Key: key}
	ns.Do(home, func() {
		td, err := tun.CreateTUN(name, mtu)
		if err != nil {
			t.Skipf("can't create a TUN device: %v", err)
		}
		w.Dev = device.NewDevice(td, nsBind{Bind: conn.NewDefaultBind(), ns: ns}, device.NewLogger(device.LogLevelSilent, ""))
		cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(key[:]), port)
		if mark != 0 {
			cfg += fmt.Sprintf("fwmark=%d\n", mark)
		}
		// Don't call w.Dev.Up here: wireguard-go follows the TUN link's
		// state, and an explicit Up now would be undone by the "link
		// down" event already on its way, then redone when the link
		// comes up below, leaving a window with no listening socket.
		Must(t, w.Dev.IpcSet(cfg))
		f, err := ipc.UAPIOpen(name)
		Must(t, err)
		l, err := ipc.UAPIListen(name, f)
		Must(t, err)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go w.Dev.IpcHandle(c)
			}
		}()
		t.Cleanup(func() {
			l.Close()
			w.Dev.Close()
		})
	})
	w.Link, err = ns.H.LinkByName(name)
	Must(t, err)
	if addr != "" {
		Addr(t, ns.H, w.Link, addr)
	}
	Must(t, ns.H.LinkSetUp(w.Link))
	waitBound(t, ns, home, port)
	return w
}

// waitBound waits until something holds UDP port in ns: the device has
// come up and opened its socket.
func waitBound(t *testing.T, ns, home NS, port int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var free bool
		ns.Do(home, func() {
			c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
			if err == nil {
				c.Close()
				free = true
			}
		})
		if !free {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("WireGuard device in %v did not open UDP port %d", ns, port)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// nsBind opens wireguard-go's UDP sockets inside the device's namespace.
// wireguard-go rebinds from its own goroutines, for example when the TUN
// link goes down and up, and those run on threads in whatever namespace
// they happen to be: without this the listen port can end up in the wrong
// namespace, and the peer answers "port unreachable".
type nsBind struct {
	conn.Bind
	ns NS
}

func (b nsBind) Open(port uint16) (fns []conn.ReceiveFunc, actual uint16, err error) {
	Go(b.ns, func() { fns, actual, err = b.Bind.Open(port) })()
	return fns, actual, err
}

// Public returns the device's public key.
func (w *WG) Public() wgtypes.Key { return w.Key.PublicKey() }

// AddPeer adds a peer.
func (w *WG) AddPeer(t *testing.T, p WGPeer) {
	t.Helper()
	pub := p.Public
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(pub[:]))
	if p.Endpoint != "" {
		addr, err := net.ResolveUDPAddr("udp", p.Endpoint)
		Must(t, err)
		fmt.Fprintf(&b, "endpoint=%s\n", addr)
	}
	if p.Keepalive != 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
	}
	for _, a := range p.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", a)
	}
	Must(t, w.Dev.IpcSet(b.String()))
}

// Tunnel is Routed plus a WireGuard tunnel between client and server:
// wgc 10.99.0.1/24 on the client, wgs 10.99.0.2/24 on the server, both
// on port 51820.
type Tunnel struct {
	Routed
	C, S *WG
}

var wgSeq int

// NewTunnel builds the topology. The client's peer endpoint is
// 10.2.0.2:endpointPort (51820 unless changed).
func NewTunnel(t *testing.T, client NS, endpointPort int) Tunnel {
	t.Helper()
	r := NewRouted(t, client)
	wgSeq++
	c := NewWG(t, client, client, fmt.Sprintf("wgc%d", wgSeq), "10.99.0.1/24", 51820, 0, 1420)
	s := NewWG(t, r.Server, client, fmt.Sprintf("wgs%d", wgSeq), "10.99.0.2/24", 51820, 0, 1420)
	if endpointPort == 0 {
		endpointPort = 51820
	}
	c.AddPeer(t, WGPeer{Public: s.Public(), Endpoint: fmt.Sprintf("10.2.0.2:%d", endpointPort), AllowedIPs: []string{"10.99.0.2/32"}})
	s.AddPeer(t, WGPeer{Public: c.Public(), AllowedIPs: []string{"10.99.0.1/32"}})
	return Tunnel{Routed: r, C: c, S: s}
}
