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
		w.Dev = device.NewDevice(td, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(key[:]), port)
		if mark != 0 {
			cfg += fmt.Sprintf("fwmark=%d\n", mark)
		}
		Must(t, w.Dev.IpcSet(cfg))
		Must(t, w.Dev.Up())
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
	time.Sleep(20 * time.Millisecond)
	return w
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
