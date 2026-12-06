package platform

import (
	"errors"
	"net/netip"
	"time"
)

// ErrNotWireGuard means the interface is not a WireGuard device.
var ErrNotWireGuard = errors.New("not a WireGuard device")

// WGDevice is the configuration and state of a WireGuard interface.
type WGDevice struct {
	Name string
	// Implementation is "kernel" or "userspace" (wireguard-go, boringtun).
	Implementation string
	HasPrivateKey  bool
	PublicKey      string
	ListenPort     int
	// FirewallMark is set on the device's own UDP packets, so policy
	// routing can keep them out of the tunnel. 0 if unset.
	FirewallMark uint32
	Peers        []WGPeer
}

// WGPeer is one peer of a WireGuard device.
type WGPeer struct {
	// PublicKey is base64, as wg(8) prints it.
	PublicKey string
	// Endpoint is invalid when the peer has none.
	Endpoint   netip.AddrPort
	AllowedIPs []netip.Prefix
	// LastHandshake is zero if there never was one.
	LastHandshake       time.Time
	RxBytes, TxBytes    int64
	PersistentKeepalive time.Duration
}

// WireGuard reads WireGuard devices.
type WireGuard interface {
	// WireGuardDevice returns the device called name, or ErrNotWireGuard.
	WireGuardDevice(name string) (WGDevice, error)
}

// MarkedRouter looks routes up as a packet carrying a firewall mark would
// see them, as the WireGuard device's own packets do.
type MarkedRouter interface {
	RouteGetMark(dst netip.Addr, mark uint32) (Route, error)
}
