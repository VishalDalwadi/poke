//go:build linux

package platform

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WireGuardDevice implements WireGuard with wgctrl, which talks to the
// kernel module over generic netlink and to userspace implementations
// over their UAPI socket in /var/run/wireguard. It must be called in the
// device's network namespace.
func (l *Linux) WireGuardDevice(name string) (WGDevice, error) {
	c, err := wgctrl.New()
	if err != nil {
		return WGDevice{}, fmt.Errorf("open WireGuard control: %w", err)
	}
	defer c.Close()
	d, err := c.Device(name)
	if errors.Is(err, os.ErrNotExist) {
		return WGDevice{}, ErrNotWireGuard
	}
	if err != nil {
		return WGDevice{}, err
	}
	return convertWG(d), nil
}

func convertWG(d *wgtypes.Device) WGDevice {
	out := WGDevice{
		Name:           d.Name,
		Implementation: "kernel",
		HasPrivateKey:  d.PrivateKey != wgtypes.Key{},
		ListenPort:     d.ListenPort,
		FirewallMark:   uint32(d.FirewallMark),
	}
	if d.Type == wgtypes.Userspace {
		out.Implementation = "userspace"
	}
	if out.HasPrivateKey {
		out.PublicKey = d.PublicKey.String()
	}
	for _, p := range d.Peers {
		peer := WGPeer{
			PublicKey:           p.PublicKey.String(),
			LastHandshake:       p.LastHandshakeTime,
			RxBytes:             p.ReceiveBytes,
			TxBytes:             p.TransmitBytes,
			PersistentKeepalive: p.PersistentKeepaliveInterval,
		}
		if p.Endpoint != nil {
			peer.Endpoint = p.Endpoint.AddrPort()
			peer.Endpoint = netip.AddrPortFrom(peer.Endpoint.Addr().Unmap(), peer.Endpoint.Port())
		}
		if peer.LastHandshake.Unix() <= 0 {
			peer.LastHandshake = time.Time{}
		}
		for _, n := range p.AllowedIPs {
			if pfx := toPrefix(&n); pfx.IsValid() {
				peer.AllowedIPs = append(peer.AllowedIPs, pfx.Masked())
			}
		}
		out.Peers = append(out.Peers, peer)
	}
	return out
}
