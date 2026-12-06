// Package platform is the seam between poke's stages and the operating
// system. Stages depend only on these interfaces; each OS provides an
// implementation (Linux today), and tests provide fakes.
package platform

import (
	"errors"
	"net/netip"
	"strconv"
)

// ErrUnsupported is returned by platforms that don't implement a feature.
var ErrUnsupported = errors.New("not supported on this platform yet")

// ErrNoRoute is returned by RouteGet when the kernel has no route.
var ErrNoRoute = errors.New("no route to host")

// RouteType is the kind of route the kernel selected.
type RouteType string

const (
	RouteUnicast     RouteType = "unicast"
	RouteLocal       RouteType = "local"
	RouteBlackhole   RouteType = "blackhole"
	RouteUnreachable RouteType = "unreachable"
	RouteProhibit    RouteType = "prohibit"
	RouteThrow       RouteType = "throw"
	RouteOther       RouteType = "other"
)

// Route is the kernel's answer to "how would you send to this address",
// after policy routing rules.
type Route struct {
	Dst  netip.Addr
	Type RouteType
	// Table is the routing table the route came from (254 is main).
	Table int
	// Prefix is the most specific route in Table that covers Dst (0.0.0.0/0
	// or ::/0 for a default route). Invalid if it could not be found.
	Prefix netip.Prefix
	// Gateway is the next hop, invalid when Dst is on-link.
	Gateway netip.Addr
	// Src is the source address the kernel picks.
	Src netip.Addr
	// LinkIndex is the egress interface.
	LinkIndex int
	// MTU is the route's MTU lock, 0 if none.
	MTU int
	// Protocol says who installed the route: kernel, boot, static, dhcp, ...
	Protocol string
}

// Rule is a policy routing rule.
type Rule struct {
	Priority int
	Table    int
	// Selector is the rule in `ip rule` syntax, e.g. "from all fwmark 0xca6c".
	Selector string
	// Action is "lookup", "blackhole", "unreachable" or "prohibit".
	Action string
	// SuppressPrefixlen is the suppress_prefixlength value, -1 if unset.
	SuppressPrefixlen int
	// Invert is true for "not" rules.
	Invert bool
	// Mark and Mask are the fwmark selector; Mark is 0 when unset.
	Mark, Mask uint32
	// Src and Dst are prefix selectors; invalid when unset.
	Src, Dst netip.Prefix
	// IifName and OifName are interface selectors; empty when unset.
	IifName, OifName string
}

// LinkState is an interface's operational state (RFC 2863), as Linux
// reports it.
type LinkState string

const (
	LinkUp             LinkState = "up"
	LinkDown           LinkState = "down"
	LinkLowerLayerDown LinkState = "lowerlayerdown"
	LinkDormant        LinkState = "dormant"
	LinkUnknown        LinkState = "unknown"
	LinkNotPresent     LinkState = "notpresent"
	LinkTesting        LinkState = "testing"
)

// Link is a network interface.
type Link struct {
	Index int
	Name  string
	// Kind is the driver kind: "device" for plain hardware, or "wireguard",
	// "bridge", "veth", "tun", "vxlan", "gre", ...
	Kind string
	// AdminUp is true when the interface is set up (IFF_UP).
	AdminUp bool
	// Carrier is true when the link layer is up (IFF_LOWER_UP).
	Carrier bool
	State   LinkState
	MTU     int
	// NoARP is true for interfaces without neighbour discovery
	// (point-to-point links, tunnels, loopback).
	NoARP bool
	// Master is the name of the bridge or VRF this interface is enslaved
	// to, if any.
	Master string
}

// NeighState is the state of a neighbour (ARP/NDP) entry.
type NeighState string

const (
	NeighReachable  NeighState = "reachable"
	NeighStale      NeighState = "stale"
	NeighDelay      NeighState = "delay"
	NeighProbe      NeighState = "probe"
	NeighIncomplete NeighState = "incomplete"
	NeighFailed     NeighState = "failed"
	NeighPermanent  NeighState = "permanent"
	NeighNoARP      NeighState = "noarp"
	NeighNone       NeighState = "none"
)

// Neighbor is a neighbour table entry.
type Neighbor struct {
	Addr  netip.Addr
	State NeighState
	// HardwareAddr is the MAC address, empty if not resolved.
	HardwareAddr string
}

// Net is what the local path stages need from the OS.
type Net interface {
	// RouteGet asks the kernel which route it would use to send to dst,
	// as `ip route get` does. It returns ErrNoRoute if there is none.
	RouteGet(dst netip.Addr) (Route, error)
	// Rules lists the policy routing rules for dst's family, in priority
	// order.
	Rules(ipv6 bool) ([]Rule, error)
	// LinkByIndex returns an interface.
	LinkByIndex(index int) (Link, error)
	// Neighbor returns the neighbour entry for addr on an interface, with
	// State NeighNone if there is no entry.
	Neighbor(linkIndex int, addr netip.Addr) (Neighbor, error)
	// ConnectedLinks returns the interfaces that have an address whose
	// prefix contains addr, whatever their state. It explains a missing
	// route when the interface that would carry it is down.
	ConnectedLinks(addr netip.Addr) ([]Link, error)
	// RPFilter returns the effective reverse path filter mode for an
	// interface: 0 off, 1 strict, 2 loose. Linux uses the larger of the
	// "all" and per-interface settings.
	RPFilter(linkName string) (int, error)
}

// TableName returns the conventional name of well-known routing tables.
func TableName(id int) string {
	switch id {
	case 253:
		return "default"
	case 254:
		return "main"
	case 255:
		return "local"
	}
	return strconv.Itoa(id)
}
