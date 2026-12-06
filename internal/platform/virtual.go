package platform

import "net/netip"

// Process is a process found in a network namespace or owning a socket.
type Process struct {
	PID      int
	Comm     string
	Exe      string
	Workload string
}

// BridgePort is an interface enslaved to a bridge.
type BridgePort struct {
	Link Link
	// State is the STP state: disabled, listening, learning, forwarding
	// or blocking. Only forwarding passes traffic.
	State string
	// Isolated ports can't talk to other isolated ports.
	Isolated bool
}

// Peer is the other end of a veth pair, or a macvlan/ipvlan child.
type Peer struct {
	Link  Link
	Addrs []netip.Prefix
	// SameNamespace is true when it lives in this network namespace.
	SameNamespace bool
	// Namespace describes the other namespace ("netns web" for a named
	// one, "netns of pid 1234", or "netns [4026532]").
	Namespace string
	// Procs are processes in that namespace, lowest PID first (at most a
	// few).
	Procs []Process
	// Mode is the macvlan or ipvlan mode, empty for veth.
	Mode string
}

// BridgeNF says whether bridged traffic passes through iptables/nftables
// (the br_netfilter module).
type BridgeNF struct {
	Loaded    bool
	IPTables  bool
	IP6Tables bool
}

// Virtual inspects bridges, veth pairs and macvlan/ipvlan interfaces.
type Virtual interface {
	// BridgePorts lists a bridge's ports.
	BridgePorts(bridgeIndex int) ([]BridgePort, error)
	// BridgePortFor returns the port the bridge learned mac behind.
	BridgePortFor(bridgeIndex int, mac string) (BridgePort, bool, error)
	// VethPeer returns the other end of a veth.
	VethPeer(linkIndex int) (Peer, error)
	// LinkChildren returns the macvlan, macvtap and ipvlan interfaces on
	// top of a parent, in any network namespace.
	LinkChildren(parentIndex int) ([]Peer, error)
	BridgeNetfilter() BridgeNF
}
