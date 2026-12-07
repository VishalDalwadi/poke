package platform

import (
	"errors"
	"net/netip"
)

// Flow identifies the traffic poke sends and expects back.
type Flow struct {
	// Proto is "tcp", "udp" or "icmp".
	Proto  string
	Remote netip.Addr
	// RemotePort is 0 for ICMP.
	RemotePort uint16
	// Listen turns the flow around for `poke listen`: Remote is unset (any
	// address, either family) and RemotePort is the port poke's packets
	// are sent to. Incoming then means toward that port, Outgoing means
	// replies from it, and only marked packets and a rate-limited sample
	// of replies are traced.
	Listen bool
}

// Direction of a traced packet relative to this machine.
type Direction string

const (
	Outgoing Direction = "out"
	Incoming Direction = "in"
)

// Packet is the part of a traced packet's headers poke reports.
type Packet struct {
	Direction Direction
	Src, Dst  netip.Addr
	// SrcPort and DstPort are 0 when not TCP or UDP.
	SrcPort, DstPort uint16
	// ICMPType is set for ICMP packets.
	ICMPType int
}

// FirewallEvent is one step of a packet through the firewall: a rule that
// matched, or a chain's policy.
type FirewallEvent struct {
	// PacketID groups the events of one packet.
	PacketID uint32
	Packet   Packet
	// Backend is "nftables" or "iptables-legacy".
	Backend string
	// Family is the table family: ip, ip6, inet, bridge, ...
	Family string
	Table  string
	Chain  string
	// Kind is "rule", "policy" or "return".
	Kind string
	// Handle identifies the rule within its chain; 0 for policy.
	Handle uint64
	// Verdict is accept, drop, continue, jump, goto, return, queue, ...
	Verdict string
	// Target is the chain jumped to, for jump and goto.
	Target string
	// RuleText is the rule as nft prints it, when poke could get it.
	RuleText string
}

// FirewallTracer traces a flow through this machine's firewall.
type FirewallTracer interface {
	// TraceFirewall starts tracing packets of flow in both directions.
	// Stop the returned session to get the events and remove anything
	// poke added to the firewall.
	TraceFirewall(flow Flow) (TraceSession, error)
}

// TraceSession is a running firewall trace.
type TraceSession interface {
	Stop() ([]FirewallEvent, error)
}

// Drop is a packet of the flow the kernel freed instead of delivering.
type Drop struct {
	Packet Packet
	// Reason is the kernel's drop reason without its prefix, e.g.
	// "NETFILTER_DROP", "IP_RPFILTER", "NO_SOCKET". Empty on kernels that
	// don't report reasons.
	Reason string
	// Location is the kernel function that dropped it, e.g. "nf_hook_slow".
	Location string
	// Interface is the device the packet was on, if known.
	Interface string
}

// DropWatcher reports kernel drops of a flow.
type DropWatcher interface {
	WatchDrops(flow Flow) (DropSession, error)
}

// DropSession is a running drop watch.
type DropSession interface {
	Stop() ([]Drop, error)
}

// ConntrackEntry is the connection tracking state of a flow.
type ConntrackEntry struct {
	// State is the TCP state (ESTABLISHED, SYN_SENT, ...), empty for other
	// protocols.
	State string
	// Original is the flow as it left; Reply is what the reply must look
	// like. They differ when NAT applies.
	OrigSrc, OrigDst   netip.AddrPort
	ReplySrc, ReplyDst netip.AddrPort
	// Assured is true once traffic was seen in both directions.
	Assured bool
	Mark    uint32
}

// Conntrack looks up connection tracking entries.
type Conntrack interface {
	// ConntrackLookup returns the entries for flows to the remote end,
	// most recent first.
	ConntrackLookup(flow Flow) ([]ConntrackEntry, error)
}

// ErrReplyFiltered means the reverse path filter would drop replies.
var ErrReplyFiltered = errors.New("reverse path filter would drop replies")

// ReplyPathChecker predicts whether replies to local from remote, arriving
// on the interface the traffic left by, pass the reverse path filter.
type ReplyPathChecker interface {
	// CheckReplyPath returns nil if they pass, ErrReplyFiltered if the
	// filter would drop them, or another error if it can't tell.
	CheckReplyPath(local, remote netip.Addr, linkIndex int) error
}
