//go:build linux

package platform

import (
	"net/netip"
	"sort"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
)

var tcpStates = []string{"NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2"}

// ConntrackLookup implements Conntrack by dumping the table and keeping
// the entries whose original direction goes to the flow's remote end.
func (l *Linux) ConntrackLookup(flow Flow) ([]ConntrackEntry, error) {
	cfg := &netlink.Config{}
	if l.NSFD >= 0 {
		cfg.NetNS = l.NSFD
	}
	c, err := conntrack.Dial(cfg)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	flows, err := c.Dump(nil)
	if err != nil {
		return nil, err
	}
	var proto uint8
	switch flow.Proto {
	case "tcp":
		proto = unix.IPPROTO_TCP
	case "udp":
		proto = unix.IPPROTO_UDP
	default:
		proto = unix.IPPROTO_ICMP
		if flow.Remote.Is6() {
			proto = unix.IPPROTO_ICMPV6
		}
	}
	type entry struct {
		e  ConntrackEntry
		id uint32
	}
	var found []entry
	for _, f := range flows {
		o, r := f.TupleOrig, f.TupleReply
		if o.Proto.Protocol != proto || o.IP.DestinationAddress.Unmap() != flow.Remote {
			continue
		}
		if flow.RemotePort != 0 && o.Proto.DestinationPort != flow.RemotePort {
			continue
		}
		e := ConntrackEntry{
			OrigSrc:  netip.AddrPortFrom(o.IP.SourceAddress.Unmap(), o.Proto.SourcePort),
			OrigDst:  netip.AddrPortFrom(o.IP.DestinationAddress.Unmap(), o.Proto.DestinationPort),
			ReplySrc: netip.AddrPortFrom(r.IP.SourceAddress.Unmap(), r.Proto.SourcePort),
			ReplyDst: netip.AddrPortFrom(r.IP.DestinationAddress.Unmap(), r.Proto.DestinationPort),
			Assured:  f.Status.Assured(),
			Mark:     f.Mark,
		}
		if f.ProtoInfo.TCP != nil && int(f.ProtoInfo.TCP.State) < len(tcpStates) {
			e.State = tcpStates[f.ProtoInfo.TCP.State]
		}
		found = append(found, entry{e, f.ID})
	}
	// Higher IDs are newer entries.
	sort.Slice(found, func(i, j int) bool { return found[i].id > found[j].id })
	out := make([]ConntrackEntry, len(found))
	for i, f := range found {
		out[i] = f.e
	}
	return out, nil
}
