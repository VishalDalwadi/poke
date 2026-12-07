package pathprobe

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/VishalDalwadi/poke/internal/marker"
)

// IP protocol numbers.
const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// Packet is something a transport received: the transport-layer header
// and payload (no IP header) and who sent it.
type Packet struct {
	From netip.Addr
	// Proto is the IP protocol: 1, 6, 17 or 58.
	Proto int
	Data  []byte
	At    time.Time
}

// event is a received packet matched to a probe.
type event struct {
	// id is the probe ID, or -1 when the reply doesn't say which probe it
	// answers (a UDP reply from a service that doesn't echo anything).
	id       int
	from     netip.Addr
	reply    Reply
	icmpType int
	icmpCode int
	mtu      int
	at       time.Time
}

// codec builds the probes of one flow and matches replies to them. Every
// probe of a run has the same addresses, ports and protocol, so routers
// that balance by flow send them all the same way; only a field that
// load balancers don't hash on carries the probe ID:
//
//   - TCP: the low 16 bits of the SYN's sequence number (the high 16 are
//     the poke marker). ICMP errors quote it; SYN-ACK and RST acknowledge it.
//   - UDP: the last two payload bytes, or the DNS ID for DNS, which changes
//     the UDP checksum. ICMP errors quote the checksum.
//   - ICMP: the echo sequence number.
type codec struct {
	proto      string
	v6         bool
	src, dst   netip.Addr
	sport      uint16
	dport      uint16
	icmpID     uint16
	payload    func(id uint16) []byte
	echoesID   bool
	size       int
	udpSumToID map[uint16]uint16
}

func (c *codec) ipProto() int {
	switch c.proto {
	case "tcp":
		return protoTCP
	case "udp":
		return protoUDP
	}
	if c.v6 {
		return protoICMPv6
	}
	return protoICMP
}

func (c *codec) icmpProto() int {
	if c.v6 {
		return protoICMPv6
	}
	return protoICMP
}

// build returns the transport-layer packet for probe id.
func (c *codec) build(id uint16) []byte {
	switch c.proto {
	case "tcp":
		return c.buildSYN(id)
	case "udp":
		return c.buildUDP(id)
	}
	return c.buildEcho(id)
}

func (c *codec) buildSYN(id uint16) []byte {
	b := make([]byte, 40)
	binary.BigEndian.PutUint16(b[0:], c.sport)
	binary.BigEndian.PutUint16(b[2:], c.dport)
	binary.BigEndian.PutUint32(b[4:], marker.SYNSeq(id))
	b[12] = 10 << 4 // 40 byte header
	b[13] = 0x02    // SYN
	binary.BigEndian.PutUint16(b[14:], 64240)
	// Options as Linux sends them: MSS, SACK permitted, timestamps,
	// window scale.
	opts := b[20:]
	copy(opts, []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10})
	binary.BigEndian.PutUint32(opts[8:], marker.SYNTSval)
	// opts[12:16] is TSecr, zero in a SYN.
	copy(opts[16:], []byte{1, 3, 3, 7})
	binary.BigEndian.PutUint16(b[16:], checksum(c.src, c.dst, protoTCP, b))
	return b
}

func (c *codec) udpPayload(id uint16) []byte {
	if c.payload != nil {
		if p := c.payload(id); p != nil {
			return p
		}
	}
	p := append(marker.Payload("path"), 0, 0)
	binary.BigEndian.PutUint16(p[len(p)-2:], id)
	return p
}

func (c *codec) buildUDP(id uint16) []byte {
	payload := c.udpPayload(id)
	ipHeader := 20
	if c.v6 {
		ipHeader = 40
	}
	if pad := c.size - ipHeader - 8 - len(payload); pad > 0 {
		payload = append(payload, make([]byte, pad)...)
	}
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:], c.sport)
	binary.BigEndian.PutUint16(b[2:], c.dport)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	copy(b[8:], payload)
	sum := checksum(c.src, c.dst, protoUDP, b)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(b[6:], sum)
	if c.udpSumToID == nil {
		c.udpSumToID = map[uint16]uint16{}
	}
	c.udpSumToID[sum] = id
	return b
}

func (c *codec) buildEcho(id uint16) []byte {
	payload := marker.Payload("path")
	b := make([]byte, 8+len(payload))
	b[0] = 8
	if c.v6 {
		b[0] = 128
	}
	binary.BigEndian.PutUint16(b[4:], c.icmpID)
	binary.BigEndian.PutUint16(b[6:], id)
	copy(b[8:], payload)
	if c.v6 {
		binary.BigEndian.PutUint16(b[2:], checksum(c.src, c.dst, protoICMPv6, b))
	} else {
		binary.BigEndian.PutUint16(b[2:], fold(sum(b, 0)))
	}
	return b
}

// match decides whether p answers one of this codec's probes.
func (c *codec) match(p Packet) (event, bool) {
	ev := event{id: -1, from: p.From.Unmap(), at: p.At}
	switch p.Proto {
	case protoTCP:
		if c.proto != "tcp" || ev.from != c.dst || len(p.Data) < 20 {
			return ev, false
		}
		d := p.Data
		if binary.BigEndian.Uint16(d[0:]) != c.dport || binary.BigEndian.Uint16(d[2:]) != c.sport {
			return ev, false
		}
		flags := d[13]
		switch {
		case flags&0x04 != 0:
			ev.reply = ReplyRST
		case flags&0x12 == 0x12:
			ev.reply = ReplySYNACK
		default:
			return ev, false
		}
		if flags&0x10 != 0 {
			ack := binary.BigEndian.Uint32(d[8:]) - 1
			if uint16(ack>>16) == marker.SYNSeqPrefix {
				ev.id = int(uint16(ack))
			}
		}
		return ev, true
	case protoUDP:
		if c.proto != "udp" || ev.from != c.dst || len(p.Data) < 8 {
			return ev, false
		}
		d := p.Data
		if binary.BigEndian.Uint16(d[0:]) != c.dport || binary.BigEndian.Uint16(d[2:]) != c.sport {
			return ev, false
		}
		ev.reply = ReplyUDP
		if c.echoesID && len(d) >= 10 {
			ev.id = int(binary.BigEndian.Uint16(d[8:]))
		}
		return ev, true
	case protoICMP, protoICMPv6:
		if p.Proto != c.icmpProto() || len(p.Data) < 8 {
			return ev, false
		}
		return c.matchICMP(ev, p.Data)
	}
	return ev, false
}

func (c *codec) matchICMP(ev event, d []byte) (event, bool) {
	typ, code := int(d[0]), int(d[1])
	ev.icmpType, ev.icmpCode = typ, code
	echoReply := 0
	if c.v6 {
		echoReply = 129
	}
	if typ == echoReply {
		if c.proto != "icmp" || ev.from != c.dst || binary.BigEndian.Uint16(d[4:]) != c.icmpID {
			return ev, false
		}
		ev.reply = ReplyEcho
		ev.id = int(binary.BigEndian.Uint16(d[6:]))
		return ev, true
	}
	ev.reply = classifyICMP(c.v6, typ, code)
	if ev.reply == "" {
		return ev, false
	}
	if ev.reply == ReplyPacketTooBig {
		if c.v6 {
			ev.mtu = int(binary.BigEndian.Uint32(d[4:]))
		} else {
			ev.mtu = int(binary.BigEndian.Uint16(d[6:]))
		}
	}
	inner := d[8:]
	var l4 []byte
	if c.v6 {
		if len(inner) < 40 || inner[0]>>4 != 6 || int(inner[6]) != c.ipProto() {
			return ev, false
		}
		if dst, _ := netip.AddrFromSlice(inner[24:40]); dst != c.dst {
			return ev, false
		}
		l4 = inner[40:]
	} else {
		if len(inner) < 20 || inner[0]>>4 != 4 || int(inner[9]) != c.ipProto() {
			return ev, false
		}
		ihl := int(inner[0]&0x0f) * 4
		if dst, _ := netip.AddrFromSlice(inner[16:20]); dst != c.dst || len(inner) < ihl {
			return ev, false
		}
		l4 = inner[ihl:]
	}
	// RFC 792 promises 8 bytes of the original transport header.
	if len(l4) < 8 {
		return ev, false
	}
	switch c.proto {
	case "tcp":
		if binary.BigEndian.Uint16(l4[0:]) != c.sport || binary.BigEndian.Uint16(l4[2:]) != c.dport {
			return ev, false
		}
		seq := binary.BigEndian.Uint32(l4[4:])
		if uint16(seq>>16) != marker.SYNSeqPrefix {
			return ev, false
		}
		ev.id = int(uint16(seq))
	case "udp":
		if binary.BigEndian.Uint16(l4[0:]) != c.sport || binary.BigEndian.Uint16(l4[2:]) != c.dport {
			return ev, false
		}
		id, ok := c.udpSumToID[binary.BigEndian.Uint16(l4[6:])]
		if !ok {
			return ev, false
		}
		ev.id = int(id)
	default:
		echoRequest := byte(8)
		if c.v6 {
			echoRequest = 128
		}
		if l4[0] != echoRequest || binary.BigEndian.Uint16(l4[4:]) != c.icmpID {
			return ev, false
		}
		ev.id = int(binary.BigEndian.Uint16(l4[6:]))
	}
	return ev, true
}

// classifyICMP names an ICMP error, or returns "" for messages the path
// probe doesn't use.
func classifyICMP(v6 bool, typ, code int) Reply {
	if v6 {
		switch typ {
		case 3:
			return ReplyTimeExceeded
		case 2:
			return ReplyPacketTooBig
		case 1:
			switch code {
			case 0:
				return ReplyNetUnreachable
			case 1, 5, 6:
				return ReplyAdminProhibited
			case 3:
				return ReplyHostUnreachable
			case 4:
				return ReplyPortUnreachable
			}
			return ReplyUnreachable
		}
		return ""
	}
	switch typ {
	case 11:
		return ReplyTimeExceeded
	case 3:
		switch code {
		case 0, 6, 11:
			return ReplyNetUnreachable
		case 1, 7, 12:
			return ReplyHostUnreachable
		case 2:
			return ReplyProtoUnreachable
		case 3:
			return ReplyPortUnreachable
		case 4:
			return ReplyPacketTooBig
		case 9, 10, 13:
			return ReplyAdminProhibited
		}
		return ReplyUnreachable
	}
	return ""
}

// checksum computes the transport checksum of b, including the IPv4 or
// IPv6 pseudo-header. The checksum field in b must be zero.
func checksum(src, dst netip.Addr, proto int, b []byte) uint16 {
	var s uint32
	s = sum(src.AsSlice(), s)
	s = sum(dst.AsSlice(), s)
	if src.Is4() {
		s += uint32(proto) + uint32(len(b))
	} else {
		s += uint32(len(b)>>16) + uint32(len(b)&0xffff) + uint32(proto)
	}
	return fold(sum(b, s))
}

func sum(b []byte, s uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
