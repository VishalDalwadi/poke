package listen

import (
	"bytes"
	"encoding/binary"
	"net/netip"

	"github.com/VishalDalwadi/poke/internal/marker"
)

// pkt is a parsed IP packet.
type pkt struct {
	v6       bool
	src, dst netip.Addr
	proto    int
	ttl      int
	sport    uint16
	dport    uint16
	// TCP
	flags byte
	seq   uint32
	ack   uint32
	tsval uint32
	// ICMP
	icmpType, icmpCode int
	icmpID, icmpSeq    uint16
	// inner is the packet an ICMP error quotes.
	inner   *pkt
	payload []byte
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

func (p *pkt) isICMP() bool { return p.proto == 1 || p.proto == 58 }

// isEchoRequest and isEchoReply work for both ICMP versions.
func (p *pkt) isEchoRequest() bool { return p.isICMP() && (p.icmpType == 8 || p.icmpType == 128) }
func (p *pkt) isEchoReply() bool   { return p.isICMP() && (p.icmpType == 0 || p.icmpType == 129) }

// isICMPError reports whether p is an ICMP error (it quotes a packet).
func (p *pkt) isICMPError() bool {
	if !p.isICMP() {
		return false
	}
	if p.proto == 1 {
		return p.icmpType == 3 || p.icmpType == 11 || p.icmpType == 12
	}
	return p.icmpType >= 1 && p.icmpType <= 4
}

// parse parses b from its IP header. quoted is true for the packet inside
// an ICMP error, which may be cut short.
func parse(b []byte, quoted bool) (*pkt, bool) {
	if len(b) < 20 {
		return nil, false
	}
	p := &pkt{}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return nil, false
		}
		// Only the first fragment has the transport header.
		if binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
			return nil, false
		}
		p.ttl = int(b[8])
		p.proto = int(b[9])
		p.src, _ = netip.AddrFromSlice(b[12:16])
		p.dst, _ = netip.AddrFromSlice(b[16:20])
		end := len(b)
		if tl := int(binary.BigEndian.Uint16(b[2:])); !quoted && tl >= ihl && tl < end {
			end = tl
		}
		l4 = b[ihl:end]
	case 6:
		if len(b) < 40 {
			return nil, false
		}
		p.v6 = true
		p.ttl = int(b[7])
		p.proto = int(b[6])
		p.src, _ = netip.AddrFromSlice(b[8:24])
		p.dst, _ = netip.AddrFromSlice(b[24:40])
		end := len(b)
		if pl := int(binary.BigEndian.Uint16(b[4:])); !quoted && 40+pl < end {
			end = 40 + pl
		}
		l4 = b[40:end]
	default:
		return nil, false
	}
	switch p.proto {
	case 6:
		if len(l4) < 8 {
			return nil, false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(l4[0:]), binary.BigEndian.Uint16(l4[2:])
		p.seq = binary.BigEndian.Uint32(l4[4:])
		if len(l4) >= 20 {
			p.ack = binary.BigEndian.Uint32(l4[8:])
			p.flags = l4[13]
			off := int(l4[12]>>4) * 4
			if off >= 20 && off <= len(l4) {
				p.tsval = tcpTSval(l4[20:off])
				p.payload = l4[off:]
			}
		}
	case 17:
		if len(l4) < 8 {
			return nil, false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(l4[0:]), binary.BigEndian.Uint16(l4[2:])
		p.payload = l4[8:]
	case 1, 58:
		if len(l4) < 8 {
			return nil, false
		}
		p.icmpType, p.icmpCode = int(l4[0]), int(l4[1])
		p.icmpID, p.icmpSeq = binary.BigEndian.Uint16(l4[4:]), binary.BigEndian.Uint16(l4[6:])
		p.payload = l4[8:]
		if !quoted && p.isICMPError() {
			p.inner, _ = parse(l4[8:], true)
		}
	default:
		return nil, false
	}
	return p, true
}

func tcpTSval(opts []byte) uint32 {
	for i := 0; i < len(opts); {
		switch opts[i] {
		case 0:
			return 0
		case 1:
			i++
			continue
		}
		if i+1 >= len(opts) || opts[i+1] < 2 {
			return 0
		}
		n := int(opts[i+1])
		if opts[i] == 8 && n == 10 && i+10 <= len(opts) {
			return binary.BigEndian.Uint32(opts[i+2:])
		}
		i += n
	}
	return 0
}

// Marker kinds, as reported.
const (
	markSYN       = "TCP SYN sequence number and timestamp"
	markSYNSeq    = "TCP SYN sequence number only (the timestamp was changed or stripped on the way)"
	markUDP       = "UDP payload magic"
	markICMP      = "ICMP echo payload magic"
	markDNS       = "DNS EDNS option"
	markHTTP      = "HTTP User-Agent"
	markTLS       = "TLS ClientHello ALPN"
	markSSH       = "SSH client version"
	markUnmarked  = ""
	userAgentHTTP = "User-Agent: poke/"
)

// detect returns which poke marker p carries, if any.
func detect(p *pkt) string {
	switch p.proto {
	case 6:
		if p.flags&(tcpSYN|tcpACK) == tcpSYN && uint16(p.seq>>16) == marker.SYNSeqPrefix {
			if p.tsval == marker.SYNTSval {
				return markSYN
			}
			return markSYNSeq
		}
		switch {
		case len(p.payload) == 0:
		case bytes.Contains(p.payload, []byte(userAgentHTTP)):
			return markHTTP
		case bytes.HasPrefix(p.payload, []byte("SSH-2.0-poke_")):
			return markSSH
		case p.payload[0] == 0x16 && bytes.Contains(p.payload, append([]byte{byte(len(marker.ALPN))}, marker.ALPN...)):
			return markTLS
		}
	case 17:
		if marker.HasMagic(p.payload) {
			return markUDP
		}
		opt := binary.BigEndian.AppendUint16(nil, marker.EDNSOptionCode)
		if i := bytes.Index(p.payload, opt); i >= 0 && bytes.HasPrefix(p.payload[min(i+4, len(p.payload)):], []byte("poke/")) {
			return markDNS
		}
	case 1, 58:
		if p.isEchoRequest() && marker.HasMagic(p.payload) {
			return markICMP
		}
	}
	return markUnmarked
}
