package listen

import (
	"encoding/binary"
	"testing"

	"github.com/VishalDalwadi/poke/internal/marker"
)

func ip4(proto byte, ttl byte, l4 []byte) []byte {
	b := make([]byte, 20)
	b[0], b[8], b[9] = 0x45, ttl, proto
	binary.BigEndian.PutUint16(b[2:], uint16(20+len(l4)))
	copy(b[12:], []byte{10, 1, 0, 1})
	copy(b[16:], []byte{10, 2, 0, 2})
	return append(b, l4...)
}

func tcp(flags byte, seq uint32, opts []byte, payload string) []byte {
	b := make([]byte, 20+len(opts))
	binary.BigEndian.PutUint16(b[0:], 40000)
	binary.BigEndian.PutUint16(b[2:], 443)
	binary.BigEndian.PutUint32(b[4:], seq)
	b[12] = byte((20+len(opts))/4) << 4
	b[13] = flags
	copy(b[20:], opts)
	return append(b, payload...)
}

func udp(payload []byte) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:], 40000)
	binary.BigEndian.PutUint16(b[2:], 53)
	return append(b, payload...)
}

func TestDetect(t *testing.T) {
	ts := []byte{1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(ts[4:], marker.SYNTSval)
	edns := binary.BigEndian.AppendUint16([]byte("....header...."), marker.EDNSOptionCode)
	edns = append(binary.BigEndian.AppendUint16(edns, 9), "poke/test"...)
	for name, c := range map[string]struct {
		b    []byte
		want string
	}{
		"syn":        {ip4(6, 64, tcp(tcpSYN, marker.SYNSeq(3), ts, "")), markSYN},
		"syn no ts":  {ip4(6, 64, tcp(tcpSYN, marker.SYNSeq(3), nil, "")), markSYNSeq},
		"plain syn":  {ip4(6, 64, tcp(tcpSYN, 12345, ts, "")), markUnmarked},
		"http":       {ip4(6, 64, tcp(tcpACK, 1, nil, "GET / HTTP/1.1\r\nUser-Agent: poke/test\r\n\r\n")), markHTTP},
		"ssh":        {ip4(6, 64, tcp(tcpACK, 1, nil, "SSH-2.0-poke_test\r\n")), markSSH},
		"tls":        {ip4(6, 64, tcp(tcpACK, 1, nil, "\x16\x03\x01....\x06poke/1")), markTLS},
		"udp magic":  {ip4(17, 64, udp(marker.Payload("test"))), markUDP},
		"dns":        {ip4(17, 64, udp(edns)), markDNS},
		"plain udp":  {ip4(17, 64, udp([]byte("hello"))), markUnmarked},
		"icmp echo":  {ip4(1, 64, append([]byte{8, 0, 0, 0, 0, 1, 0, 1}, marker.Payload("test")...)), markICMP},
		"icmp other": {ip4(1, 64, append([]byte{0, 0, 0, 0, 0, 1, 0, 1}, marker.Payload("test")...)), markUnmarked},
	} {
		p, ok := parse(c.b, false)
		if !ok {
			t.Errorf("%s: did not parse", name)
			continue
		}
		if got := detect(p); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestParseICMPErrorQuotesPacket(t *testing.T) {
	inner := ip4(6, 1, tcp(tcpSYN, marker.SYNSeq(1), nil, ""))[:28]
	p, ok := parse(ip4(1, 64, append([]byte{11, 0, 0, 0, 0, 0, 0, 0}, inner...)), false)
	if !ok || !p.isICMPError() || p.inner == nil || p.inner.dport != 443 || p.inner.seq != marker.SYNSeq(1) {
		t.Fatalf("%+v", p)
	}
}

// A marked packet of another protocol belongs to another poke run: a TCP
// listen must not count a marked ICMP echo or UDP datagram as an arrival.
func TestMarkedOtherProtocolIgnored(t *testing.T) {
	ts := []byte{1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(ts[4:], marker.SYNTSval)
	echo := ip4(1, 64, append([]byte{8, 0, 0, 0, 0, 1, 0, 1}, marker.Payload("test")...))
	udpm := ip4(17, 64, udp(marker.Payload("test")))
	syn := ip4(6, 64, tcp(tcpSYN, marker.SYNSeq(3), ts, ""))
	for _, c := range []struct {
		proto string
		b     []byte
		want  bool
	}{
		{"tcp", echo, false}, {"tcp", udpm, false}, {"tcp", syn, true},
		{"udp", syn, false}, {"udp", udpm, true},
		{"icmp", echo, true}, {"icmp", syn, false},
	} {
		p, _ := parse(c.b, false)
		s := &Session{opts: Options{Proto: c.proto, Port: 5999}}
		if got := s.markedOther(p); got != c.want {
			t.Errorf("%s listen, %s packet: markedOther = %v, want %v", c.proto, describe(p), got, c.want)
		}
	}
}
