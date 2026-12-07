package pathprobe

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/VishalDalwadi/poke/internal/marker"
	"github.com/VishalDalwadi/poke/internal/report"
)

var (
	src    = netip.MustParseAddrPort("10.1.0.1:40000")
	remote = netip.MustParseAddr("10.9.9.9")
)

// fakeNet answers probes like a chain of routers ending at remote.
type fakeNet struct {
	t       *testing.T
	proto   string
	routers []netip.Addr // routers[i] answers TTL i+1
	// silentFrom: routers at or after this TTL, and the destination, say
	// nothing. 0 means everything answers.
	silentFrom int
	// silent lists TTLs whose router never answers.
	silent map[int]bool
	// rejectAt makes the router at that TTL answer unreachable with code.
	rejectAt   int
	rejectCode byte
	// noIDReply makes UDP replies carry nothing that identifies the probe.
	noIDReply bool
	replies   chan Packet
	sent      []int
}

func (f *fakeNet) Send(ttl int, pkt []byte) (time.Time, error) {
	f.sent = append(f.sent, ttl)
	now := time.Now()
	if f.silentFrom != 0 && ttl >= f.silentFrom || f.silent[ttl] {
		return now, nil
	}
	if f.rejectAt != 0 && ttl >= f.rejectAt {
		f.replies <- Packet{From: f.routers[f.rejectAt-1], Proto: protoICMP, Data: icmpError(3, f.rejectCode, f.proto, pkt), At: now}
		return now, nil
	}
	if ttl <= len(f.routers) {
		f.replies <- Packet{From: f.routers[ttl-1], Proto: protoICMP, Data: icmpError(11, 0, f.proto, pkt), At: now}
		return now, nil
	}
	switch f.proto {
	case "tcp":
		r := make([]byte, 20)
		copy(r[0:2], pkt[2:4])
		copy(r[2:4], pkt[0:2])
		binary.BigEndian.PutUint32(r[8:], binary.BigEndian.Uint32(pkt[4:])+1)
		r[13] = 0x12
		f.replies <- Packet{From: remote, Proto: protoTCP, Data: r, At: now}
	case "udp":
		r := make([]byte, 12)
		copy(r[0:2], pkt[2:4])
		copy(r[2:4], pkt[0:2])
		if !f.noIDReply {
			copy(r[8:10], pkt[8:10])
		}
		f.replies <- Packet{From: remote, Proto: protoUDP, Data: r, At: now}
	case "icmp":
		r := append([]byte(nil), pkt...)
		r[0] = 0
		f.replies <- Packet{From: remote, Proto: protoICMP, Data: r, At: now}
	}
	return now, nil
}

func (f *fakeNet) Replies() <-chan Packet { return f.replies }
func (f *fakeNet) Close() error           { return nil }

// icmpError quotes an IPv4 header and the first 8 bytes of pkt.
func icmpError(typ, code byte, proto string, pkt []byte) []byte {
	ip := make([]byte, 20)
	ip[0] = 0x45
	switch proto {
	case "tcp":
		ip[9] = protoTCP
	case "udp":
		ip[9] = protoUDP
	default:
		ip[9] = protoICMP
	}
	s, d := src.Addr().As4(), remote.As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	b := append([]byte{typ, code, 0, 0, 0, 0, 0, 0}, ip...)
	return append(b, pkt[:8]...)
}

func routers(n int) []netip.Addr {
	var rs []netip.Addr
	for i := range n {
		rs = append(rs, netip.AddrFrom4([4]byte{192, 168, byte(i + 1), 1}))
	}
	return rs
}

func run(t *testing.T, f *fakeNet, req Request) Result {
	t.Helper()
	f.t = t
	f.replies = make(chan Packet, 1024)
	req.Proto = f.proto
	req.Remote = remote
	if req.Port == 0 && f.proto != "icmp" {
		req.Port = 443
	}
	s := newSession(f, req, src, 0x1234)
	if f.proto == "icmp" {
		s.src = netip.AddrPortFrom(src.Addr(), 0)
		s.codec.sport = 0
	}
	s.roundWait = 30 * time.Millisecond
	return s.Run(context.Background())
}

func replies(res Result) string {
	var b []string
	for _, h := range res.Hops {
		b = append(b, string(h.Reply))
	}
	return strings.Join(b, ",")
}

func TestReachesDestination(t *testing.T) {
	for _, proto := range []string{"tcp", "udp", "icmp"} {
		t.Run(proto, func(t *testing.T) {
			f := &fakeNet{proto: proto, routers: routers(3)}
			req := Request{}
			if proto == "udp" {
				// Like DNS: the reply starts with the probe ID.
				req.ReplyEchoesID = true
				req.Payload = func(id uint16) []byte { return binary.BigEndian.AppendUint16(nil, id) }
			}
			res := run(t, f, req)
			dest, ok := res.Dest()
			if !ok || dest.TTL != 4 {
				t.Fatalf("dest %+v %v, hops %s", dest, ok, replies(res))
			}
			if res.Hops[0].Addr != f.routers[0] || res.Hops[2].Reply != ReplyTimeExceeded {
				t.Errorf("hops %+v", res.Hops)
			}
			a := Analyze(res)
			if a.Verdict != "" || a.Findings[0].Status != report.StatusOK || !strings.Contains(a.Findings[0].Summary, "in 4 hops") {
				t.Errorf("analysis %+v", a)
			}
			// Only the first window is sent: the destination answered in it.
			if len(f.sent) != 5 {
				t.Errorf("sent TTLs %v", f.sent)
			}
		})
	}
}

func TestUnattributedReplyLandsAfterLastRouter(t *testing.T) {
	f := &fakeNet{proto: "udp", routers: routers(2), noIDReply: true}
	res := run(t, f, Request{})
	dest, ok := res.Dest()
	if !ok || dest.TTL != 3 || len(res.Hops) != 3 {
		t.Fatalf("dest %+v %v, hops %s", dest, ok, replies(res))
	}
}

func TestSilentAfterHop(t *testing.T) {
	f := &fakeNet{proto: "tcp", routers: routers(6), silentFrom: 3}
	res := run(t, f, Request{})
	if got := replies(res); got != "time-exceeded,time-exceeded,none,none,none" {
		t.Errorf("hops %s", got)
	}
	a := Analyze(res)
	if a.Verdict != report.VerdictUnreachableUnknown || !a.Silent || a.LastHop != f.routers[1] {
		t.Fatalf("analysis %+v", a)
	}
	if !strings.Contains(a.Cause, "goes dark after hop 2 (192.168.2.1)") || !strings.Contains(a.Cause, "dropped elsewhere, no data") {
		t.Errorf("cause %q", a.Cause)
	}
	// Stops after maxGap silent hops, and retries the silent stretch once.
	maxSent := 0
	for _, ttl := range f.sent {
		maxSent = max(maxSent, ttl)
	}
	if maxSent != 10 {
		t.Errorf("highest TTL sent %d, want 10", maxSent)
	}
}

func TestNothingAnswers(t *testing.T) {
	f := &fakeNet{proto: "udp", routers: routers(2), silentFrom: 1}
	a := Analyze(run(t, f, Request{}))
	if a.Verdict != report.VerdictUnreachableUnknown || !strings.Contains(a.Cause, "right after this machine") {
		t.Errorf("analysis %+v", a)
	}
}

func TestSilentRouterInTheMiddle(t *testing.T) {
	f := &fakeNet{proto: "tcp", routers: routers(3), silent: map[int]bool{2: true}}
	res := run(t, f, Request{})
	if got := replies(res); got != "time-exceeded,none,time-exceeded,syn-ack" {
		t.Errorf("hops %s", got)
	}
	if a := Analyze(res); a.Verdict != "" {
		t.Errorf("verdict %s", a.Verdict)
	}
}

func TestRejectedAtHop(t *testing.T) {
	cases := []struct {
		code  byte
		reply Reply
		cause string
	}{
		{13, ReplyAdminProhibited, "a firewall on 192.168.2.1 rejects this traffic"},
		{0, ReplyNetUnreachable, "192.168.2.1 has no route to 10.9.9.9"},
		{3, ReplyPortUnreachable, "REJECT rule on 192.168.2.1"},
	}
	for _, c := range cases {
		f := &fakeNet{proto: "tcp", routers: routers(4), rejectAt: 2, rejectCode: c.code}
		res := run(t, f, Request{})
		if got := replies(res); got != "time-exceeded,"+string(c.reply) {
			t.Errorf("code %d: hops %s", c.code, got)
		}
		a := Analyze(res)
		if a.Verdict != report.VerdictBlocked || !strings.HasPrefix(a.Cause, "hop 2 (192.168.2.1) rejected tcp/443 to 10.9.9.9") || !strings.Contains(a.Cause, c.cause) {
			t.Errorf("code %d: verdict %s cause %q", c.code, a.Verdict, a.Cause)
		}
	}
}

func TestDestinationRejects(t *testing.T) {
	f := &fakeNet{proto: "tcp", routers: routers(1)}
	f.rejectAt, f.rejectCode = 2, 3
	f.routers = append(f.routers, remote)
	a := Analyze(run(t, f, Request{}))
	if a.Verdict != report.VerdictBlocked || !strings.Contains(a.Cause, "the destination 10.9.9.9 rejects tcp/443 with ICMP port unreachable") {
		t.Errorf("verdict %s cause %q", a.Verdict, a.Cause)
	}
}

func TestUDPPortUnreachableFromDestinationIsReached(t *testing.T) {
	f := &fakeNet{proto: "udp", routers: append(routers(1), remote)}
	f.rejectAt, f.rejectCode = 2, 3
	a := Analyze(run(t, f, Request{}))
	if a.Verdict != "" || !strings.Contains(a.Findings[0].Summary, "nothing listens on that port") {
		t.Errorf("analysis %+v", a)
	}
}

func TestRoutingLoop(t *testing.T) {
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	var rs []netip.Addr
	for i := range 30 {
		if i%2 == 0 {
			rs = append(rs, a)
		} else {
			rs = append(rs, b)
		}
	}
	f := &fakeNet{proto: "icmp", routers: rs}
	an := Analyze(run(t, f, Request{}))
	if an.Verdict != report.VerdictBlocked || !strings.Contains(an.Cause, "routing loop between 10.0.0.1 and 10.0.0.2") {
		t.Errorf("verdict %s cause %q", an.Verdict, an.Cause)
	}
}

func TestSYNIsMarkedAndValid(t *testing.T) {
	c := &codec{proto: "tcp", src: src.Addr(), dst: remote, sport: 40000, dport: 443}
	b := c.buildSYN(0x0105)
	seq := binary.BigEndian.Uint32(b[4:])
	tsval := binary.BigEndian.Uint32(b[28:])
	if !marker.IsMarkedSYN(seq, tsval) || uint16(seq) != 0x0105 {
		t.Errorf("seq %#x tsval %#x", seq, tsval)
	}
	// A valid checksum sums to zero with the pseudo-header.
	if checksum(src.Addr(), remote, protoTCP, b) != 0 {
		t.Error("bad TCP checksum")
	}
	u := (&codec{proto: "udp", src: src.Addr(), dst: remote, sport: 40000, dport: 53}).buildUDP(7)
	if checksum(src.Addr(), remote, protoUDP, u) != 0 {
		t.Error("bad UDP checksum")
	}
	if !marker.HasMagic(u[8:]) {
		t.Error("UDP payload is not marked")
	}
}

func TestIPv6ICMPErrorsMatch(t *testing.T) {
	s6, r6 := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00:9::9")
	c := &codec{proto: "udp", v6: true, src: s6, dst: r6, sport: 40000, dport: 53}
	pkt := c.buildUDP(3)
	ip := make([]byte, 40)
	ip[0] = 0x60
	ip[6] = protoUDP
	copy(ip[8:], s6.AsSlice())
	copy(ip[24:], r6.AsSlice())
	data := append(append([]byte{3, 0, 0, 0, 0, 0, 0, 0}, ip...), pkt...)
	ev, ok := c.match(Packet{From: netip.MustParseAddr("fd00::2"), Proto: protoICMPv6, Data: data})
	if !ok || ev.id != 3 || ev.reply != ReplyTimeExceeded {
		t.Errorf("event %+v ok %v", ev, ok)
	}
	data[0], data[1] = 1, 1
	if ev, _ := c.match(Packet{From: netip.MustParseAddr("fd00::2"), Proto: protoICMPv6, Data: data}); ev.reply != ReplyAdminProhibited {
		t.Errorf("reply %s", ev.reply)
	}
}
