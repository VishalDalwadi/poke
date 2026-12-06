// Package pathprobe sends the probe's real protocol to the real port with
// increasing TTL, like traceroute, and explains what came back: which hop
// answered, which hop rejected the traffic, or after which hop it went
// silent.
//
// The probes carry the poke marker, so `poke listen` on a machine further
// along sees them too.
package pathprobe

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// Reply is what came back for a probe.
type Reply string

const (
	ReplyNone             Reply = "none"
	ReplyTimeExceeded     Reply = "time-exceeded"
	ReplySYNACK           Reply = "syn-ack"
	ReplyRST              Reply = "rst"
	ReplyUDP              Reply = "udp-reply"
	ReplyEcho             Reply = "echo-reply"
	ReplyPortUnreachable  Reply = "port-unreachable"
	ReplyNetUnreachable   Reply = "net-unreachable"
	ReplyHostUnreachable  Reply = "host-unreachable"
	ReplyProtoUnreachable Reply = "protocol-unreachable"
	ReplyAdminProhibited  Reply = "admin-prohibited"
	ReplyPacketTooBig     Reply = "packet-too-big"
	ReplyUnreachable      Reply = "unreachable"
)

// unreachable reports whether r is an ICMP destination unreachable, which
// ends the path: nothing beyond the sender will see the probe.
func (r Reply) unreachable() bool {
	switch r {
	case ReplyPortUnreachable, ReplyNetUnreachable, ReplyHostUnreachable, ReplyProtoUnreachable,
		ReplyAdminProhibited, ReplyUnreachable:
		return true
	}
	return false
}

// direct reports whether r can only come from the destination itself.
func (r Reply) direct() bool {
	switch r {
	case ReplySYNACK, ReplyRST, ReplyUDP, ReplyEcho:
		return true
	}
	return false
}

// ErrUnsupported means this platform has no path prober.
var ErrUnsupported = errors.New("path probe not supported on this platform")

// Request describes the flow to probe.
type Request struct {
	// Proto is "tcp", "udp" or "icmp".
	Proto  string
	Remote netip.Addr
	// Port is 0 for ICMP.
	Port uint16
	// Payload builds the UDP payload of probe id. Nil, or a nil result,
	// means the poke marker payload.
	Payload func(id uint16) []byte
	// ReplyEchoesID is true when a UDP reply starts with the probe ID, as
	// a DNS response does.
	ReplyEchoesID bool
	// MaxHops is the highest TTL sent; 0 means 30.
	MaxHops int
	// SrcPort, if set, is the TCP or UDP source port to send from instead
	// of a reserved one: the WireGuard device's port for its outer path,
	// so firewalls treat the probes like its traffic.
	SrcPort uint16
	// Mark is the firewall mark to put on the probes (SO_MARK), so they
	// are routed like a WireGuard device's own packets.
	Mark uint32
	// Size pads UDP probes to this many bytes of IP packet, and DF sets
	// Don't Fragment: a path MTU probe.
	Size int
	DF   bool
}

// Hop is the answer for one TTL.
type Hop struct {
	TTL   int
	Addr  netip.Addr
	Reply Reply
	// ICMPType and ICMPCode are set for ICMP replies.
	ICMPType, ICMPCode int
	// MTU is the next-hop MTU of a packet-too-big reply.
	MTU int
	RTT time.Duration
	// Retried is true when only the second probe got an answer.
	Retried bool
}

// Result is what a run saw.
type Result struct {
	Req Request
	// Src is the source address and port the probes left from.
	Src netip.AddrPort
	// Hops holds TTL 1 to the last TTL worth showing, with ReplyNone for
	// silent ones.
	Hops []Hop
	// Sent is the number of probes sent.
	Sent int
	// SendErr is the first error from sending, if any.
	SendErr error
	// Window and RoundWait are the schedule used, for the report.
	RoundWait time.Duration
}

// Transport sends probes and delivers what comes back. Linux implements it
// with raw sockets; tests use a fake.
type Transport interface {
	// Send sends a transport-layer packet with the given TTL and returns
	// the time it left.
	Send(ttl int, packet []byte) (time.Time, error)
	// Replies delivers received packets until Close.
	Replies() <-chan Packet
	Close() error
}

// Session is a prepared path probe: its sockets are open, so the source
// port is known before any packet is sent.
type Session struct {
	tr    Transport
	codec *codec
	req   Request
	src   netip.AddrPort
	// window is how many TTLs are sent at once; roundWait how long to
	// wait for their answers.
	window    int
	roundWait time.Duration
	// maxGap is how many silent TTLs in a row end the run.
	maxGap int
}

// LocalPort is the source port of the probes, 0 for ICMP. Its replies are
// not meant for any socket, so the firewall analysis leaves them out.
func (s *Session) LocalPort() uint16 { return s.src.Port() }

// SetMaxHops changes the highest TTL a session that hasn't run will send.
func (s *Session) SetMaxHops(n int) { s.req.MaxHops = n }

// Close releases the sockets of a session that will not run.
func (s *Session) Close() error { return s.tr.Close() }

func newSession(tr Transport, req Request, src netip.AddrPort, icmpID uint16) *Session {
	if req.MaxHops == 0 {
		req.MaxHops = 30
	}
	remote := req.Remote.Unmap()
	req.Remote = remote
	return &Session{
		tr:  tr,
		req: req,
		src: src,
		codec: &codec{
			proto: req.Proto, v6: remote.Is6(), src: src.Addr(), dst: remote,
			sport: src.Port(), dport: req.Port, icmpID: icmpID,
			payload: req.Payload, echoesID: req.ReplyEchoesID, size: req.Size,
		},
		window:    5,
		roundWait: time.Second,
		maxGap:    8,
	}
}

type sent struct {
	ttl     int
	attempt int
	at      time.Time
}

func probeID(ttl, attempt int) uint16 { return uint16(attempt<<8 | ttl) }

// Run sends the probes and collects the answers, until the destination or
// a rejecting hop answers, the path goes silent for maxGap hops, MaxHops
// is reached, or ctx ends. It closes the session.
func (s *Session) Run(ctx context.Context) Result {
	defer s.tr.Close()
	res := Result{Req: s.req, Src: s.src, RoundWait: s.roundWait}
	got := map[int]Hop{}
	sentAt := map[uint16]sent{}
	limit := s.req.MaxHops
	endTTL := 0 // the TTL of the destination or of a rejecting hop
	var unattributed *event
	lastAnswer := 0
	next := 1

	send := func(ttl, attempt int) {
		id := probeID(ttl, attempt)
		at, err := s.tr.Send(ttl, s.codec.build(id))
		if err != nil {
			if res.SendErr == nil {
				res.SendErr = err
			}
			return
		}
		sentAt[id] = sent{ttl: ttl, attempt: attempt, at: at}
		res.Sent++
	}
	handle := func(ev event) {
		if ev.id < 0 {
			if unattributed == nil {
				unattributed = &ev
				// The destination answered; nothing beyond what was
				// sent is needed.
				limit = min(limit, next-1)
			}
			return
		}
		sn, ok := sentAt[uint16(ev.id)]
		if !ok {
			return
		}
		if _, seen := got[sn.ttl]; seen {
			return
		}
		got[sn.ttl] = Hop{TTL: sn.ttl, Addr: ev.from, Reply: ev.reply, ICMPType: ev.icmpType, ICMPCode: ev.icmpCode,
			MTU: ev.mtu, RTT: ev.at.Sub(sn.at), Retried: sn.attempt > 0}
		lastAnswer = max(lastAnswer, sn.ttl)
		if ev.reply.direct() || ev.reply.unreachable() || ev.from == s.codec.dst && ev.reply != ReplyTimeExceeded {
			if endTTL == 0 || sn.ttl < endTTL {
				endTTL = sn.ttl
			}
			limit = min(limit, endTTL)
		}
	}
	// answered reports whether every TTL up to the end that matters has
	// an answer, so waiting longer gains nothing.
	answered := func(upTo int) bool {
		if endTTL != 0 {
			upTo = min(upTo, endTTL)
		}
		for ttl := 1; ttl <= upTo; ttl++ {
			if _, ok := got[ttl]; !ok {
				return unattributed != nil && ttl > lastAnswer
			}
		}
		return true
	}
	wait := func(upTo int) bool {
		t := time.NewTimer(s.roundWait)
		defer t.Stop()
		for !answered(upTo) {
			select {
			case p, ok := <-s.tr.Replies():
				if !ok {
					return false
				}
				if ev, ok := s.codec.match(p); ok {
					handle(ev)
				}
			case <-t.C:
				return true
			case <-ctx.Done():
				return false
			}
		}
		return true
	}

	alive := true
	for alive && next <= limit {
		end := min(next+s.window-1, limit)
		for ttl := next; ttl <= end; ttl++ {
			send(ttl, 0)
		}
		next = end + 1
		if res.Sent == 0 {
			break
		}
		alive = wait(next - 1)
		if lastAnswer+s.maxGap < next {
			break
		}
	}

	// One more try for the TTLs that matter and stayed silent: below the
	// end if there is one, else the silent stretch after the last answer.
	upper := next - 1
	if endTTL != 0 {
		upper = endTTL - 1
	} else if unattributed != nil {
		upper = lastAnswer
	} else {
		upper = min(upper, lastAnswer+s.maxGap)
	}
	retried := false
	if alive && res.Sent > 0 {
		for ttl := 1; ttl <= upper; ttl++ {
			if _, ok := got[ttl]; !ok {
				send(ttl, 1)
				retried = true
			}
		}
		if retried {
			wait(upper)
		}
	}

	// Take in whatever already arrived.
drain:
	for {
		select {
		case p, ok := <-s.tr.Replies():
			if !ok {
				break drain
			}
			if ev, ok := s.codec.match(p); ok {
				handle(ev)
			}
		default:
			break drain
		}
	}

	if unattributed != nil && endTTL == 0 {
		// A reply that doesn't say which probe it answers: the
		// destination is the hop after the last router that answered.
		endTTL = lastAnswer + 1
		hop := Hop{TTL: endTTL, Addr: unattributed.from, Reply: unattributed.reply}
		if sn, ok := sentAt[probeID(endTTL, 0)]; ok {
			hop.RTT = unattributed.at.Sub(sn.at)
		}
		got[endTTL] = hop
		lastAnswer = max(lastAnswer, endTTL)
	}

	last := endTTL
	if last == 0 {
		// Show a few silent hops after the last answer.
		last = min(lastAnswer+3, next-1)
	}
	for ttl := 1; ttl <= last; ttl++ {
		h, ok := got[ttl]
		if !ok {
			h = Hop{TTL: ttl, Reply: ReplyNone}
		}
		res.Hops = append(res.Hops, h)
	}
	return res
}

// Dest returns the hop where the destination answered.
func (r *Result) Dest() (Hop, bool) {
	for _, h := range r.Hops {
		if h.Addr == r.Req.Remote && h.Reply != ReplyTimeExceeded {
			return h, true
		}
	}
	return Hop{}, false
}

// Rejected returns the first hop other than the destination that answered
// with an ICMP destination unreachable.
func (r *Result) Rejected() (Hop, bool) {
	for _, h := range r.Hops {
		if h.Addr != r.Req.Remote && h.Reply.unreachable() {
			return h, true
		}
	}
	return Hop{}, false
}

// LastAnswer returns the highest hop that answered, if any.
func (r *Result) LastAnswer() (Hop, bool) {
	for i := len(r.Hops) - 1; i >= 0; i-- {
		if r.Hops[i].Reply != ReplyNone {
			return r.Hops[i], true
		}
	}
	return Hop{}, false
}
