// Package listen implements `poke listen`: run on a machine further along
// the path (a router, a WireGuard hub, a container host, or the
// destination), it watches for poke's marked packets and explains what
// this machine does with them.
package listen

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/workload"
)

// Options configure a listen run.
type Options struct {
	// Proto is "tcp", "udp" or "icmp"; Port is 0 for ICMP.
	Proto string
	Port  uint16
	// From, if valid, keeps only packets from this source.
	From netip.Addr
	// All also reports unmarked packets of the flow.
	All bool
	// Count stops the run after this many marked packets; 0 means no
	// limit.
	Count       int
	PokeVersion string
	// Net defaults to platform.Default().
	Net     platform.Net
	NoTrace bool
	// OnEvent, if set, gets a line for each packet as it is seen.
	OnEvent func(line string)
	// Namer, if set, names containers (Docker API).
	Namer workload.Namer
	// Grace is how long to keep watching for replies and forwarded copies
	// after Count is reached; 0 means one second.
	Grace time.Duration
}

// flowKey identifies a flow as one machine saw it.
type flowKey struct {
	proto    int
	src, dst netip.Addr
	sport    uint16
	dport    uint16
}

func (k flowKey) reverse() flowKey {
	return flowKey{proto: k.proto, src: k.dst, dst: k.src, sport: k.dport, dport: k.sport}
}

func (k flowKey) String() string {
	if k.proto == 1 || k.proto == 58 {
		return fmt.Sprintf("%s -> %s", k.src, k.dst)
	}
	return fmt.Sprintf("%s -> %s", netip.AddrPortFrom(k.src, k.sport), netip.AddrPortFrom(k.dst, k.dport))
}

type reply struct {
	kind     string
	iface    string
	outgoing bool
}

type icmpErr struct {
	what     string
	typ      int
	code     int
	from     netip.Addr
	iface    string
	outgoing bool
}

// flow is everything seen of one poke flow.
type flow struct {
	key     flowKey
	marker  string
	first   time.Time
	last    time.Time
	in      map[string]int // ingress interface -> packets
	maxTTL  int
	arrived int
	// forwardable counts arrivals with TTL left above 1: this machine must
	// forward those if it is not their destination.
	forwardable int
	ids         map[uint64]bool
	outIface    string
	outKey      flowKey
	forwarded   int
	replies     []reply
	errs        []icmpErr
}

// Session is a prepared listen run.
type Session struct {
	opts              Options
	nw                platform.Net
	capture           platform.CaptureSession
	tflow             platform.Flow
	trace             platform.TraceSession
	drops             platform.DropSession
	traceErr, dropErr error

	flows   map[flowKey]*flow
	order   []*flow
	byID    map[uint64]*flow
	byReply map[flowKey]*flow
	ifnames map[int]string
	marked  int
	started time.Time
}

// Start opens the capture and starts tracing. Call it in the network
// namespace to watch; Run may then run on any goroutine.
func Start(opts Options) (*Session, error) {
	nw := opts.Net
	if nw == nil {
		nw = platform.Default()
	}
	c, ok := nw.(platform.Capturer)
	if !ok {
		return nil, platform.ErrUnsupported
	}
	capture, err := c.Capture(platform.CaptureFilter{Proto: opts.Proto, Port: opts.Port})
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			return nil, fmt.Errorf("%w: capturing packets needs root or CAP_NET_RAW (see poke doctor)", err)
		}
		return nil, err
	}
	s := &Session{
		opts: opts, nw: nw, capture: capture,
		tflow:   platform.Flow{Proto: opts.Proto, RemotePort: opts.Port, Listen: true},
		flows:   map[flowKey]*flow{},
		byID:    map[uint64]*flow{},
		byReply: map[flowKey]*flow{},
		ifnames: map[int]string{},
	}
	if opts.NoTrace {
		return s, nil
	}
	if ft, ok := nw.(platform.FirewallTracer); ok {
		s.trace, s.traceErr = ft.TraceFirewall(s.tflow)
	} else {
		s.traceErr = platform.ErrUnsupported
	}
	if dw, ok := nw.(platform.DropWatcher); ok {
		s.drops, s.dropErr = dw.WatchDrops(s.tflow)
	} else {
		s.dropErr = platform.ErrUnsupported
	}
	return s, nil
}

// Run watches until ctx ends or Count marked packets were seen, then
// returns the report.
func (s *Session) Run(ctx context.Context) *report.Report {
	s.started = time.Now()
	r := report.New(report.ModeListen, s.opts.PokeVersion)
	r.StartedAt = s.started.UTC()
	r.Probe = report.Probe{Input: s.command(), Template: s.opts.Proto, Transport: s.opts.Proto, Port: s.opts.Port,
		Family: "any", Success: "poke's marked packets arrive, and this machine answers or forwards them"}
	if s.opts.From.IsValid() {
		r.Probe.Host = s.opts.From.String()
		r.Probe.Family = map[bool]string{true: "ipv4", false: "ipv6"}[s.opts.From.Unmap().Is4()]
	}
	defer func() { r.DurationMillis = float64(time.Since(s.started).Microseconds()) / 1000 }()

	var grace <-chan time.Time
loop:
	for {
		select {
		case p, ok := <-s.capture.Packets():
			if !ok {
				break loop
			}
			s.handle(p)
			if grace == nil && s.opts.Count > 0 && s.marked >= s.opts.Count {
				g := s.opts.Grace
				if g == 0 {
					g = time.Second
				}
				grace = time.After(g)
			}
		case <-grace:
			break loop
		case <-ctx.Done():
			break loop
		}
	}
	s.capture.Close()
	var events []platform.FirewallEvent
	var drops []platform.Drop
	if s.trace != nil {
		events, s.traceErr = s.trace.Stop()
	}
	if s.drops != nil {
		drops, s.dropErr = s.drops.Stop()
	}
	s.analyze(r, events, drops)
	return r
}

func (s *Session) command() string {
	c := "listen --proto " + s.opts.Proto
	if s.opts.Port != 0 {
		c += fmt.Sprintf(" --port %d", s.opts.Port)
	}
	if s.opts.From.IsValid() {
		c += " --from " + s.opts.From.String()
	}
	return c
}

func (s *Session) ifname(i int) string {
	if n, ok := s.ifnames[i]; ok {
		return n
	}
	n := fmt.Sprintf("if%d", i)
	if l, err := s.nw.LinkByIndex(i); err == nil {
		n = l.Name
	}
	s.ifnames[i] = n
	return n
}

func (s *Session) event(format string, args ...any) {
	if s.opts.OnEvent != nil {
		s.opts.OnEvent(time.Now().Format("15:04:05.000") + "  " + fmt.Sprintf(format, args...))
	}
}

func keyOf(p *pkt) flowKey {
	k := flowKey{proto: p.proto, src: p.src.Unmap(), dst: p.dst.Unmap(), sport: p.sport, dport: p.dport}
	if p.isICMP() {
		k.sport, k.dport = p.icmpID, 0
	}
	return k
}

// identity tells one packet of a flow from another, and survives NAT: it
// matches the copy a forwarder sends out to the one that came in.
func identity(p *pkt) uint64 {
	h := fnv.New64a()
	switch {
	case p.proto == 6:
		fmt.Fprintf(h, "tcp %d %d", p.seq, p.flags)
	case p.isICMP():
		fmt.Fprintf(h, "icmp %d %d", p.icmpID, p.icmpSeq)
	default:
		h.Write([]byte("udp"))
	}
	h.Write(p.payload)
	return h.Sum64()
}

// towardPort reports whether p goes to the watched service.
func (s *Session) towardPort(p *pkt) bool {
	if p.isICMP() {
		return s.opts.Proto == "icmp" && p.isEchoRequest()
	}
	return p.dport == s.opts.Port
}

// markedOther reports whether p carries the poke marker for the watched
// protocol but goes to another port, as after DNAT to a different port.
// Marked packets of other protocols, such as a poke ICMP echo while
// watching TCP, belong to another run and are ignored.
func (s *Session) markedOther(p *pkt) bool {
	switch {
	case p.isICMP():
		return s.opts.Proto == "icmp" && detect(p) != markUnmarked
	case p.proto == 6 && s.opts.Proto != "tcp", p.proto == 17 && s.opts.Proto != "udp":
		return false
	}
	return detect(p) != markUnmarked
}

func (s *Session) fromPort(p *pkt) bool {
	if p.isICMP() {
		return s.opts.Proto == "icmp" && p.isEchoReply()
	}
	return p.sport == s.opts.Port
}

func tcpKind(p *pkt) string {
	switch {
	case p.flags&tcpRST != 0:
		return "RST"
	case p.flags&(tcpSYN|tcpACK) == tcpSYN|tcpACK:
		return "SYN-ACK"
	case p.flags&tcpSYN != 0:
		return "SYN"
	case p.flags&tcpFIN != 0:
		return "FIN"
	case len(p.payload) > 0:
		return "data"
	}
	return "ACK"
}

func describe(p *pkt) string {
	switch {
	case p.proto == 6:
		return "tcp " + tcpKind(p)
	case p.proto == 17:
		return fmt.Sprintf("udp %d bytes", len(p.payload))
	case p.isEchoRequest():
		return "icmp echo request"
	case p.isEchoReply():
		return "icmp echo reply"
	}
	return icmpName(p.v6, p.icmpType, p.icmpCode)
}

func (s *Session) handle(cp platform.CapturedPacket) {
	p, ok := parse(cp.Data, false)
	if !ok {
		return
	}
	iface := s.ifname(cp.Ifindex)
	if iface == "lo" && cp.Outgoing {
		return // loopback shows every packet twice
	}
	switch {
	case p.isICMPError():
		s.handleError(p, iface, cp.Outgoing)
	case !cp.Outgoing && (s.towardPort(p) || s.markedOther(p)):
		s.handleArrival(p, iface, cp.At)
	case cp.Outgoing && (s.towardPort(p) || s.markedOther(p)):
		s.handleForwarded(p, iface)
	case s.fromPort(p):
		s.handleReply(p, iface, cp.Outgoing)
	}
}

func (s *Session) handleArrival(p *pkt, iface string, at time.Time) {
	if s.opts.From.IsValid() && p.src.Unmap() != s.opts.From.Unmap() {
		return
	}
	k := keyOf(p)
	f := s.flows[k]
	m := detect(p)
	if f == nil {
		if m == markUnmarked && !s.opts.All {
			return
		}
		f = &flow{key: k, first: at, in: map[string]int{}, ids: map[uint64]bool{}}
		s.flows[k] = f
		s.order = append(s.order, f)
		s.byReply[k.reverse()] = f
	}
	if f.marker == "" || f.marker == markSYNSeq && m == markSYN {
		f.marker = m
	}
	f.last = at
	f.arrived++
	f.in[iface]++
	f.maxTTL = max(f.maxTTL, p.ttl)
	if p.ttl > 1 {
		f.forwardable++
	}
	id := identity(p)
	f.ids[id] = true
	s.byID[id] = f
	if m != markUnmarked {
		s.marked++
	}
	// Marked packets are what poke listen is for; only the exceptions
	// (shown with --all) say so.
	label := ""
	if f.marker == "" {
		label = " (unmarked)"
	}
	s.event("arrived    %-8s %s  %s, ttl %d%s", iface, k, describe(p), p.ttl, label)
}

func (s *Session) handleForwarded(p *pkt, iface string) {
	f := s.byID[identity(p)]
	if f == nil {
		return // sent by this machine, not forwarded
	}
	k := keyOf(p)
	f.forwarded++
	f.outIface, f.outKey = iface, k
	s.byReply[k.reverse()] = f
	nat := ""
	if k != f.key {
		nat = " (rewritten from " + f.key.String() + ")"
	}
	s.event("forwarded  %-8s %s  %s%s", iface, k, describe(p), nat)
}

func (s *Session) handleReply(p *pkt, iface string, outgoing bool) {
	k := keyOf(p)
	if p.isICMP() {
		// Replies carry the request's ID; the request's key has it as the
		// source "port".
		k = flowKey{proto: p.proto, src: p.src.Unmap(), dst: p.dst.Unmap(), dport: p.icmpID}
	}
	f := s.byReply[k]
	if f == nil {
		return
	}
	kind := describe(p)
	f.replies = append(f.replies, reply{kind: kind, iface: iface, outgoing: outgoing})
	dir := "reply in "
	if outgoing {
		dir = "reply out"
	}
	s.event("%s  %-8s %s  %s", dir, iface, k, kind)
}

func (s *Session) handleError(p *pkt, iface string, outgoing bool) {
	in := p.inner
	if in == nil {
		return
	}
	k := keyOf(in)
	f := s.flows[k]
	if f == nil {
		// The quoted packet may be the forwarded copy, after NAT.
		for _, g := range s.order {
			if g.forwarded > 0 && g.outKey == k {
				f = g
				break
			}
		}
	}
	if f == nil {
		return
	}
	e := icmpErr{what: icmpName(p.v6, p.icmpType, p.icmpCode), typ: p.icmpType, code: p.icmpCode, from: p.src.Unmap(), iface: iface, outgoing: outgoing}
	f.errs = append(f.errs, e)
	verb := "received"
	if outgoing {
		verb = "sent    "
	}
	s.event("%s   %-8s %s about %s from %s", verb, iface, e.what, k, e.from)
}

func icmpName(v6 bool, typ, code int) string {
	if v6 {
		switch typ {
		case 1:
			switch code {
			case 0:
				return "ICMPv6 no route to destination"
			case 1:
				return "ICMPv6 administratively prohibited"
			case 3:
				return "ICMPv6 address unreachable"
			case 4:
				return "ICMPv6 port unreachable"
			}
			return fmt.Sprintf("ICMPv6 destination unreachable (code %d)", code)
		case 2:
			return "ICMPv6 packet too big"
		case 3:
			return "ICMPv6 time exceeded"
		}
		return fmt.Sprintf("ICMPv6 type %d code %d", typ, code)
	}
	switch typ {
	case 11:
		return "ICMP time exceeded"
	case 3:
		switch code {
		case 0:
			return "ICMP network unreachable"
		case 1:
			return "ICMP host unreachable"
		case 3:
			return "ICMP port unreachable"
		case 4:
			return "ICMP fragmentation needed"
		case 9, 10, 13:
			return "ICMP administratively prohibited"
		}
		return fmt.Sprintf("ICMP destination unreachable (code %d)", code)
	}
	return fmt.Sprintf("ICMP type %d code %d", typ, code)
}

func isTimeExceeded(e icmpErr) bool {
	return (e.typ == 11 && !strings.HasPrefix(e.what, "ICMPv6")) || (e.typ == 3 && strings.HasPrefix(e.what, "ICMPv6"))
}

// conv is the flows from one source to the watched port.
type conv struct {
	peer  netip.Addr
	dst   netip.Addr
	flows []*flow
	last  time.Time
}

func (s *Session) convs() []*conv {
	by := map[netip.Addr]*conv{}
	var out []*conv
	for _, f := range s.order {
		c := by[f.key.src]
		if c == nil {
			c = &conv{peer: f.key.src, dst: f.key.dst}
			by[f.key.src] = c
			out = append(out, c)
		}
		c.flows = append(c.flows, f)
		if f.last.After(c.last) {
			c.last, c.dst = f.last, f.key.dst
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].last.Before(out[j].last) })
	return out
}
