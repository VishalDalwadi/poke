//go:build linux

package platform

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	mnl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// TraceTablePrefix starts the name of the temporary table poke adds. The
// process ID follows, so concurrent runs don't collide and stale tables
// from a killed run can be recognised.
const TraceTablePrefix = "poke_trace_"

const (
	nfnlSubsysNFTables = 10
	nftMsgTrace        = 17
	nfnlgrpNFTrace     = 9

	nftaTraceTable           = 1
	nftaTraceChain           = 2
	nftaTraceRuleHandle      = 3
	nftaTraceType            = 4
	nftaTraceVerdict         = 5
	nftaTraceID              = 6
	nftaTraceNetworkHeader   = 8
	nftaTraceTransportHeader = 9
	nftaTracePolicy          = 16

	nftaVerdictCode  = 1
	nftaVerdictChain = 2

	nftTraceTypePolicy = 1
	nftTraceTypeReturn = 2
	nftTraceTypeRule   = 3
)

func (l *Linux) nftConn() (*nftables.Conn, error) {
	if l.NSFD >= 0 {
		return nftables.New(nftables.WithNetNSFd(l.NSFD))
	}
	return nftables.New()
}

type nftSession struct {
	l      *Linux
	flow   Flow
	conn   *nftables.Conn
	table  *nftables.Table
	mon    *mnl.Conn
	mu     sync.Mutex
	events []FirewallEvent
	done   chan struct{}
}

// TraceFirewall implements FirewallTracer with nftables tracing: a
// temporary table sets nftrace on the flow's packets before any other chain
// sees them, and the kernel reports every rule and policy they meet.
func (l *Linux) TraceFirewall(flow Flow) (TraceSession, error) {
	conn, err := l.nftConn()
	if err != nil {
		return nil, err
	}
	removeStaleTraceTables(conn)

	cfg := &mnl.Config{}
	if l.NSFD >= 0 {
		cfg.NetNS = l.NSFD
	}
	mon, err := mnl.Dial(unix.NETLINK_NETFILTER, cfg)
	if err != nil {
		return nil, fmt.Errorf("open netfilter netlink: %w", err)
	}
	if err := mon.JoinGroup(nfnlgrpNFTrace); err != nil {
		mon.Close()
		return nil, fmt.Errorf("subscribe to nftables trace: %w", err)
	}

	s := &nftSession{l: l, flow: flow, conn: conn, mon: mon, done: make(chan struct{})}
	go s.read()

	if err := s.addTable(); err != nil {
		s.mon.Close()
		<-s.done
		return nil, fmt.Errorf("add trace table: %w", err)
	}
	return s, nil
}

func removeStaleTraceTables(conn *nftables.Conn) {
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return
	}
	for _, t := range tables {
		pid, ok := strings.CutPrefix(t.Name, TraceTablePrefix)
		if !ok {
			continue
		}
		if n, err := strconv.Atoi(pid); err == nil && n != os.Getpid() && processExists(n) {
			continue
		}
		conn.DelTable(t)
	}
	_ = conn.Flush()
}

func processExists(pid int) bool {
	return unix.Kill(pid, 0) == nil
}

func (s *nftSession) addTable() error {
	s.table = s.conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: TraceTablePrefix + strconv.Itoa(os.Getpid())})
	prio := nftables.ChainPriorityRef(nftables.ChainPriority(-500))
	accept := nftables.ChainPolicyAccept
	out := s.conn.AddChain(&nftables.Chain{Name: "out", Table: s.table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: prio, Policy: &accept})
	in := s.conn.AddChain(&nftables.Chain{Name: "in", Table: s.table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookPrerouting, Priority: prio, Policy: &accept})
	if s.flow.Listen {
		// Forwarded packets and replies can both pass either hook.
		for _, ch := range []*nftables.Chain{out, in} {
			for _, e := range matchListen(s.flow) {
				s.conn.AddRule(&nftables.Rule{Table: s.table, Chain: ch, Exprs: e})
			}
		}
		return s.conn.Flush()
	}
	s.conn.AddRule(&nftables.Rule{Table: s.table, Chain: out, Exprs: matchFlow(s.flow, Outgoing)})
	s.conn.AddRule(&nftables.Rule{Table: s.table, Chain: in, Exprs: matchFlow(s.flow, Incoming)})
	return s.conn.Flush()
}

// matchFlow builds "meta nfproto X meta l4proto Y ip daddr A tcp dport P
// meta nftrace set 1" (or saddr and sport for incoming).
func matchFlow(f Flow, dir Direction) []expr.Any {
	v6 := f.Remote.Is6()
	nfproto, addrOff, addrLen := byte(unix.NFPROTO_IPV4), uint32(16), uint32(4)
	if dir == Incoming {
		addrOff = 12
	}
	if v6 {
		nfproto, addrOff, addrLen = unix.NFPROTO_IPV6, 24, 16
		if dir == Incoming {
			addrOff = 8
		}
	}
	var l4 byte
	switch f.Proto {
	case "tcp":
		l4 = unix.IPPROTO_TCP
	case "udp":
		l4 = unix.IPPROTO_UDP
	default:
		l4 = unix.IPPROTO_ICMP
		if v6 {
			l4 = unix.IPPROTO_ICMPV6
		}
	}
	e := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{l4}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: addrOff, Len: addrLen},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: f.Remote.AsSlice()},
	}
	if f.RemotePort != 0 && (f.Proto == "tcp" || f.Proto == "udp") {
		portOff := uint32(2)
		if dir == Incoming {
			portOff = 0
		}
		e = append(e,
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: portOff, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, f.RemotePort)},
		)
	}
	return append(e,
		&expr.Immediate{Register: 1, Data: []byte{1}},
		&expr.Meta{Key: expr.MetaKeyNFTRACE, SourceRegister: true, Register: 1},
	)
}

// matchListen builds the trace rules for a listen flow:
//
//   - poke's TCP SYNs to the port, recognised by the marker in the
//     sequence number (other clients of the port are not traced);
//   - poke's ICMP echo requests and their replies, by the payload magic;
//   - UDP to the port, and TCP and UDP from it (replies), limited to 20
//     packets a second so a busy service doesn't flood the trace.
func matchListen(f Flow) [][]expr.Any {
	trace := []expr.Any{
		&expr.Immediate{Register: 1, Data: []byte{1}},
		&expr.Meta{Key: expr.MetaKeyNFTRACE, SourceRegister: true, Register: 1},
	}
	l4 := func(p byte) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{p}},
		}
	}
	port := func(off uint32) []expr.Any {
		return []expr.Any{
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: off, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, f.RemotePort)},
		}
	}
	limit := []expr.Any{&expr.Limit{Type: expr.LimitTypePkts, Rate: 20, Unit: expr.LimitTimeSecond, Burst: 20}}
	cat := func(parts ...[]expr.Any) []expr.Any {
		var out []expr.Any
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	switch f.Proto {
	case "tcp":
		syn := []expr.Any{
			// tcp flags & (syn|ack) == syn
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x12}, Xor: []byte{0}},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x02}},
			// tcp sequence & 0xffff0000 == marker
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 4, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, 0x504B)},
		}
		return [][]expr.Any{
			cat(l4(unix.IPPROTO_TCP), port(2), syn, trace),
			cat(l4(unix.IPPROTO_TCP), port(0), limit, trace),
		}
	case "udp":
		return [][]expr.Any{
			cat(l4(unix.IPPROTO_UDP), port(2), limit, trace),
			cat(l4(unix.IPPROTO_UDP), port(0), limit, trace),
		}
	}
	magic := []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 8, Len: 5},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{'P', 'O', 'K', 'E', 1}},
	}
	return [][]expr.Any{
		cat(l4(unix.IPPROTO_ICMP), magic, trace),
		cat(l4(unix.IPPROTO_ICMPV6), magic, trace),
	}
}

func (s *nftSession) read() {
	defer close(s.done)
	for {
		msgs, err := s.mon.Receive()
		if err != nil {
			return
		}
		for _, m := range msgs {
			if uint16(m.Header.Type) != nfnlSubsysNFTables<<8|nftMsgTrace {
				continue
			}
			ev, ok := parseTrace(m.Data, s.flow)
			if !ok || strings.HasPrefix(ev.Table, TraceTablePrefix) {
				continue
			}
			s.mu.Lock()
			s.events = append(s.events, ev)
			s.mu.Unlock()
		}
	}
}

// Stop implements TraceSession. It waits briefly for late events, removes
// the trace table, and fills in rule text with nft if it is installed.
func (s *nftSession) Stop() ([]FirewallEvent, error) {
	time.Sleep(50 * time.Millisecond)
	s.conn.DelTable(s.table)
	delErr := s.conn.Flush()
	s.mon.Close()
	<-s.done

	s.mu.Lock()
	events := s.events
	s.mu.Unlock()
	addRuleText(s.l, events)
	if delErr != nil {
		return events, fmt.Errorf("remove trace table %s: %w", s.table.Name, delErr)
	}
	return events, nil
}

var familyNames = map[uint8]string{
	unix.NFPROTO_INET: "inet", unix.NFPROTO_IPV4: "ip", unix.NFPROTO_IPV6: "ip6",
	unix.NFPROTO_ARP: "arp", unix.NFPROTO_BRIDGE: "bridge", unix.NFPROTO_NETDEV: "netdev",
}

// Netfilter verdict codes, from linux/netfilter.h.
const (
	nfDrop   = 0
	nfAccept = 1
	nfStolen = 2
	nfQueue  = 3
	nfRepeat = 4
	nfStop   = 5
)

func verdictName(code int32) string {
	switch code {
	case nfDrop:
		return "drop"
	case nfAccept:
		return "accept"
	case nfStolen:
		return "stolen"
	case nfQueue:
		return "queue"
	case nfRepeat:
		return "repeat"
	case nfStop:
		return "stop"
	case -1:
		return "continue"
	case -2:
		return "break"
	case -3:
		return "jump"
	case -4:
		return "goto"
	case -5:
		return "return"
	}
	return fmt.Sprintf("verdict %d", code)
}

// parseTrace decodes an NFT_MSG_TRACE message: a nfgenmsg header followed
// by NFTA_TRACE_* attributes with values in network byte order.
func parseTrace(data []byte, flow Flow) (FirewallEvent, bool) {
	if len(data) < 4 {
		return FirewallEvent{}, false
	}
	ev := FirewallEvent{Backend: "nftables", Family: familyNames[data[0]]}
	ad, err := mnl.NewAttributeDecoder(data[4:])
	if err != nil {
		return ev, false
	}
	ad.ByteOrder = binary.BigEndian
	var netHdr, transHdr []byte
	for ad.Next() {
		switch ad.Type() {
		case nftaTraceTable:
			ev.Table = ad.String()
		case nftaTraceChain:
			ev.Chain = ad.String()
		case nftaTraceRuleHandle:
			ev.Handle = ad.Uint64()
		case nftaTraceType:
			ev.Kind = map[uint32]string{nftTraceTypePolicy: "policy", nftTraceTypeReturn: "return", nftTraceTypeRule: "rule"}[ad.Uint32()]
		case nftaTraceID:
			ev.PacketID = ad.Uint32()
		case nftaTracePolicy:
			ev.Verdict = verdictName(int32(ad.Uint32()))
		case nftaTraceVerdict:
			ad.Nested(func(nad *mnl.AttributeDecoder) error {
				nad.ByteOrder = binary.BigEndian
				for nad.Next() {
					switch nad.Type() {
					case nftaVerdictCode:
						ev.Verdict = verdictName(int32(nad.Uint32()))
					case nftaVerdictChain:
						ev.Target = nad.String()
					}
				}
				return nil
			})
		case nftaTraceNetworkHeader:
			netHdr = ad.Bytes()
		case nftaTraceTransportHeader:
			transHdr = ad.Bytes()
		}
	}
	if ad.Err() != nil {
		return ev, false
	}
	ev.Packet = parseHeaders(netHdr, transHdr, flow)
	return ev, true
}

// parseHeaders extracts addresses and ports from raw IPv4/IPv6 and TCP/UDP
// headers, and works out the direction relative to flow. transport may be
// nil, in which case it is taken from after the network header.
func parseHeaders(network, transport []byte, flow Flow) Packet {
	var p Packet
	var proto byte
	switch {
	case len(network) >= 20 && network[0]>>4 == 4:
		p.Src, _ = netip.AddrFromSlice(network[12:16])
		p.Dst, _ = netip.AddrFromSlice(network[16:20])
		proto = network[9]
		if transport == nil {
			if ihl := int(network[0]&0x0f) * 4; len(network) > ihl {
				transport = network[ihl:]
			}
		}
	case len(network) >= 40 && network[0]>>4 == 6:
		p.Src, _ = netip.AddrFromSlice(network[8:24])
		p.Dst, _ = netip.AddrFromSlice(network[24:40])
		proto = network[6]
		if transport == nil && len(network) > 40 {
			transport = network[40:]
		}
	}
	switch proto {
	case unix.IPPROTO_TCP, unix.IPPROTO_UDP:
		if len(transport) >= 4 {
			p.SrcPort = binary.BigEndian.Uint16(transport[0:2])
			p.DstPort = binary.BigEndian.Uint16(transport[2:4])
		}
	case unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6:
		if len(transport) >= 1 {
			p.ICMPType = int(transport[0])
		}
	}
	return directionOf(p, flow)
}

// addRuleText fills RuleText for rule events using `nft -a list chain`.
func addRuleText(l *Linux, events []FirewallEvent) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return
	}
	type key struct{ family, table, chain string }
	cache := map[key]map[uint64]string{}
	for i, ev := range events {
		if ev.Kind != "rule" || ev.Handle == 0 {
			continue
		}
		k := key{ev.Family, ev.Table, ev.Chain}
		rules, ok := cache[k]
		if !ok {
			rules = listChain(nft, k.family, k.table, k.chain)
			cache[k] = rules
		}
		events[i].RuleText = rules[ev.Handle]
	}
}

func listChain(nft, family, table, chain string) map[uint64]string {
	out, err := exec.Command(nft, "-a", "list", "chain", family, table, chain).Output()
	if err != nil {
		return nil
	}
	rules := map[uint64]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		text, handle, ok := strings.Cut(line, " # handle ")
		if !ok || strings.HasPrefix(line, "chain ") {
			continue
		}
		if h, err := strconv.ParseUint(strings.TrimSpace(handle), 10, 64); err == nil {
			rules[h] = text
		}
	}
	return rules
}
