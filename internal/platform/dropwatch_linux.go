//go:build linux

package platform

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// dropEvent mirrors struct event in bpf/dropwatch.c.
type dropEvent struct {
	Family   uint8
	Proto    uint8
	ICMPType uint8
	_        uint8
	Reason   uint32
	Location uint64
	Saddr    [16]byte
	Daddr    [16]byte
	Sport    uint16 // network byte order
	Dport    uint16 // network byte order
	Ifindex  int32
}

type dropSession struct {
	l      *Linux
	flow   Flow
	objs   dropwatchObjects
	link   link.Link
	rd     *ringbuf.Reader
	mu     sync.Mutex
	events []dropEvent
	done   chan struct{}
}

// WatchDrops implements DropWatcher with an eBPF program on the
// skb:kfree_skb tracepoint. The tracepoint is global; the program keeps
// only drops in this network namespace.
func (l *Linux) WatchDrops(flow Flow) (DropSession, error) {
	_ = rlimit.RemoveMemlock()
	s := &dropSession{l: l, flow: flow, done: make(chan struct{})}
	if err := loadDropwatchObjects(&s.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load eBPF drop watcher: verifier rejected it: %v", ve)
		}
		return nil, fmt.Errorf("load eBPF drop watcher: %w", err)
	}

	cfg := dropwatchConfig{Family: 4, Port: htons(flow.RemotePort)}
	if flow.Remote.Is6() {
		cfg.Family = 6
	}
	if flow.Listen {
		cfg.Listen = 1
	}
	switch flow.Proto {
	case "tcp":
		cfg.Proto = unix.IPPROTO_TCP
	case "udp":
		cfg.Proto = unix.IPPROTO_UDP
	default:
		cfg.Proto = unix.IPPROTO_ICMP
		if flow.Remote.Is6() {
			cfg.Proto = unix.IPPROTO_ICMPV6
		}
		if flow.Listen {
			cfg.Proto = 0 // either ICMP or ICMPv6
		}
		cfg.Port = 0
	}
	copy(cfg.Addr[:], flow.Remote.AsSlice())
	cfg.Netns = l.netnsInode()
	if err := s.objs.Config.Put(uint32(0), cfg); err != nil {
		s.objs.Close()
		return nil, err
	}

	lk, err := link.AttachTracing(link.TracingOptions{Program: s.objs.PokeKfreeSkb, AttachType: ebpf.AttachTraceRawTp})
	if err != nil {
		s.objs.Close()
		return nil, fmt.Errorf("attach to skb:kfree_skb: %w", err)
	}
	s.link = lk
	rd, err := ringbuf.NewReader(s.objs.Events)
	if err != nil {
		lk.Close()
		s.objs.Close()
		return nil, err
	}
	s.rd = rd
	go s.read()
	return s, nil
}

// netnsInode returns the inode number that identifies the network
// namespace, or 0 if it can't be read (then drops in every namespace are
// reported).
func (l *Linux) netnsInode() uint32 {
	var st unix.Stat_t
	var err error
	if l.NSFD >= 0 {
		err = unix.Fstat(l.NSFD, &st)
	} else {
		err = unix.Stat("/proc/thread-self/ns/net", &st)
	}
	if err != nil {
		return 0
	}
	return uint32(st.Ino)
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func (s *dropSession) read() {
	defer close(s.done)
	for {
		rec, err := s.rd.Read()
		if err != nil {
			return
		}
		var ev dropEvent
		if len(rec.RawSample) < binary.Size(ev) {
			continue
		}
		if _, err := binary.Decode(rec.RawSample, binary.NativeEndian, &ev); err != nil {
			continue
		}
		s.mu.Lock()
		s.events = append(s.events, ev)
		s.mu.Unlock()
	}
}

// Stop implements DropSession.
func (s *dropSession) Stop() ([]Drop, error) {
	time.Sleep(50 * time.Millisecond)
	s.link.Close()
	s.rd.Close()
	<-s.done
	s.objs.Close()

	s.mu.Lock()
	events := s.events
	s.mu.Unlock()
	if len(events) == 0 {
		return nil, nil
	}
	reasons := dropReasonNames()
	syms := loadKallsyms()
	drops := make([]Drop, 0, len(events))
	for _, ev := range events {
		d := Drop{Reason: reasons[ev.Reason], Location: syms.lookup(ev.Location)}
		n := 4
		if ev.Family == 6 {
			n = 16
		}
		src, _ := netip.AddrFromSlice(ev.Saddr[:n])
		dst, _ := netip.AddrFromSlice(ev.Daddr[:n])
		hdr := Packet{Src: src, Dst: dst, ICMPType: int(ev.ICMPType)}
		if ev.Proto == unix.IPPROTO_TCP || ev.Proto == unix.IPPROTO_UDP {
			hdr.SrcPort, hdr.DstPort = htons(ev.Sport), htons(ev.Dport)
		}
		d.Packet = directionOf(hdr, s.flow)
		if d.Reason == "" && ev.Reason != 0 {
			d.Reason = "reason " + strconv.Itoa(int(ev.Reason))
		}
		if ev.Ifindex > 0 {
			if l, err := s.l.LinkByIndex(int(ev.Ifindex)); err == nil {
				d.Interface = l.Name
			}
		}
		drops = append(drops, d)
	}
	return drops, nil
}

func directionOf(p Packet, flow Flow) Packet {
	p.Direction = Outgoing
	if flow.Listen {
		switch {
		case flow.Proto != "icmp" && p.DstPort == flow.RemotePort:
			p.Direction = Incoming
		case flow.Proto == "icmp" && (p.ICMPType == 8 || p.ICMPType == 128):
			p.Direction = Incoming
		}
		return p
	}
	switch {
	case flow.RemotePort != 0 && p.SrcPort == flow.RemotePort && p.Src == flow.Remote:
		p.Direction = Incoming
	case flow.RemotePort == 0 && p.Src == flow.Remote && p.Dst != flow.Remote:
		p.Direction = Incoming
	case flow.RemotePort == 0 && p.Src == flow.Remote && (p.ICMPType == 0 || p.ICMPType == 129):
		p.Direction = Incoming
	}
	return p
}

var (
	reasonOnce  sync.Once
	reasonNames map[uint32]string
)

// dropReasonNames maps enum skb_drop_reason values to names without the
// SKB_DROP_REASON_ prefix, read from the running kernel's BTF so they are
// right for this kernel version.
func dropReasonNames() map[uint32]string {
	reasonOnce.Do(func() {
		reasonNames = map[uint32]string{}
		spec, err := btf.LoadKernelSpec()
		if err != nil {
			return
		}
		var e *btf.Enum
		if err := spec.TypeByName("skb_drop_reason", &e); err != nil {
			return
		}
		for _, v := range e.Values {
			reasonNames[uint32(v.Value)] = strings.TrimPrefix(v.Name, "SKB_DROP_REASON_")
		}
	})
	return reasonNames
}

type kallsyms struct {
	addrs []uint64
	names []string
}

// loadKallsyms reads kernel text symbols, to name the function that
// dropped a packet. Addresses read as zero without privileges.
func loadKallsyms() *kallsyms {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return &kallsyms{}
	}
	defer f.Close()
	type sym struct {
		addr uint64
		name string
	}
	var syms []sym
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || (fields[1] != "t" && fields[1] != "T") {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			continue
		}
		syms = append(syms, sym{addr, fields[2]})
	}
	sort.Slice(syms, func(i, j int) bool { return syms[i].addr < syms[j].addr })
	k := &kallsyms{addrs: make([]uint64, len(syms)), names: make([]string, len(syms))}
	for i, s := range syms {
		k.addrs[i], k.names[i] = s.addr, s.name
	}
	return k
}

func (k *kallsyms) lookup(addr uint64) string {
	i := sort.Search(len(k.addrs), func(i int) bool { return k.addrs[i] > addr })
	if i == 0 {
		return ""
	}
	return k.names[i-1]
}
