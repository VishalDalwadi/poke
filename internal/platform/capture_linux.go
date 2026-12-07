//go:build linux

package platform

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

type packetCapture struct {
	fd      int
	packets chan CapturedPacket
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
}

// Capture implements Capturer with an AF_PACKET socket on all interfaces
// of the calling thread's network namespace. A classic BPF filter keeps
// the kernel from copying unrelated traffic.
func (l *Linux) Capture(f CaptureFilter) (CaptureSession, error) {
	prog, err := captureFilter(f)
	if err != nil {
		return nil, err
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return nil, fmt.Errorf("assemble capture filter: %w", err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("open packet socket: %w", err)
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("attach capture filter: %w", err)
	}
	// Packets queued before the filter was attached may be anything.
	buf := make([]byte, 65536)
	for {
		if _, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT); err != nil {
			break
		}
	}
	tv := unix.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return nil, err
	}
	c := &packetCapture{fd: fd, packets: make(chan CapturedPacket, 1024), stop: make(chan struct{}), done: make(chan struct{})}
	go c.read()
	return c, nil
}

func (c *packetCapture) read() {
	defer close(c.done)
	defer close(c.packets)
	buf := make([]byte, 65536)
	for {
		select {
		case <-c.stop:
			return
		default:
		}
		n, from, err := unix.Recvfrom(c.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok {
			continue
		}
		p := CapturedPacket{Data: append([]byte(nil), buf[:n]...), Ifindex: ll.Ifindex, Outgoing: ll.Pkttype == unix.PACKET_OUTGOING, At: time.Now()}
		select {
		case c.packets <- p:
		case <-c.stop:
			return
		}
	}
}

func (c *packetCapture) Packets() <-chan CapturedPacket { return c.packets }

func (c *packetCapture) Close() error {
	c.once.Do(func() {
		close(c.stop)
		<-c.done
		unix.Close(c.fd)
	})
	return nil
}

// captureFilter builds the classic BPF program for f. Offsets are from the
// IP header (SOCK_DGRAM packet sockets strip the link layer).
func captureFilter(f CaptureFilter) ([]bpf.Instruction, error) {
	var l4 uint32
	switch f.Proto {
	case "tcp":
		l4 = unix.IPPROTO_TCP
	case "udp":
		l4 = unix.IPPROTO_UDP
	case "icmp":
	default:
		return nil, fmt.Errorf("unknown protocol %q", f.Proto)
	}
	a := &asm{}
	a.op(bpf.LoadAbsolute{Off: 0, Size: 1})
	a.op(bpf.ALUOpConstant{Op: bpf.ALUOpShiftRight, Val: 4})
	a.jeq(4, "v4", "")
	a.jeq(6, "v6", "drop")

	// IPv4: X = header length.
	a.label("v4")
	a.op(bpf.LoadAbsolute{Off: 9, Size: 1})
	a.jeq(unix.IPPROTO_ICMP, "accept", "")
	if l4 == 0 {
		a.jump("drop")
	} else {
		a.jeq(l4, "", "drop")
		a.op(bpf.LoadMemShift{Off: 0})
		a.transport(f, l4)
	}

	// IPv6: no extension headers are followed.
	a.label("v6")
	a.op(bpf.LoadAbsolute{Off: 6, Size: 1})
	a.jeq(unix.IPPROTO_ICMPV6, "accept", "")
	if l4 == 0 {
		a.jump("drop")
	} else {
		a.jeq(l4, "", "drop")
		a.op(bpf.LoadConstant{Dst: bpf.RegX, Val: 40})
		a.transport(f, l4)
	}

	a.label("accept")
	a.op(bpf.RetConstant{Val: 65535})
	a.label("drop")
	a.op(bpf.RetConstant{Val: 0})
	return a.resolve()
}

// asm is a tiny assembler with labels for classic BPF.
type asm struct {
	ins    []bpf.Instruction
	jumps  map[int][2]string
	labels map[string]int
}

func (a *asm) op(i bpf.Instruction) { a.ins = append(a.ins, i) }

func (a *asm) label(name string) {
	if a.labels == nil {
		a.labels = map[string]int{}
	}
	a.labels[name] = len(a.ins)
}

// jeq compares A with v and jumps to yes or no; "" falls through.
func (a *asm) jeq(v uint32, yes, no string) {
	if a.jumps == nil {
		a.jumps = map[int][2]string{}
	}
	a.jumps[len(a.ins)] = [2]string{yes, no}
	a.ins = append(a.ins, bpf.JumpIf{Cond: bpf.JumpEqual, Val: v})
}

func (a *asm) jump(to string) {
	if a.jumps == nil {
		a.jumps = map[int][2]string{}
	}
	a.jumps[len(a.ins)] = [2]string{to, ""}
	a.ins = append(a.ins, bpf.Jump{})
}

// transport accepts the packet if a port matches, or if it carries the
// poke marker (TCP SYN sequence prefix, UDP payload magic). X holds the
// transport header offset.
func (a *asm) transport(f CaptureFilter, l4 uint32) {
	a.op(bpf.LoadIndirect{Off: 0, Size: 2})
	a.jeq(uint32(f.Port), "accept", "")
	a.op(bpf.LoadIndirect{Off: 2, Size: 2})
	a.jeq(uint32(f.Port), "accept", "")
	if l4 == unix.IPPROTO_TCP {
		a.op(bpf.LoadIndirect{Off: 4, Size: 2})
		a.jeq(0x504B, "accept", "drop")
	} else {
		a.op(bpf.LoadIndirect{Off: 8, Size: 4})
		a.jeq(0x504F4B45, "accept", "drop")
	}
}

func (a *asm) resolve() ([]bpf.Instruction, error) {
	for at, j := range a.jumps {
		off := func(name string) (uint8, error) {
			if name == "" {
				return 0, nil
			}
			to, ok := a.labels[name]
			if !ok {
				return 0, fmt.Errorf("unknown label %q", name)
			}
			d := to - at - 1
			if d < 0 || d > 255 {
				return 0, fmt.Errorf("jump to %q out of range", name)
			}
			return uint8(d), nil
		}
		yes, err := off(j[0])
		if err != nil {
			return nil, err
		}
		no, err := off(j[1])
		if err != nil {
			return nil, err
		}
		switch ins := a.ins[at].(type) {
		case bpf.JumpIf:
			ins.SkipTrue, ins.SkipFalse = yes, no
			a.ins[at] = ins
		case bpf.Jump:
			a.ins[at] = bpf.Jump{Skip: uint32(yes)}
		}
	}
	return a.ins, nil
}
