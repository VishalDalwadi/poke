//go:build linux

package pathprobe

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// Start opens the sockets for req and reserves the source port. It must be
// called on the goroutine (and so the network namespace) the probe should
// run in; the returned session's Run may then run on any goroutine.
func Start(req Request) (*Session, error) {
	remote := req.Remote.Unmap()
	v6 := remote.Is6()

	// Let the kernel pick the source address the way a connect() would,
	// so the probes follow the route the route stage explained.
	port := int(req.Port)
	if port == 0 {
		port = 9
	}
	udpNet := "udp4"
	if v6 {
		udpNet = "udp6"
	}
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error { return setMark(c, req.Mark) }}
	conn, err := d.Dial(udpNet, netip.AddrPortFrom(remote, uint16(port)).String())
	if err != nil {
		return nil, fmt.Errorf("pick a source address: %w", err)
	}
	udp := conn.(*net.UDPConn)
	local := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	src := local.Addr().Unmap()

	t := &rawTransport{replies: make(chan Packet, 256), v6: v6, remote: remote}
	fail := func(err error) (*Session, error) {
		t.Close()
		return nil, err
	}

	var srcPort uint16
	var icmpID uint16
	switch {
	case req.SrcPort != 0 && req.Proto != "icmp":
		udp.Close()
		srcPort = req.SrcPort
	case req.Proto == "udp":
		// The connected UDP socket holds the source port; replies queue
		// on it unread.
		t.closers = append(t.closers, udp.Close)
		srcPort = local.Port()
	case req.Proto == "tcp":
		udp.Close()
		fd, port, err := reserveTCPPort(src)
		if err != nil {
			return fail(fmt.Errorf("reserve a TCP port: %w", err))
		}
		t.closers = append(t.closers, func() error { return unix.Close(fd) })
		srcPort = port
	default:
		udp.Close()
		icmpID = uint16(rand.N(1<<16-1) + 1)
	}

	icmpNet := "ip4:icmp"
	if v6 {
		icmpNet = "ip6:ipv6-icmp"
	}
	icmpConn, err := net.ListenPacket(icmpNet, src.String())
	if err != nil {
		return fail(fmt.Errorf("open a raw ICMP socket: %w", err))
	}
	t.add(icmpConn, protoICMPOf(v6))
	t.send = icmpConn
	if req.Proto == "tcp" || req.Proto == "udp" {
		network := "ip4:" + req.Proto
		if v6 {
			network = "ip6:" + req.Proto
		}
		c, err := net.ListenPacket(network, src.String())
		if err != nil {
			return fail(fmt.Errorf("open a raw %s socket: %w", req.Proto, err))
		}
		proto := protoTCP
		if req.Proto == "udp" {
			proto = protoUDP
		}
		t.add(c, proto)
		t.send = c
	}
	for _, rc := range t.conns {
		if err := setMark(rc.c.(syscall.Conn), req.Mark); err != nil {
			return fail(fmt.Errorf("set the firewall mark: %w", err))
		}
	}
	if req.DF {
		if err := setDF(t.send.(syscall.Conn), v6); err != nil {
			return fail(fmt.Errorf("set don't fragment: %w", err))
		}
	}
	if v6 {
		t.setTTL = ipv6.NewPacketConn(t.send).SetHopLimit
	} else {
		t.setTTL = ipv4.NewPacketConn(t.send).SetTTL
	}
	t.start()
	return newSession(t, req, netip.AddrPortFrom(src, srcPort), icmpID), nil
}

// setMark sets SO_MARK on a socket; mark 0 leaves it alone.
func setMark(c any, mark uint32) error {
	if mark == 0 {
		return nil
	}
	var rc syscall.RawConn
	switch c := c.(type) {
	case syscall.RawConn:
		rc = c
	case syscall.Conn:
		var err error
		if rc, err = c.SyscallConn(); err != nil {
			return err
		}
	}
	var serr error
	err := rc.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)) })
	if err != nil {
		return err
	}
	return serr
}

// setDF makes the kernel send with Don't Fragment set and without
// fragmenting locally, regardless of its cached path MTU.
func setDF(c syscall.Conn, v6 bool) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = rc.Control(func(fd uintptr) {
		if v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
			if serr == nil {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
			}
			return
		}
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
	})
	if err != nil {
		return err
	}
	return serr
}

func protoICMPOf(v6 bool) int {
	if v6 {
		return protoICMPv6
	}
	return protoICMP
}

// reserveTCPPort binds, without listening, a TCP socket to an ephemeral
// port on src. Nothing else can use the port while poke sends SYNs from
// it, and the kernel answers SYN-ACKs to it with a RST, which closes the
// half-open connection on the destination.
func reserveTCPPort(src netip.Addr) (int, uint16, error) {
	family := unix.AF_INET
	var sa unix.Sockaddr = &unix.SockaddrInet4{Addr: src.As4()}
	if src.Is6() {
		family = unix.AF_INET6
		sa = &unix.SockaddrInet6{Addr: src.As16()}
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, 0, err
	}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		return -1, 0, err
	}
	got, err := unix.Getsockname(fd)
	if err != nil {
		unix.Close(fd)
		return -1, 0, err
	}
	switch a := got.(type) {
	case *unix.SockaddrInet4:
		return fd, uint16(a.Port), nil
	case *unix.SockaddrInet6:
		return fd, uint16(a.Port), nil
	}
	unix.Close(fd)
	return -1, 0, errors.New("unexpected socket address")
}

// rawTransport sends with a raw socket of the probe's protocol (the kernel
// adds the IP header) and receives on raw sockets for that protocol and
// for ICMP.
type rawTransport struct {
	v6      bool
	remote  netip.Addr
	send    net.PacketConn
	setTTL  func(int) error
	conns   []rawConn
	closers []func() error
	replies chan Packet
	wg      sync.WaitGroup
	once    sync.Once
}

type rawConn struct {
	c     net.PacketConn
	proto int
}

func (t *rawTransport) add(c net.PacketConn, proto int) {
	t.conns = append(t.conns, rawConn{c, proto})
	t.closers = append(t.closers, c.Close)
}

func (t *rawTransport) start() {
	for _, rc := range t.conns {
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			buf := make([]byte, 2048)
			for {
				n, from, err := rc.c.ReadFrom(buf)
				if err != nil {
					return
				}
				at := time.Now()
				ip, ok := from.(*net.IPAddr)
				if !ok {
					continue
				}
				addr, ok := netip.AddrFromSlice(ip.IP)
				if !ok {
					continue
				}
				p := Packet{From: addr.Unmap(), Proto: rc.proto, Data: append([]byte(nil), buf[:n]...), At: at}
				select {
				case t.replies <- p:
				default:
					// Nobody is reading fast enough; drop it like a full
					// socket buffer would.
				}
			}
		}()
	}
}

func (t *rawTransport) Send(ttl int, packet []byte) (time.Time, error) {
	if err := t.setTTL(ttl); err != nil {
		return time.Time{}, err
	}
	at := time.Now()
	_, err := t.send.WriteTo(packet, &net.IPAddr{IP: t.remote.AsSlice()})
	return at, err
}

func (t *rawTransport) Replies() <-chan Packet { return t.replies }

func (t *rawTransport) Close() error {
	var err error
	t.once.Do(func() {
		for _, c := range t.closers {
			if e := c(); e != nil && err == nil {
				err = e
			}
		}
		t.wg.Wait()
		close(t.replies)
	})
	return err
}
