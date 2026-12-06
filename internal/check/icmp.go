package check

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/VishalDalwadi/poke/internal/marker"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

const (
	protoICMP   = 1
	protoICMPv6 = 58
	echoSeq     = 1
)

func checkICMP(ctx context.Context, env Env, p *target.Probe, addr netip.Addr) Result {
	what := "icmp echo to " + addr.String()
	start := time.Now()

	conn, raw, err := listenICMP(addr)
	if err != nil {
		return Result{
			Finding: report.Finding{Stage: report.StageApp, Status: report.StatusSkipped, Confidence: report.ConfidenceCertain,
				Summary:  "can't open an ICMP socket: " + err.Error(),
				Evidence: map[string]any{"error": err.Error()}},
			Verdict: report.VerdictError,
			Cause:   "poke needs root, CAP_NET_RAW, or a ping_group_range that includes your group to send ICMP echo",
		}
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	payload := marker.Payload(env.PokeVersion)
	id := os.Getpid() & 0xffff
	msg := icmp.Message{Code: 0, Body: &icmp.Echo{ID: id, Seq: echoSeq, Data: payload}}
	proto := protoICMP
	if addr.Is4() {
		msg.Type = ipv4.ICMPTypeEcho
	} else {
		msg.Type = ipv6.ICMPTypeEchoRequest
		proto = protoICMPv6
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		return netFailure(err, what, 0, nil)
	}
	var dst net.Addr = &net.IPAddr{IP: addr.AsSlice(), Zone: addr.Zone()}
	if !raw {
		dst = &net.UDPAddr{IP: addr.AsSlice(), Zone: addr.Zone()}
	}
	evidence := map[string]any{"socket": socketKind(raw)}
	if _, err := conn.WriteTo(b, dst); err != nil {
		return netFailure(err, what, remaining(ctx, start), evidence)
	}

	buf := make([]byte, 1500)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			res := netFailure(err, what, remaining(ctx, start), evidence)
			if isTimeout(err) {
				res.Finding.Summary = fmt.Sprintf("no echo reply from %s within %s", addr, remaining(ctx, start))
				res.Cause = fmt.Sprintf("%s did not answer ICMP echo: the host is down, ignores pings, or the traffic was dropped on the way", addr)
			}
			return res
		}
		reply, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil {
			continue
		}
		from := peerAddr(peer)
		switch body := reply.Body.(type) {
		case *icmp.Echo:
			if (reply.Type == ipv4.ICMPTypeEchoReply || reply.Type == ipv6.ICMPTypeEchoReply) &&
				body.Seq == echoSeq && bytes.Equal(body.Data, payload) {
				evidence["from"] = from
				evidence["rtt_ms"] = millis(time.Since(start))
				return ok(fmt.Sprintf("%s answered ICMP echo in %s", from, time.Since(start).Round(time.Microsecond)), evidence)
			}
		case *icmp.DstUnreach:
			if quotesOurEcho(body.Data, addr.Is4(), id) {
				return icmpUnreachable(addr, from, reply, evidence)
			}
		case *icmp.TimeExceeded:
			if quotesOurEcho(body.Data, addr.Is4(), id) {
				evidence["from"] = from
				return fail(fmt.Sprintf("%s reported time exceeded for the echo to %s", from, addr),
					fmt.Sprintf("the packet's TTL ran out at %s before reaching %s: the path is too long or there is a routing loop", from, addr),
					evidence)
			}
		}
	}
}

// listenICMP opens an unprivileged ping socket if the system allows it, and
// falls back to a raw socket, which needs CAP_NET_RAW.
func listenICMP(addr netip.Addr) (*icmp.PacketConn, bool, error) {
	dgram, rawNet := "udp4", "ip4:icmp"
	if addr.Is6() {
		dgram, rawNet = "udp6", "ip6:ipv6-icmp"
	}
	conn, err := icmp.ListenPacket(dgram, "")
	if err == nil {
		return conn, false, nil
	}
	conn, rawErr := icmp.ListenPacket(rawNet, "")
	if rawErr == nil {
		return conn, true, nil
	}
	if errors.Is(rawErr, syscall.EPERM) || errors.Is(rawErr, syscall.EACCES) {
		return nil, false, fmt.Errorf("ping socket: %v; raw socket: %v", err, rawErr)
	}
	return nil, false, rawErr
}

func socketKind(raw bool) string {
	if raw {
		return "raw"
	}
	return "ping"
}

func peerAddr(a net.Addr) string {
	switch a := a.(type) {
	case *net.IPAddr:
		return a.IP.String()
	case *net.UDPAddr:
		return a.IP.String()
	}
	return a.String()
}

// quotesOurEcho reports whether the original datagram quoted in an ICMP
// error is our echo request. Only raw sockets receive these errors.
func quotesOurEcho(data []byte, v4 bool, id int) bool {
	var inner []byte
	if v4 {
		if len(data) < 20 {
			return false
		}
		ihl := int(data[0]&0x0f) * 4
		if len(data) < ihl+8 || data[9] != protoICMP {
			return false
		}
		inner = data[ihl:]
		if inner[0] != byte(ipv4.ICMPTypeEcho) {
			return false
		}
	} else {
		if len(data) < 48 || data[6] != protoICMPv6 {
			return false
		}
		inner = data[40:]
		if inner[0] != byte(ipv6.ICMPTypeEchoRequest) {
			return false
		}
	}
	return int(binary.BigEndian.Uint16(inner[4:6])) == id && binary.BigEndian.Uint16(inner[6:8]) == echoSeq
}

func icmpUnreachable(dst netip.Addr, from string, m *icmp.Message, evidence map[string]any) Result {
	evidence["from"] = from
	evidence["icmp_code"] = m.Code
	reason, prohibited := unreachableReason(dst.Is4(), m.Code)
	evidence["reason"] = reason
	summary := fmt.Sprintf("%s answered destination unreachable (%s) for %s", from, reason, dst)
	if prohibited {
		return fail(summary, fmt.Sprintf("%s rejected the traffic to %s: %s by a firewall there", from, dst, reason), evidence)
	}
	return fail(summary, fmt.Sprintf("%s says %s is unreachable: %s", from, dst, reason), evidence)
}

// unreachableReason names an ICMP destination unreachable code, and says
// whether it means a firewall rejected the packet.
func unreachableReason(v4 bool, code int) (string, bool) {
	if v4 {
		switch code {
		case 0:
			return "network unreachable", false
		case 1:
			return "host unreachable", false
		case 2:
			return "protocol unreachable", false
		case 3:
			return "port unreachable", false
		case 4:
			return "fragmentation needed", false
		case 9, 10, 13:
			return "administratively prohibited", true
		}
		return fmt.Sprintf("code %d", code), false
	}
	switch code {
	case 0:
		return "no route to destination", false
	case 1:
		return "administratively prohibited", true
	case 3:
		return "address unreachable", false
	case 4:
		return "port unreachable", false
	case 5:
		return "source address failed ingress/egress policy", true
	case 6:
		return "reject route to destination", true
	}
	return fmt.Sprintf("code %d", code), false
}
