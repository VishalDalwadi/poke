package tunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/VishalDalwadi/poke/internal/pathprobe"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
)

// WireGuard's timers (from the protocol paper): a session is rekeyed
// after two minutes and rejected after three, so a handshake older than
// RejectAfter means the tunnel has no usable session until a new one.
const wgRejectAfter = 180 * time.Second

// wgOverhead is what WireGuard adds to each packet: the outer IP header,
// UDP header (8) and its own header and tag (32).
func wgOverhead(outer6 bool) int {
	if outer6 {
		return 40 + 8 + 32
	}
	return 20 + 8 + 32
}

func init() {
	Register("wireguard", newWireGuard)
	// Userspace implementations (wireguard-go, boringtun) use a TUN device.
	Register("tun", newWireGuard)
}

type wireguard struct {
	wg   platform.WireGuard
	link platform.Link
	dest netip.Addr
	now  func() time.Time

	dev     platform.WGDevice
	readErr error
	peer    *platform.WGPeer
	match   netip.Prefix
	started time.Time
	blocked bool
}

func newWireGuard(nw platform.Net, link platform.Link, dest netip.Addr) (Inspector, bool) {
	wg, ok := nw.(platform.WireGuard)
	if !ok {
		if link.Kind == "wireguard" {
			return &wireguard{link: link, dest: dest, now: time.Now, readErr: platform.ErrUnsupported}, true
		}
		return nil, false
	}
	w := &wireguard{wg: wg, link: link, dest: dest, now: time.Now}
	w.dev, w.readErr = wg.WireGuardDevice(link.Name)
	if errors.Is(w.readErr, platform.ErrNotWireGuard) && link.Kind != "wireguard" {
		return nil, false
	}
	return w, true
}

func shortKey(k string) string {
	if len(k) > 8 {
		return k[:8] + "…"
	}
	return k
}

func (w *wireguard) peerName(p platform.WGPeer) string {
	if p.Endpoint.IsValid() {
		return fmt.Sprintf("peer %s (%s)", shortKey(p.PublicKey), p.Endpoint)
	}
	return "peer " + shortKey(p.PublicKey)
}

func (w *wireguard) Before() Result {
	var r Result
	w.started = w.now()
	name := w.link.Name
	if w.readErr != nil {
		r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusUnknown, Confidence: report.ConfidenceUnknown,
			Summary:  fmt.Sprintf("%s is a WireGuard interface, but poke could not read it: %v", name, w.readErr),
			Evidence: map[string]any{"interface": name, "error": w.readErr.Error()}})
		w.blocked = true // nothing more to check
		return r
	}
	d := w.dev
	ev := map[string]any{"interface": name, "implementation": d.Implementation, "listen_port": d.ListenPort, "peers": len(d.Peers)}
	if d.FirewallMark != 0 {
		ev["fwmark"] = fmt.Sprintf("0x%x", d.FirewallMark)
	}
	if !d.HasPrivateKey {
		r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary: fmt.Sprintf("WireGuard interface %s has no private key", name), Evidence: ev})
		r.set(report.VerdictBlocked, fmt.Sprintf("WireGuard interface %s has no private key, so it can't encrypt anything", name),
			fmt.Sprintf("set one: wg set %s private-key <file>", name))
		w.blocked = true
		return r
	}

	// Cryptokey routing: the peer with the most specific AllowedIPs entry
	// covering the destination gets the packet.
	for i, p := range d.Peers {
		for _, pfx := range p.AllowedIPs {
			if pfx.Contains(w.dest) && (w.peer == nil || pfx.Bits() > w.match.Bits()) {
				w.peer, w.match = &d.Peers[i], pfx
			}
		}
	}
	if w.peer == nil {
		var all []string
		for _, p := range d.Peers {
			for _, pfx := range p.AllowedIPs {
				all = append(all, pfx.String())
			}
		}
		ev["allowed_ips"] = all
		r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary:  fmt.Sprintf("no peer on %s has %s in its AllowedIPs", name, w.dest),
			Evidence: ev})
		r.set(report.VerdictBlocked,
			fmt.Sprintf("the route sends %s into WireGuard interface %s, but no peer there has it in its AllowedIPs, so WireGuard drops the packets", w.dest, name),
			fmt.Sprintf("add %s (or its network) to the AllowedIPs of the peer that should carry it, on this machine and on that peer", w.dest))
		w.blocked = true
		return r
	}
	p := *w.peer
	ev["peer"] = p.PublicKey
	ev["allowed_ip"] = w.match.String()
	if !p.Endpoint.IsValid() {
		r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary:  fmt.Sprintf("%s carries %s on %s, but has no endpoint", w.peerName(p), w.dest, name),
			Evidence: ev})
		r.set(report.VerdictBlocked,
			fmt.Sprintf("WireGuard %s has no endpoint for %s, so it can't send to it until that peer contacts this machine first", name, w.peerName(p)),
			fmt.Sprintf("set an endpoint (wg set %s peer %s endpoint <host:port>), or give the other side this machine's endpoint and a persistent keepalive", name, p.PublicKey))
		w.blocked = true
		return r
	}
	ev["endpoint"] = p.Endpoint.String()
	r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
		Summary:  fmt.Sprintf("WireGuard %s sends %s to %s (AllowedIPs %s)", name, w.dest, w.peerName(p), w.match),
		Evidence: ev})
	return r
}

func (w *wireguard) Outer() (OuterProbe, bool) {
	if w.blocked || w.peer == nil {
		return OuterProbe{}, false
	}
	ep := w.peer.Endpoint
	return OuterProbe{
		Req: pathprobe.Request{
			Proto: "udp", Remote: ep.Addr(), Port: ep.Port(),
			SrcPort: uint16(w.dev.ListenPort), Mark: w.dev.FirewallMark,
		},
		MTUSize: w.link.MTU + wgOverhead(ep.Addr().Is6()),
	}, true
}

func age(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return now.Sub(t).Round(time.Second).String() + " ago"
}

func (w *wireguard) After(outer *OuterResult) Result {
	var r Result
	if w.blocked || w.peer == nil {
		return r
	}
	name := w.link.Name
	before := *w.peer
	after := before
	if d, err := w.wg.WireGuardDevice(name); err == nil {
		for _, p := range d.Peers {
			if p.PublicKey == before.PublicKey {
				after = p
			}
		}
	}
	now := w.now()
	ep := before.Endpoint
	ev := map[string]any{
		"peer":             before.PublicKey,
		"endpoint":         ep.String(),
		"last_handshake":   age(now, after.LastHandshake),
		"rx_bytes_in_run":  after.RxBytes - before.RxBytes,
		"tx_bytes_in_run":  after.TxBytes - before.TxBytes,
		"handshake_in_run": after.LastHandshake.After(before.LastHandshake),
	}
	if outer != nil && outer.Path != nil {
		var hops []string
		for _, h := range outer.Path.Hops {
			addr := "*"
			if h.Reply != pathprobe.ReplyNone {
				addr = h.Addr.String()
			}
			hops = append(hops, fmt.Sprintf("%d %s %s", h.TTL, addr, h.Reply))
		}
		ev["outer_hops"] = hops
	}

	if outer != nil {
		w.mtu(&r, outer)
	}

	if !after.LastHandshake.IsZero() && now.Sub(after.LastHandshake) < wgRejectAfter {
		r.Findings = append([]report.Finding{{Stage: report.StageTunnel, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
			Summary:  fmt.Sprintf("the tunnel to %s is up: last handshake %s", w.peerName(before), age(now, after.LastHandshake)),
			Evidence: ev}}, r.Findings...)
		return r
	}

	// No usable session. Did WireGuard try?
	what := fmt.Sprintf("WireGuard %s sent handshake initiations to %s and got no answer (last handshake: %s)", name, w.peerName(before), age(now, after.LastHandshake))
	if after.TxBytes == before.TxBytes {
		what = fmt.Sprintf("WireGuard %s has no session with %s (last handshake: %s) and sent nothing during this run", name, w.peerName(before), age(now, after.LastHandshake))
	}
	f := report.Finding{Stage: report.StageTunnel, Status: report.StatusFail, Confidence: report.ConfidenceCertain, Summary: what, Evidence: ev}
	r.Findings = append([]report.Finding{f}, r.Findings...)
	r.NextCommand = fmt.Sprintf("poke listen --proto udp --port %d", ep.Port())
	listenHint := fmt.Sprintf("run %s on %s to see whether the handshakes arrive", r.NextCommand, ep.Addr())

	if outer == nil {
		r.set(report.VerdictUnreachableUnknown, what, listenHint)
		return r
	}
	if outer.Local.Blocked() {
		r.set(outer.Local.Verdict, fmt.Sprintf("%s: the outer path is blocked on this machine: %s", what, outer.Local.Cause), outer.Local.Hint)
		return r
	}
	if outer.Local.Link.Index != 0 && outer.Local.Link.Index == w.link.Index {
		r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary: fmt.Sprintf("the route to the endpoint %s goes into %s itself", ep.Addr(), name)})
		hint := fmt.Sprintf("add a route to %s via the underlying interface, or a policy rule that keeps WireGuard's own packets out of the tunnel (fwmark)", ep.Addr())
		r.set(report.VerdictBlocked, fmt.Sprintf("routing loop: the route to the WireGuard endpoint %s goes into %s itself, so its encrypted packets would be sent into the tunnel again", ep.Addr(), name), hint)
		return r
	}
	if outer.Path == nil {
		r.set(report.VerdictUnreachableUnknown, what, listenHint)
		return r
	}
	pa := pathprobe.Analyze(*outer.Path)
	if h, ok := outer.Path.Dest(); ok && h.Reply == pathprobe.ReplyPortUnreachable {
		r.set(report.VerdictBlocked,
			fmt.Sprintf("%s: %s answered ICMP port unreachable, so nothing listens on UDP port %d there: WireGuard is not running on the peer, or listens on another port", what, ep.Addr(), ep.Port()),
			fmt.Sprintf("check the peer's ListenPort (wg show on %s) and the endpoint configured here", ep.Addr()))
		return r
	}
	switch {
	case pa.Verdict == report.VerdictBlocked:
		r.set(report.VerdictBlocked, fmt.Sprintf("%s: on the outer path, %s", what, pa.Cause), pa.Hint)
	case pa.Silent:
		cause := fmt.Sprintf("%s. Outer path: %s", what, strings.TrimPrefix(pa.Cause, "the traffic "))
		cause = strings.TrimSuffix(cause, ". A UDP service that ignores the probe's payload looks the same, so the destination may have got it")
		cause += ". If the handshakes do reach the peer, a key mismatch looks the same: WireGuard stays silent to handshakes it can't authenticate"
		r.set(report.VerdictUnreachableUnknown, cause, listenHint)
	default:
		r.set(report.VerdictUnreachableUnknown, what, listenHint)
	}
	return r
}

// mtu compares the tunnel MTU with what the outer path carries.
func (w *wireguard) mtu(r *Result, outer *OuterResult) {
	ep := w.peer.Endpoint
	need := w.link.MTU + wgOverhead(ep.Addr().Is6())
	fix := func(mtu int) string {
		return fmt.Sprintf("set the MTU of %s to %d or less (ip link set %s mtu %d), or raise the MTU on the outer path", w.link.Name, mtu-wgOverhead(ep.Addr().Is6()), w.link.Name, mtu-wgOverhead(ep.Addr().Is6()))
	}
	ev := map[string]any{"tunnel_mtu": w.link.MTU, "outer_packet_size": need}
	if l := outer.Local.Link; l.MTU != 0 && l.MTU < need {
		ev["outer_interface"], ev["outer_mtu"] = l.Name, l.MTU
		r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusWarn, Confidence: report.ConfidenceCertain,
			Summary: fmt.Sprintf("%s has MTU %d, so full-size packets become %d-byte outer packets, but %s (the outer interface) has MTU %d: they get fragmented or dropped; %s",
				w.link.Name, w.link.MTU, need, l.Name, l.MTU, fix(l.MTU)),
			Evidence: ev})
		return
	}
	if outer.MTU == nil || outer.Path == nil {
		return
	}
	for _, h := range outer.MTU.Hops {
		if h.Reply == pathprobe.ReplyPacketTooBig {
			// Name the router by the hop where it first answered.
			for _, o := range outer.Path.Hops {
				if o.Addr == h.Addr && o.TTL < h.TTL {
					h.TTL = o.TTL
					break
				}
			}
			ev["hop"], ev["addr"], ev["path_mtu"] = h.TTL, h.Addr.String(), h.MTU
			r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusWarn, Confidence: report.ConfidenceCertain,
				Summary: fmt.Sprintf("the outer path MTU is %d (hop %d, %s, said so), but full-size packets in %s need %d bytes outside: they get fragmented or dropped; %s",
					h.MTU, h.TTL, h.Addr, w.link.Name, need, fix(h.MTU)),
				Evidence: ev})
			return
		}
	}
	// Hops that answered small probes but not full-size ones.
	answered := map[int]bool{}
	for _, h := range outer.MTU.Hops {
		if h.Reply != pathprobe.ReplyNone {
			answered[h.TTL] = true
		}
	}
	for _, h := range outer.Path.Hops {
		if h.TTL >= len(outer.MTU.Hops) || h.Reply == pathprobe.ReplyNone || h.Addr == ep.Addr() {
			continue
		}
		if !answered[h.TTL] {
			ev["hop"], ev["addr"] = h.TTL, h.Addr.String()
			r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusWarn, Confidence: report.ConfidenceLikely,
				Summary: fmt.Sprintf("full-size outer packets (%d bytes, don't fragment) get no answer from hop %d (%s), which answers small ones: a path MTU black hole (ICMP fragmentation needed is filtered); lower the MTU of %s",
					need, h.TTL, h.Addr, w.link.Name),
				Evidence: ev})
			return
		}
	}
	if len(answered) > 0 {
		r.add(report.Finding{Stage: report.StageTunnel, Status: report.StatusOK, Confidence: report.ConfidenceLikely,
			Summary:  fmt.Sprintf("full-size outer packets (%d bytes for MTU %d) pass as far as the outer path answers", need, w.link.MTU),
			Evidence: ev})
	}
}
