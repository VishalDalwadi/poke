package tunnel

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/VishalDalwadi/poke/internal/localpath"
	"github.com/VishalDalwadi/poke/internal/pathprobe"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
)

type fakeWG struct {
	platform.Net
	devs []platform.WGDevice // returned in turn, the last one repeats
}

func (f *fakeWG) WireGuardDevice(name string) (platform.WGDevice, error) {
	if len(f.devs) == 0 {
		return platform.WGDevice{}, platform.ErrNotWireGuard
	}
	d := f.devs[0]
	if len(f.devs) > 1 {
		f.devs = f.devs[1:]
	}
	return d, nil
}

var (
	wgLink   = platform.Link{Index: 5, Name: "wg0", Kind: "wireguard", MTU: 1420}
	endpoint = netip.MustParseAddrPort("203.0.113.7:51820")
	dest     = netip.MustParseAddr("10.99.0.2")
	now      = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
)

func device(peers ...platform.WGPeer) platform.WGDevice {
	return platform.WGDevice{Name: "wg0", Implementation: "kernel", HasPrivateKey: true, ListenPort: 51820, Peers: peers}
}

func peer(key string, ep netip.AddrPort, allowed ...string) platform.WGPeer {
	p := platform.WGPeer{PublicKey: key, Endpoint: ep}
	for _, a := range allowed {
		p.AllowedIPs = append(p.AllowedIPs, netip.MustParsePrefix(a))
	}
	return p
}

func inspector(t *testing.T, devs ...platform.WGDevice) *wireguard {
	t.Helper()
	in, f := New(&fakeWG{devs: devs}, wgLink, dest)
	if in == nil {
		t.Fatalf("no inspector, findings %+v", f)
	}
	w := in.(*wireguard)
	w.now = func() time.Time { return now }
	return w
}

func TestNotATunnelOrNotInspected(t *testing.T) {
	if in, f := New(&fakeWG{}, platform.Link{Name: "eth0", Kind: "device"}, dest); in != nil || f != nil {
		t.Errorf("eth0: %v %v", in, f)
	}
	in, f := New(&fakeWG{}, platform.Link{Name: "gre1", Kind: "gre"}, dest)
	if in != nil || len(f) != 1 || !strings.Contains(f[0].Summary, "gre1 is a gre tunnel; poke can't inspect") {
		t.Errorf("gre1: %v %+v", in, f)
	}
	// A TUN device that isn't WireGuard is not claimed by the inspector.
	if in, _ := New(&fakeWG{}, platform.Link{Name: "tun0", Kind: "tun"}, dest); in != nil {
		t.Errorf("tun0: %v", in)
	}
}

func TestNoPrivateKey(t *testing.T) {
	d := device()
	d.HasPrivateKey = false
	r := inspector(t, d).Before()
	if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "has no private key") {
		t.Errorf("%+v", r)
	}
}

func TestPeerSelection(t *testing.T) {
	w := inspector(t, device(
		peer("AAAAAAAAAAAA", endpoint, "10.99.0.0/16"),
		peer("BBBBBBBBBBBB", netip.MustParseAddrPort("198.51.100.1:51820"), "10.99.0.0/24"),
	))
	r := w.Before()
	if r.Verdict != "" || !strings.Contains(r.Findings[0].Summary, "peer BBBBBBBB… (198.51.100.1:51820) (AllowedIPs 10.99.0.0/24)") {
		t.Errorf("%+v", r)
	}
	op, ok := w.Outer()
	if !ok || op.Req.Remote.String() != "198.51.100.1" || op.Req.SrcPort != 51820 || op.MTUSize != 1480 {
		t.Errorf("outer %+v", op)
	}
}

func TestNoPeerAndNoEndpoint(t *testing.T) {
	r := inspector(t, device(peer("AAAAAAAAAAAA", endpoint, "10.50.0.0/16"))).Before()
	if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "no peer there has it in its AllowedIPs") {
		t.Errorf("no peer: %+v", r)
	}
	r = inspector(t, device(peer("AAAAAAAAAAAA", netip.AddrPort{}, "10.99.0.0/16"))).Before()
	if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "has no endpoint") {
		t.Errorf("no endpoint: %+v", r)
	}
}

func outerPath(hops ...pathprobe.Hop) *pathprobe.Result {
	return &pathprobe.Result{Req: pathprobe.Request{Proto: "udp", Remote: endpoint.Addr(), Port: endpoint.Port()}, Hops: hops, Sent: 10}
}

func TestHandshakeFailsAndOuterPathExplains(t *testing.T) {
	before := peer("AAAAAAAAAAAA", endpoint, "10.99.0.0/24")
	after := before
	after.TxBytes = 148
	router := netip.MustParseAddr("192.0.2.1")

	w := inspector(t, device(before), device(after))
	w.Before()
	r := w.After(&OuterResult{Path: outerPath(
		pathprobe.Hop{TTL: 1, Addr: router, Reply: pathprobe.ReplyTimeExceeded},
		pathprobe.Hop{TTL: 2, Reply: pathprobe.ReplyNone},
	)})
	if r.Verdict != report.VerdictUnreachableUnknown || !strings.Contains(r.Cause, "sent handshake initiations") ||
		!strings.Contains(r.Cause, "goes dark after hop 1 (192.0.2.1)") || !strings.Contains(r.Cause, "key mismatch") ||
		r.NextCommand != "poke listen --proto udp --port 51820" {
		t.Errorf("silent: %+v", r)
	}

	w = inspector(t, device(before), device(after))
	w.Before()
	r = w.After(&OuterResult{Path: outerPath(
		pathprobe.Hop{TTL: 1, Addr: router, Reply: pathprobe.ReplyTimeExceeded},
		pathprobe.Hop{TTL: 2, Addr: endpoint.Addr(), Reply: pathprobe.ReplyPortUnreachable},
	)})
	if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "nothing listens on UDP port 51820") {
		t.Errorf("port unreachable: %+v", r)
	}
}

func TestHandshakeFresh(t *testing.T) {
	before := peer("AAAAAAAAAAAA", endpoint, "10.99.0.0/24")
	after := before
	after.LastHandshake = now.Add(-2 * time.Second)
	w := inspector(t, device(before), device(after))
	w.Before()
	r := w.After(&OuterResult{Local: localpath.Result{Link: platform.Link{Index: 2, Name: "eth0", MTU: 1400}}})
	if r.Verdict != "" || !strings.Contains(r.Findings[0].Summary, "is up: last handshake 2s ago") {
		t.Errorf("%+v", r)
	}
	if len(r.Findings) != 2 || r.Findings[1].Status != report.StatusWarn || !strings.Contains(r.Findings[1].Summary, "eth0 (the outer interface) has MTU 1400") {
		t.Errorf("mtu: %+v", r.Findings)
	}
}
