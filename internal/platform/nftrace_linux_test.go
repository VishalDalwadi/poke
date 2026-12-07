//go:build linux

package platform

import (
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func nftApply(t *testing.T, ruleset string) {
	t.Helper()
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft is not installed")
	}
	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s", err, out)
	}
}

func dial(network, addr string) {
	c, err := net.DialTimeout(network, addr, 300*time.Millisecond)
	if err == nil {
		if network == "udp" {
			c.Write([]byte("x"))
			time.Sleep(50 * time.Millisecond)
		}
		c.Close()
	}
}

func TestTraceRuleDrop(t *testing.T) {
	inNetns(t, func(l *Linux, h *netlink.Handle) {
		vethPair(t, h)
		nftApply(t, `table inet filter {
			chain output {
				type filter hook output priority 0; policy accept;
				ip daddr 10.9.0.0/24 tcp dport 5432 counter drop
			}
		}`)
		s, err := l.TraceFirewall(Flow{Proto: "tcp", Remote: netip.MustParseAddr("10.9.0.2"), RemotePort: 5432})
		must(t, err)
		dial("tcp", "10.9.0.2:5432")
		events, err := s.Stop()
		must(t, err)

		var drop *FirewallEvent
		for i, ev := range events {
			if ev.Verdict == "drop" {
				drop = &events[i]
			}
		}
		if drop == nil {
			t.Fatalf("no drop traced; events: %+v", events)
		}
		if drop.Family != "inet" || drop.Table != "filter" || drop.Chain != "output" || drop.Kind != "rule" || drop.Handle == 0 {
			t.Errorf("drop event %+v", drop)
		}
		if !strings.Contains(drop.RuleText, "tcp dport 5432") || drop.Packet.Direction != Outgoing || drop.Packet.DstPort != 5432 {
			t.Errorf("rule text %q packet %+v", drop.RuleText, drop.Packet)
		}

		// The trace table is gone.
		if out, _ := exec.Command("nft", "list", "tables").Output(); strings.Contains(string(out), TraceTablePrefix) {
			t.Errorf("trace table left behind:\n%s", out)
		}
	})
}

func TestTracePolicyDropOnReply(t *testing.T) {
	inNetns(t, func(l *Linux, h *netlink.Handle) {
		vethPair(t, h)
		// Replies from a local UDP service come back over lo and hit input;
		// the input chain drops everything by policy.
		nftApply(t, `table ip fw {
			chain input {
				type filter hook input priority 0; policy drop;
				iif "lo" udp sport != 9999 accept
			}
		}`)
		pc, err := net.ListenPacket("udp", "127.0.0.1:9999")
		must(t, err)
		defer pc.Close()
		go func() {
			buf := make([]byte, 100)
			n, from, err := pc.ReadFrom(buf)
			if err == nil {
				pc.WriteTo(buf[:n], from)
			}
		}()

		s, err := l.TraceFirewall(Flow{Proto: "udp", Remote: netip.MustParseAddr("127.0.0.1"), RemotePort: 9999})
		must(t, err)
		dial("udp", "127.0.0.1:9999")
		events, err := s.Stop()
		must(t, err)
		found := false
		for _, ev := range events {
			if ev.Kind == "policy" && ev.Verdict == "drop" && ev.Chain == "input" && ev.Family == "ip" {
				found = true
			}
		}
		if !found {
			t.Errorf("no policy drop in input; events: %+v", events)
		}
	})
}

func TestWatchDropsNetfilter(t *testing.T) {
	inNetns(t, func(l *Linux, h *netlink.Handle) {
		vethPair(t, h)
		nftApply(t, `table inet filter {
			chain output {
				type filter hook output priority 0; policy accept;
				ip daddr 10.9.0.0/24 udp dport 5353 drop
			}
		}`)
		s, err := l.WatchDrops(Flow{Proto: "udp", Remote: netip.MustParseAddr("10.9.0.2"), RemotePort: 5353})
		if err != nil {
			t.Skipf("eBPF not available here: %v", err)
		}
		dial("udp", "10.9.0.2:5353")
		drops, err := s.Stop()
		must(t, err)
		if len(drops) == 0 {
			t.Fatal("no drops seen")
		}
		d := drops[0]
		if d.Reason != "NETFILTER_DROP" || d.Packet.Direction != Outgoing || d.Packet.DstPort != 5353 || d.Packet.Dst != netip.MustParseAddr("10.9.0.2") {
			t.Errorf("drop %+v", d)
		}
		t.Logf("drop: %+v", d)
	})
}
