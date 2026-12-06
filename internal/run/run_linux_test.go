//go:build linux

package run

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/VishalDalwadi/poke/internal/netnstest"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

func probeIn(t *testing.T, ns netnstest.NS, input string, timeout time.Duration) *report.Report {
	t.Helper()
	p, err := target.Parse(input, target.Options{Timeout: timeout})
	netnstest.Must(t, err)
	return Probe(context.Background(), p, Options{PokeVersion: "test", Net: platform.NewLinuxAt(ns.H, ns.FD)})
}

func TestBlackholeRouteIsTheCause(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		h := ns.H
		netnstest.VethPair(t, h)
		netnstest.Must(t, h.RouteAdd(&netlink.Route{Dst: netnstest.Net("10.60.0.0/16"), Type: unix.RTN_BLACKHOLE}))
		r := probeIn(t, ns, "10.60.0.1:80", time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "blackhole route on this machine (10.60.0.0/16 in table main)") {
			t.Errorf("verdict %s cause %q", r.Verdict, r.Cause)
		}
	})
}

func TestDownInterfaceIsTheCause(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		h := ns.H
		v0 := netnstest.VethPair(t, h)
		netnstest.Must(t, h.LinkSetDown(v0))
		r := probeIn(t, ns, "udp://10.9.0.7:53", time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "veth0 is down") {
			t.Errorf("verdict %s cause %q", r.Verdict, r.Cause)
		}
	})
}

func TestUnansweredARPIsTheCause(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for ARP to fail")
	}
	netnstest.Run(t, func(ns netnstest.NS) {
		h := ns.H
		v0 := netnstest.VethPair(t, h)
		netnstest.Must(t, h.RouteAdd(&netlink.Route{Dst: netnstest.Net("10.50.0.0/16"), Gw: net.ParseIP("10.9.0.2"), LinkIndex: v0.Attrs().Index}))
		// ARP gives up after 3 probes one second apart.
		r := probeIn(t, ns, "10.50.0.1:80", 4*time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "gateway 10.9.0.2 does not answer ARP on veth0") {
			t.Errorf("verdict %s cause %q\nfindings %+v", r.Verdict, r.Cause, r.Findings)
		}
	})
}

func nft(t *testing.T, ruleset string) {
	t.Helper()
	path, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft is not installed")
	}
	cmd := exec.Command(path, "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s", err, out)
	}
}

func TestFirewallRuleIsTheCause(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		netnstest.VethPair(t, ns.H)
		nft(t, `table inet filter {
			chain output {
				type filter hook output priority 0; policy accept;
				ip daddr 10.9.0.0/24 tcp dport 5432 counter drop
			}
		}`)
		r := probeIn(t, ns, "10.9.0.2:5432", time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "tcp dport 5432") || !strings.Contains(r.Cause, "table inet filter, chain output") {
			t.Errorf("verdict %s cause %q", r.Verdict, r.Cause)
		}
		var kernel string
		for _, f := range r.Findings {
			if f.Stage == report.StageKernel {
				kernel = f.Summary
			}
		}
		if !strings.Contains(kernel, "netfilter rule") {
			t.Errorf("kernel finding %q, want the eBPF drop reason to agree", kernel)
		}
	})
}

func TestIptablesNFTRuleIsTheCause(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		netnstest.VethPair(t, ns.H)
		ipt, err := exec.LookPath("iptables")
		if err != nil {
			t.Skip("iptables is not installed")
		}
		if out, err := exec.Command(ipt, "-V").Output(); err != nil || !strings.Contains(string(out), "nf_tables") {
			t.Skip("iptables is not the nf_tables variant")
		}
		if out, err := exec.Command(ipt, "-A", "OUTPUT", "-d", "10.9.0.0/24", "-p", "udp", "--dport", "53", "-j", "DROP").CombinedOutput(); err != nil {
			t.Fatalf("iptables: %v\n%s", err, out)
		}
		r := probeIn(t, ns, "dns://10.9.0.2", time.Second)
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "chain OUTPUT") || !strings.Contains(r.Hint, "iptables -t filter -S OUTPUT") {
			t.Errorf("verdict %s cause %q hint %q", r.Verdict, r.Cause, r.Hint)
		}
	})
}

func TestNoTraceSkipsFirewall(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		netnstest.VethPair(t, ns.H)
		p, _ := target.Parse("10.9.0.1:9", target.Options{Timeout: time.Second})
		r := Probe(context.Background(), p, Options{PokeVersion: "test", Net: platform.NewLinuxAt(ns.H, ns.FD), NoTrace: true})
		for _, f := range r.Findings {
			if (f.Stage == report.StageFirewall || f.Stage == report.StageKernel) && f.Status != report.StatusSkipped {
				t.Errorf("finding %+v, want skipped", f)
			}
		}
	})
}
