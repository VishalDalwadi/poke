package firewall

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
)

var flow = platform.Flow{Proto: "tcp", Remote: netip.MustParseAddr("10.20.0.5"), RemotePort: 5432}

func out() platform.Packet {
	return platform.Packet{Direction: platform.Outgoing, Src: netip.MustParseAddr("10.9.0.1"), Dst: flow.Remote, SrcPort: 40000, DstPort: 5432}
}

func in() platform.Packet {
	return platform.Packet{Direction: platform.Incoming, Src: flow.Remote, Dst: netip.MustParseAddr("10.9.0.1"), SrcPort: 5432, DstPort: 40000}
}

func byStage(res Result, s report.Stage) []report.Finding {
	var out []report.Finding
	for _, f := range res.Findings {
		if f.Stage == s {
			out = append(out, f)
		}
	}
	return out
}

func TestRuleDrop(t *testing.T) {
	res := Analyze(Input{Flow: flow, Events: []platform.FirewallEvent{
		{PacketID: 1, Packet: out(), Backend: "nftables", Family: "inet", Table: "filter", Chain: "output", Kind: "rule", Handle: 7, Verdict: "jump", Target: "egress"},
		{PacketID: 1, Packet: out(), Backend: "nftables", Family: "inet", Table: "filter", Chain: "egress", Kind: "rule", Handle: 42, Verdict: "drop", RuleText: "ip daddr 10.20.0.0/16 tcp dport 5432 drop"},
	}})
	if res.Verdict != report.VerdictBlocked {
		t.Fatalf("verdict %q", res.Verdict)
	}
	for _, want := range []string{"drops the outgoing packets to 10.20.0.5:5432", "rule `ip daddr 10.20.0.0/16 tcp dport 5432 drop`", "table inet filter, chain egress, handle 42"} {
		if !strings.Contains(res.Cause, want) {
			t.Errorf("cause %q missing %q", res.Cause, want)
		}
	}
	if !strings.Contains(res.Hint, "nft -a list chain inet filter egress") {
		t.Errorf("hint %q", res.Hint)
	}
	f := byStage(res, report.StageFirewall)[0]
	if f.Status != report.StatusFail || f.Confidence != report.ConfidenceCertain || f.Evidence["handle"] != uint64(42) {
		t.Errorf("finding %+v", f)
	}
}

func TestPolicyDropOnRepliesAndIptablesHint(t *testing.T) {
	res := Analyze(Input{Flow: flow, Events: []platform.FirewallEvent{
		{PacketID: 1, Packet: out(), Backend: "nftables", Family: "ip", Table: "filter", Chain: "OUTPUT", Kind: "policy", Verdict: "accept"},
		{PacketID: 2, Packet: in(), Backend: "nftables", Family: "ip", Table: "filter", Chain: "INPUT", Kind: "policy", Verdict: "drop"},
	}})
	if !strings.Contains(res.Cause, "drops the replies from 10.20.0.5:5432: the drop policy of chain INPUT (table ip filter)") {
		t.Errorf("cause %q", res.Cause)
	}
	if !strings.Contains(res.Hint, "iptables -t filter -S INPUT") {
		t.Errorf("hint %q", res.Hint)
	}
}

func TestRejectWording(t *testing.T) {
	res := Analyze(Input{Flow: flow, Events: []platform.FirewallEvent{
		{PacketID: 1, Packet: out(), Backend: "nftables", Family: "inet", Table: "fw", Chain: "out", Kind: "rule", Handle: 3, Verdict: "drop", RuleText: "tcp dport 5432 reject with tcp reset"},
	}})
	if !strings.Contains(res.Cause, "rejects the outgoing packets") || !strings.Contains(byStage(res, report.StageFirewall)[0].Summary, "nftables rejected") {
		t.Errorf("cause %q", res.Cause)
	}
}

func TestAcceptedEverywhere(t *testing.T) {
	res := Analyze(Input{Flow: flow, Events: []platform.FirewallEvent{
		{PacketID: 1, Packet: out(), Backend: "nftables", Family: "inet", Table: "filter", Chain: "output", Kind: "policy", Verdict: "accept"},
		{PacketID: 2, Packet: in(), Backend: "nftables", Family: "inet", Table: "filter", Chain: "input", Kind: "rule", Handle: 2, Verdict: "accept"},
	}})
	f := byStage(res, report.StageFirewall)[0]
	if res.Verdict != "" || f.Status != report.StatusOK || !strings.Contains(f.Summary, "outgoing through inet filter/output; replies through inet filter/input") {
		t.Errorf("verdict %q finding %+v", res.Verdict, f)
	}
}

func TestKernelDrops(t *testing.T) {
	rp := platform.Drop{Packet: in(), Reason: "IP_RPFILTER", Location: "ip_rcv_finish_core", Interface: "wg0"}
	res := Analyze(Input{Flow: flow, Drops: []platform.Drop{
		{Packet: in(), Reason: "QUEUE_PURGE"}, rp, rp,
	}})
	k := byStage(res, report.StageKernel)
	if len(k) != 1 || k[0].Evidence["count"] != 2 || !strings.Contains(k[0].Summary, "(2 packets)") {
		t.Fatalf("kernel findings %+v", k)
	}
	if !strings.Contains(res.Cause, "reverse path filter") || !strings.Contains(res.Hint, "rp_filter=2") {
		t.Errorf("cause %q hint %q", res.Cause, res.Hint)
	}

	res = Analyze(Input{Flow: flow, Drops: []platform.Drop{{Packet: in(), Reason: "SOCKET_CLOSE"}}})
	if res.Verdict != "" || byStage(res, report.StageKernel)[0].Status != report.StatusOK {
		t.Errorf("benign drops reported: %+v", res)
	}
}

func TestConntrackNAT(t *testing.T) {
	res := Analyze(Input{Flow: flow, Conntrack: []platform.ConntrackEntry{{
		State:    "SYN_SENT",
		OrigSrc:  netip.MustParseAddrPort("172.17.0.2:40000"),
		OrigDst:  netip.MustParseAddrPort("10.20.0.5:5432"),
		ReplySrc: netip.MustParseAddrPort("10.30.0.9:5432"),
		ReplyDst: netip.MustParseAddrPort("192.168.1.10:40000"),
	}}})
	var ct report.Finding
	for _, f := range byStage(res, report.StageFirewall) {
		if strings.HasPrefix(f.Summary, "conntrack") {
			ct = f
		}
	}
	for _, want := range []string{"SYN_SENT", "destination NAT: 10.20.0.5:5432 is really 10.30.0.9:5432", "source NAT: it leaves as 192.168.1.10:40000"} {
		if !strings.Contains(ct.Summary, want) {
			t.Errorf("conntrack summary %q missing %q", ct.Summary, want)
		}
	}
}

func TestErrorsAndSkipped(t *testing.T) {
	res := Analyze(Input{Flow: flow, TraceErr: errors.New("permission denied"), DropErr: errors.New("no BTF")})
	if res.Verdict != "" || byStage(res, report.StageFirewall)[0].Status != report.StatusUnknown || byStage(res, report.StageKernel)[0].Status != report.StatusUnknown {
		t.Errorf("%+v", res)
	}
	res = Analyze(Input{Flow: flow, Skipped: "--no-trace given"})
	if len(res.Findings) != 2 || res.Findings[0].Status != report.StatusSkipped {
		t.Errorf("%+v", res)
	}
}

func TestPathProbeTrafficIsIgnored(t *testing.T) {
	probe := in()
	probe.DstPort = 41000
	res := Analyze(Input{Flow: flow, IgnorePort: 41000, Drops: []platform.Drop{{Packet: probe, Reason: "NO_SOCKET"}}})
	if res.Verdict != "" || len(byStage(res, report.StageKernel)) != 1 || byStage(res, report.StageKernel)[0].Status != report.StatusOK {
		t.Errorf("result %+v", res)
	}
}
