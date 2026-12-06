package pathprobe

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/VishalDalwadi/poke/internal/report"
)

// Analysis is the path stage's contribution to the report.
type Analysis struct {
	Findings []report.Finding
	Hops     []report.Hop
	// Verdict, Cause and Hint are set when a hop rejected the traffic,
	// a routing loop was seen, or the path went silent.
	Verdict report.Verdict
	Cause   string
	Hint    string
	// Silent is set when the path went silent: Cause then says after which
	// hop, and LastHop is the last address that answered, if any.
	Silent  bool
	LastHop netip.Addr
}

func (a *Analysis) add(f report.Finding) { a.Findings = append(a.Findings, f) }

// Skipped reports a path probe that did not run.
func Skipped(why string) Analysis {
	var a Analysis
	a.add(report.Finding{Stage: report.StagePath, Status: report.StatusSkipped, Confidence: report.ConfidenceUnknown,
		Summary: "path not probed: " + why})
	return a
}

func (r *Result) flow() string {
	if r.Req.Proto == "icmp" {
		return "icmp echo"
	}
	return fmt.Sprintf("%s/%d", r.Req.Proto, r.Req.Port)
}

func hopName(h Hop) string {
	return fmt.Sprintf("hop %d (%s)", h.TTL, h.Addr)
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// replyText describes an ICMP unreachable as the sender meant it.
func replyText(r Reply) string {
	switch r {
	case ReplyAdminProhibited:
		return "ICMP administratively prohibited"
	case ReplyNetUnreachable:
		return "ICMP network unreachable"
	case ReplyHostUnreachable:
		return "ICMP host unreachable"
	case ReplyPortUnreachable:
		return "ICMP port unreachable"
	case ReplyProtoUnreachable:
		return "ICMP protocol unreachable"
	}
	return "ICMP destination unreachable"
}

// Analyze explains a path probe result.
func Analyze(res Result) Analysis {
	var a Analysis
	for _, h := range res.Hops {
		rh := report.Hop{TTL: h.TTL, Reply: string(h.Reply)}
		if h.Reply != ReplyNone {
			rh.Addr = h.Addr.String()
			rh.RTTMillis = ms(h.RTT)
		}
		a.Hops = append(a.Hops, rh)
	}
	evidence := map[string]any{
		"probe":       res.flow(),
		"source":      res.Src.String(),
		"probes_sent": res.Sent,
		"marked":      true,
	}
	if res.SendErr != nil {
		evidence["send_error"] = res.SendErr.Error()
	}
	if res.Sent == 0 {
		why := "nothing could be sent"
		if res.SendErr != nil {
			why = "sending failed: " + res.SendErr.Error()
		}
		a.add(report.Finding{Stage: report.StagePath, Status: report.StatusUnknown, Confidence: report.ConfidenceUnknown,
			Summary: "path not probed: " + why, Evidence: evidence})
		return a
	}
	remote := res.Req.Remote

	if h, ok := res.Rejected(); ok {
		// A router answers time-exceeded for the TTL that ends on it and
		// rejects the next TTL, the first it would forward: name it by
		// the hop where it first showed up.
		evidence["rejected_ttl"] = h.TTL
		for _, o := range res.Hops {
			if o.TTL < h.TTL && o.Addr == h.Addr {
				h.TTL = o.TTL
				break
			}
		}
		evidence["hop"] = h.TTL
		evidence["addr"] = h.Addr.String()
		evidence["icmp_type"], evidence["icmp_code"] = h.ICMPType, h.ICMPCode
		var meaning string
		switch h.Reply {
		case ReplyAdminProhibited:
			meaning = fmt.Sprintf("a firewall on %s rejects this traffic", h.Addr)
		case ReplyNetUnreachable:
			meaning = fmt.Sprintf("%s has no route to %s", h.Addr, remote)
		case ReplyHostUnreachable:
			meaning = fmt.Sprintf("%s could not deliver to %s: no route, or ARP/NDP for it failed on %s's last link", h.Addr, remote, h.Addr)
		case ReplyPortUnreachable:
			meaning = fmt.Sprintf("a firewall REJECT rule on %s (port unreachable is what iptables REJECT sends by default)", h.Addr)
		default:
			meaning = fmt.Sprintf("%s will not forward it", h.Addr)
		}
		a.add(report.Finding{Stage: report.StagePath, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
			Summary:  fmt.Sprintf("%s rejected the %s probe with %s", hopName(h), res.flow(), replyText(h.Reply)),
			Evidence: evidence})
		a.Verdict = report.VerdictBlocked
		a.Cause = fmt.Sprintf("%s rejected %s to %s with %s: %s", hopName(h), res.flow(), remote, replyText(h.Reply), meaning)
		a.Hint = fmt.Sprintf("check the firewall and routes on %s; poke listen there shows which rule", h.Addr)
		return a
	}

	if h, ok := res.Dest(); ok {
		evidence["hop"] = h.TTL
		evidence["reply"] = string(h.Reply)
		evidence["rtt_ms"] = ms(h.RTT)
		if h.Reply.unreachable() && !(res.Req.Proto == "udp" && h.Reply == ReplyPortUnreachable) {
			// A TCP port that is closed answers RST; ICMP unreachable from
			// the destination is a firewall rejecting it.
			evidence["icmp_type"], evidence["icmp_code"] = h.ICMPType, h.ICMPCode
			a.add(report.Finding{Stage: report.StagePath, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
				Summary:  fmt.Sprintf("reached %s at hop %d, which rejected the %s probe with %s", remote, h.TTL, res.flow(), replyText(h.Reply)),
				Evidence: evidence})
			a.Verdict = report.VerdictBlocked
			a.Cause = fmt.Sprintf("the destination %s rejects %s with %s: a firewall REJECT rule on it", remote, res.flow(), replyText(h.Reply))
			a.Hint = fmt.Sprintf("check the firewall on %s (nft list ruleset, or iptables -S)", remote)
			return a
		}
		what := string(h.Reply)
		if h.Reply == ReplyPortUnreachable {
			what = "ICMP port unreachable: nothing listens on that port"
		}
		hops := "hops"
		if h.TTL == 1 {
			hops = "hop"
		}
		a.add(report.Finding{Stage: report.StagePath, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
			Summary:  fmt.Sprintf("the %s probe reached %s in %d %s (%s, %s)", res.flow(), remote, h.TTL, hops, what, h.RTT.Round(10*time.Microsecond)),
			Evidence: evidence})
		return a
	}

	if loop := findLoop(res.Hops); loop != nil {
		var addrs []string
		for _, ad := range loop {
			addrs = append(addrs, ad.String())
		}
		evidence["loop"] = addrs
		a.add(report.Finding{Stage: report.StagePath, Status: report.StatusFail, Confidence: report.ConfidenceLikely,
			Summary:  fmt.Sprintf("routing loop: the probes go round between %s", strings.Join(addrs, " and ")),
			Evidence: evidence})
		a.Verdict = report.VerdictBlocked
		a.Cause = fmt.Sprintf("routing loop between %s: they send traffic for %s back and forth until its TTL runs out", strings.Join(addrs, " and "), remote)
		a.Hint = fmt.Sprintf("check the routes for %s on %s", remote, strings.Join(addrs, " and "))
		return a
	}

	a.Silent = true
	a.Verdict = report.VerdictUnreachableUnknown
	last, ok := res.LastAnswer()
	evidence["silent_from_hop"] = last.TTL + 1
	if !ok {
		a.add(report.Finding{Stage: report.StagePath, Status: report.StatusFail, Confidence: report.ConfidenceUnknown,
			Summary:  "no hop answered the probes: they go dark right after this machine (the next router drops them or sends no ICMP); dropped elsewhere, no data",
			Evidence: evidence})
		a.Cause = "the traffic goes dark right after this machine: no router on the way answered and the destination did not either; dropped elsewhere, no data"
		a.Hint = "run poke listen on the next machine on the path (the gateway) to see whether the traffic arrives there"
		return a
	}
	a.LastHop = last.Addr
	evidence["last_hop"] = last.TTL
	evidence["last_addr"] = last.Addr.String()
	a.add(report.Finding{Stage: report.StagePath, Status: report.StatusFail, Confidence: report.ConfidenceUnknown,
		Summary:  fmt.Sprintf("last answer from %s, nothing beyond it: dropped elsewhere, no data", hopName(last)),
		Evidence: evidence})
	a.Cause = fmt.Sprintf("the traffic goes dark after %s: it is dropped on %s or beyond; dropped elsewhere, no data", hopName(last), last.Addr)
	if res.Req.Proto == "udp" {
		a.Cause += ". A UDP service that ignores the probe's payload looks the same, so the destination may have got it"
	}
	a.Hint = fmt.Sprintf("run poke listen on %s or the machine after it to see where the traffic stops", last.Addr)
	return a
}

// findLoop returns the addresses of a routing loop: an address answering
// at two TTLs with another address in between, and that pattern
// repeating. It returns nil if there is none.
func findLoop(hops []Hop) []netip.Addr {
	at := map[netip.Addr][]int{}
	for _, h := range hops {
		if h.Reply == ReplyTimeExceeded {
			at[h.Addr] = append(at[h.Addr], h.TTL)
		}
	}
	for _, h := range hops {
		ttls := at[h.Addr]
		if len(ttls) < 2 || ttls[0] != h.TTL || ttls[1]-ttls[0] < 2 {
			continue
		}
		// The addresses between the first two appearances form the loop.
		loop := []netip.Addr{h.Addr}
		seen := map[netip.Addr]bool{h.Addr: true}
		for _, o := range hops {
			if o.TTL > ttls[0] && o.TTL < ttls[1] && o.Reply == ReplyTimeExceeded && !seen[o.Addr] {
				seen[o.Addr] = true
				loop = append(loop, o.Addr)
			}
		}
		if len(loop) > 1 {
			return loop
		}
	}
	return nil
}
