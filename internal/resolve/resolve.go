// Package resolve is the resolve stage: it turns a target name into the
// address poke will probe, the way the system would, and explains failures.
package resolve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

// Resolver looks up the addresses of a name. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Result is the outcome of the resolve stage.
type Result struct {
	// Addr is the address to probe. It is invalid if resolution failed.
	Addr    netip.Addr
	Finding report.Finding
	// Verdict and Cause are set when resolution failed.
	Verdict report.Verdict
	Cause   string
}

// Resolve resolves p.Host if it is a name. For an IP literal it returns the
// address with an ok finding.
func Resolve(ctx context.Context, r Resolver, p *target.Probe) Result {
	if !p.NeedsResolve() {
		return Result{
			Addr: p.Addr,
			Finding: report.Finding{
				Stage:      report.StageResolve,
				Status:     report.StatusOK,
				Confidence: report.ConfidenceCertain,
				Summary:    fmt.Sprintf("%s is an IP address, nothing to resolve", p.Host),
			},
		}
	}

	network := "ip"
	switch p.Family {
	case target.FamilyIPv4:
		network = "ip4"
	case target.FamilyIPv6:
		network = "ip6"
	}

	start := time.Now()
	addrs, err := r.LookupNetIP(ctx, network, p.Host)
	took := time.Since(start)
	evidence := map[string]any{
		"name":        p.Host,
		"family":      string(p.Family),
		"duration_ms": float64(took.Microseconds()) / 1000,
	}
	if err != nil {
		return failure(p, err, evidence)
	}

	all := make([]string, len(addrs))
	for i, a := range addrs {
		all[i] = a.Unmap().String()
	}
	evidence["addresses"] = all
	if len(addrs) == 0 {
		return Result{
			Finding: report.Finding{
				Stage: report.StageResolve, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
				Summary:  fmt.Sprintf("%s resolved to no %s addresses", p.Host, familyWord(p.Family)),
				Evidence: evidence,
			},
			Verdict: report.VerdictBlocked,
			Cause:   fmt.Sprintf("%s has no %s addresses", p.Host, familyWord(p.Family)),
		}
	}

	// The system resolver already orders addresses by RFC 6724 preference,
	// so the first one is the one most applications would try first.
	chosen := addrs[0].Unmap()
	evidence["chosen"] = chosen.String()
	summary := fmt.Sprintf("%s -> %s (%s)", p.Host, chosen, roundDuration(took))
	if len(addrs) > 1 {
		summary = fmt.Sprintf("%s -> %s, first of %d addresses (%s)", p.Host, chosen, len(addrs), roundDuration(took))
	}
	return Result{
		Addr: chosen,
		Finding: report.Finding{
			Stage: report.StageResolve, Status: report.StatusOK, Confidence: report.ConfidenceCertain,
			Summary: summary, Evidence: evidence,
		},
	}
}

func failure(p *target.Probe, err error, evidence map[string]any) Result {
	evidence["error"] = err.Error()
	f := report.Finding{Stage: report.StageResolve, Status: report.StatusFail, Evidence: evidence}
	res := Result{}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.Server != "" {
		evidence["server"] = dnsErr.Server
	}
	via := ""
	if s, ok := evidence["server"].(string); ok {
		via = " (asked " + s + ")"
	}

	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		f.Confidence = report.ConfidenceUnknown
		f.Status = report.StatusUnknown
		f.Summary = fmt.Sprintf("resolving %s did not finish before the timeout", p.Host)
		res.Verdict = report.VerdictUnreachableUnknown
		res.Cause = f.Summary + "; try a longer --timeout or check the DNS server"
	case dnsErr != nil && dnsErr.IsNotFound:
		f.Confidence = report.ConfidenceCertain
		f.Summary = fmt.Sprintf("%s does not exist in DNS or /etc/hosts%s", p.Host, via)
		res.Verdict = report.VerdictBlocked
		res.Cause = fmt.Sprintf("%s does not resolve: the name does not exist%s", p.Host, via)
	case dnsErr != nil && dnsErr.IsTimeout:
		f.Confidence = report.ConfidenceLikely
		f.Summary = fmt.Sprintf("the DNS server did not answer for %s%s", p.Host, via)
		res.Verdict = report.VerdictUnreachableUnknown
		res.Cause = fmt.Sprintf("%s could not be resolved: the DNS server did not answer%s", p.Host, via)
	default:
		f.Confidence = report.ConfidenceLikely
		f.Summary = fmt.Sprintf("resolving %s failed: %v", p.Host, err)
		res.Verdict = report.VerdictBlocked
		res.Cause = fmt.Sprintf("%s could not be resolved: %v", p.Host, err)
	}
	res.Finding = f
	return res
}

func familyWord(f target.Family) string {
	switch f {
	case target.FamilyIPv4:
		return "IPv4"
	case target.FamilyIPv6:
		return "IPv6"
	}
	return "IP"
}

func roundDuration(d time.Duration) time.Duration {
	if d < time.Millisecond {
		return d.Round(time.Microsecond)
	}
	return d.Round(time.Millisecond)
}
