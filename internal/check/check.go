// Package check runs a template's application check against one address:
// it sends what the template says to send, and judges the reply against the
// template's success criterion. These checks use ordinary sockets; the
// hop-by-hop path probe is a separate stage.
package check

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

// Env is what checks need from the outside world.
type Env struct {
	// PokeVersion goes into poke's markers.
	PokeVersion string
	// TLSConfig, if set, is cloned and used for https. Tests use it to
	// trust a test certificate authority.
	TLSConfig *tls.Config
}

// Result is the outcome of a check.
type Result struct {
	Finding report.Finding
	Verdict report.Verdict
	Cause   string
	Hint    string
}

// Func checks one template against one address.
type Func func(ctx context.Context, env Env, p *target.Probe, addr netip.Addr) Result

var checks = map[string]Func{
	"tcp":   checkTCP,
	"udp":   checkUDP,
	"icmp":  checkICMP,
	"dns":   checkDNS,
	"http":  checkHTTP,
	"https": checkHTTP,
	"ssh":   checkSSH,
}

// For returns the check for a template.
func For(t *target.Template) (Func, bool) {
	f, ok := checks[t.Name]
	return f, ok
}

// Run runs the probe's check against addr.
func Run(ctx context.Context, env Env, p *target.Probe, addr netip.Addr) Result {
	f, ok := For(p.Template)
	if !ok {
		return Result{
			Finding: report.Finding{Stage: report.StageApp, Status: report.StatusSkipped, Confidence: report.ConfidenceUnknown,
				Summary: fmt.Sprintf("no check for template %q", p.Template.Name)},
			Verdict: report.VerdictError,
			Cause:   fmt.Sprintf("poke has no check for %s", p.Template.Name),
		}
	}
	return f(ctx, env, p, addr)
}

func endpoint(addr netip.Addr, port uint16) string {
	return net.JoinHostPort(addr.String(), strconv.Itoa(int(port)))
}

func ok(summary string, evidence map[string]any) Result {
	return Result{
		Finding: report.Finding{Stage: report.StageApp, Status: report.StatusOK, Confidence: report.ConfidenceCertain, Summary: summary, Evidence: evidence},
		Verdict: report.VerdictReachable,
		Cause:   summary,
	}
}

// fail is a failure where the reply itself tells us why: the traffic got
// there and something answered, but not with success.
func fail(summary, cause string, evidence map[string]any) Result {
	return Result{
		Finding: report.Finding{Stage: report.StageApp, Status: report.StatusFail, Confidence: report.ConfidenceCertain, Summary: summary, Evidence: evidence},
		Verdict: report.VerdictBlocked,
		Cause:   cause,
	}
}

// netFailure explains a socket error from connecting to, writing to or
// reading from what, which is something like "tcp 10.0.0.5:5432".
func netFailure(err error, what string, timeout time.Duration, evidence map[string]any) Result {
	if evidence == nil {
		evidence = map[string]any{}
	}
	evidence["error"] = err.Error()
	r := Result{Finding: report.Finding{Stage: report.StageApp, Status: report.StatusFail, Evidence: evidence}}
	set := func(conf report.Confidence, verdict report.Verdict, summary, cause, hint string) Result {
		r.Finding.Confidence = conf
		r.Finding.Summary = summary
		r.Verdict = verdict
		r.Cause = cause
		r.Hint = hint
		return r
	}

	switch {
	case isTimeout(err):
		r.Finding.Status = report.StatusUnknown
		return set(report.ConfidenceUnknown, report.VerdictUnreachableUnknown,
			fmt.Sprintf("no answer from %s within %s", what, timeout),
			fmt.Sprintf("%s did not answer and no error came back: the traffic was dropped somewhere, silently", what),
			"run the listen command on the destination or the next machine on the path to see whether the traffic arrives")
	case errors.Is(err, syscall.ECONNREFUSED):
		return set(report.ConfidenceLikely, report.VerdictBlocked,
			fmt.Sprintf("%s refused the connection", what),
			fmt.Sprintf("%s refused: nothing is listening on that port, or a firewall on the path rejected it", what),
			"check that the service is running and listening on that address and port")
	case errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES):
		return set(report.ConfidenceCertain, report.VerdictBlocked,
			fmt.Sprintf("the local kernel refused to send to %s (%v)", what, unwrapErrno(err)),
			fmt.Sprintf("a firewall rule on this machine blocks traffic to %s", what),
			"the firewall stage will name the rule; until then, check the OUTPUT chain or nftables output hooks")
	case errors.Is(err, syscall.ENETUNREACH):
		return set(report.ConfidenceCertain, report.VerdictBlocked,
			fmt.Sprintf("network unreachable for %s", what),
			fmt.Sprintf("there is no route to %s, either on this machine or at a router that said so", what),
			"check the routing table on this machine (ip route get)")
	case errors.Is(err, syscall.EHOSTUNREACH):
		return set(report.ConfidenceLikely, report.VerdictBlocked,
			fmt.Sprintf("host unreachable for %s", what),
			fmt.Sprintf("%s is unreachable: the next hop did not answer ARP/NDP, or a router sent host unreachable", what), "")
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return set(report.ConfidenceCertain, report.VerdictBlocked,
			fmt.Sprintf("no usable source address to reach %s", what),
			fmt.Sprintf("this machine has no source address that can reach %s", what), "")
	}
	return set(report.ConfidenceUnknown, report.VerdictUnreachableUnknown,
		fmt.Sprintf("%s failed: %v", what, err),
		fmt.Sprintf("%s failed: %v", what, err), "")
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func unwrapErrno(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return err
}

// remaining returns how long is left before ctx's deadline, for messages.
func remaining(ctx context.Context, start time.Time) time.Duration {
	if d, ok := ctx.Deadline(); ok {
		return d.Sub(start).Round(time.Millisecond)
	}
	return 0
}

func millis(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000
}

func errFinding(err error) report.Finding {
	return report.Finding{Stage: report.StageApp, Status: report.StatusFail, Confidence: report.ConfidenceCertain,
		Summary: err.Error(), Evidence: map[string]any{"error": err.Error()}}
}
