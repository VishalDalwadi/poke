//go:build linux

package listen

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/VishalDalwadi/poke/internal/netnstest"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/run"
	"github.com/VishalDalwadi/poke/internal/target"
)

// listenWhile runs poke listen in ns while probe runs on the calling
// thread, and returns the listen report and its live lines.
func listenWhile(t *testing.T, ns netnstest.NS, opts Options, probe func()) (*report.Report, []string) {
	t.Helper()
	var (
		r     *report.Report
		mu    sync.Mutex
		lines []string
	)
	ready := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts.PokeVersion = "test"
	opts.OnEvent = func(l string) {
		mu.Lock()
		lines = append(lines, l)
		mu.Unlock()
	}
	wait := netnstest.Go(ns, func() {
		h, err := netlink.NewHandle()
		if err != nil {
			ready <- err
			return
		}
		defer h.Close()
		opts.Net = platform.NewLinuxAt(h, ns.FD)
		s, err := Start(opts)
		ready <- err
		if err != nil {
			return
		}
		r = s.Run(ctx)
	})
	netnstest.Must(t, <-ready)
	probe()
	time.Sleep(300 * time.Millisecond)
	cancel()
	wait()
	return r, lines
}

func probeFrom(t *testing.T, ns netnstest.NS, input string) *report.Report {
	t.Helper()
	p, err := target.Parse(input, target.Options{Timeout: 3 * time.Second})
	netnstest.Must(t, err)
	return run.Probe(context.Background(), p, run.Options{PokeVersion: "test", Net: platform.NewLinuxAt(ns.H, ns.FD)})
}

func summaries(r *report.Report) string {
	var b strings.Builder
	for _, f := range r.Findings {
		b.WriteString(string(f.Stage) + " " + string(f.Status) + ": " + f.Summary + "\n")
	}
	return b.String()
}

func TestListenOnDestination(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		rt := netnstest.NewRouted(t, ns)
		rt.Server.Do(ns, func() {
			ln, err := net.Listen("tcp", "10.2.0.2:8080")
			netnstest.Must(t, err)
			t.Cleanup(func() { ln.Close() })
		})
		r, lines := listenWhile(t, rt.Server, Options{Proto: "tcp", Port: 8080}, func() { probeFrom(t, ns, "10.2.0.2:8080") })
		all := summaries(r)
		if r.Verdict != report.VerdictReachable || !strings.Contains(all, "arrived on c0") ||
			!strings.Contains(all, "marked by TCP SYN sequence number and timestamp") ||
			!strings.Contains(all, "listens on 10.2.0.2:8080") || !strings.Contains(all, "answered 10.1.0.1 with tcp SYN-ACK") {
			t.Errorf("verdict %s cause %q\n%s\nlines:\n%s", r.Verdict, r.Cause, all, strings.Join(lines, "\n"))
		}
		exe, _ := os.Executable()
		if !strings.Contains(all, exe) {
			t.Errorf("listener owner not found (want %s):\n%s", exe, all)
		}
	})
}

func TestListenNothingListening(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		rt := netnstest.NewRouted(t, ns)
		r, _ := listenWhile(t, rt.Server, Options{Proto: "tcp", Port: 8081}, func() { probeFrom(t, ns, "10.2.0.2:8081") })
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "listens on tcp port 8081") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, summaries(r))
		}
	})
}

func TestListenOnForwarder(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		rt := netnstest.NewRouted(t, ns)
		rt.Server.Do(ns, func() {
			ln, err := net.Listen("tcp", "10.2.0.2:8080")
			netnstest.Must(t, err)
			t.Cleanup(func() { ln.Close() })
		})
		r, lines := listenWhile(t, rt.Router, Options{Proto: "tcp", Port: 8080}, func() { probeFrom(t, ns, "10.2.0.2:8080") })
		all := summaries(r)
		if r.Verdict != report.VerdictReachable || !strings.Contains(all, "arrived on b0") || !strings.Contains(all, "via b1") ||
			!strings.Contains(all, "replies came back (tcp SYN-ACK) and were forwarded on to 10.1.0.1") {
			t.Errorf("verdict %s cause %q\n%s\nlines:\n%s", r.Verdict, r.Cause, all, strings.Join(lines, "\n"))
		}
	})
}

func TestListenForwarderFirewallDrop(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		rt := netnstest.NewRouted(t, ns)
		nftIn(t, rt.Router, ns, "table inet f { chain pass { type filter hook forward priority 0; tcp dport 5432 drop; }; }")
		r, _ := listenWhile(t, rt.Router, Options{Proto: "tcp", Port: 5432}, func() { probeFrom(t, ns, "10.2.0.2:5432") })
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "tcp dport 5432 drop") || !strings.Contains(r.Cause, "packets poke sent to tcp port 5432") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, summaries(r))
		}
	})
}

func TestListenForwardingOff(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		rt := netnstest.NewRouted(t, ns)
		rt.Router.Sysctl(t, ns, "net/ipv4/conf/b0/forwarding", "0")
		r, _ := listenWhile(t, rt.Router, Options{Proto: "udp", Port: 53}, func() { probeFrom(t, ns, "dns://10.2.0.2") })
		if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "IP forwarding is off on b0") {
			t.Errorf("verdict %s cause %q\n%s", r.Verdict, r.Cause, summaries(r))
		}
	})
}

func TestListenNothingArrives(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		rt := netnstest.NewRouted(t, ns)
		r, _ := listenWhile(t, rt.Server, Options{Proto: "icmp"}, func() {})
		if r.Verdict != report.VerdictUnreachableUnknown || !strings.Contains(r.Cause, "no poke ICMP echo requests arrived") {
			t.Errorf("verdict %s cause %q", r.Verdict, r.Cause)
		}
	})
}

func nftIn(t *testing.T, ns, home netnstest.NS, ruleset string) {
	t.Helper()
	ns.Do(home, func() {
		cmd := execNft(ruleset)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v\n%s", err, out)
		}
	})
}
