//go:build linux

package pathprobe

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/VishalDalwadi/poke/internal/netnstest"
	"github.com/VishalDalwadi/poke/internal/report"
)

var server = netip.MustParseAddr("10.2.0.2")

func nftIn(t *testing.T, ns, home netnstest.NS, ruleset string) {
	t.Helper()
	path, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft is not installed")
	}
	ns.Do(home, func() {
		cmd := exec.Command(path, "-f", "-")
		cmd.Stdin = strings.NewReader(ruleset)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v\n%s", err, out)
		}
	})
}

func probe(t *testing.T, req Request) (Result, Analysis) {
	t.Helper()
	req.Remote = server
	s, err := Start(req)
	netnstest.Must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := s.Run(ctx)
	return res, Analyze(res)
}

func TestRealPathReachesServer(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		r := netnstest.NewRouted(t, ns)
		var ln net.Listener
		r.Server.Do(ns, func() {
			var err error
			ln, err = net.Listen("tcp", "10.2.0.2:8080")
			netnstest.Must(t, err)
		})
		defer ln.Close()
		cases := []struct {
			req   Request
			reply Reply
		}{
			{Request{Proto: "tcp", Port: 8080}, ReplySYNACK},
			{Request{Proto: "tcp", Port: 8081}, ReplyRST},
			{Request{Proto: "udp", Port: 5353}, ReplyPortUnreachable},
			{Request{Proto: "icmp"}, ReplyEcho},
		}
		for _, c := range cases {
			res, a := probe(t, c.req)
			if len(res.Hops) != 2 || res.Hops[0].Addr.String() != "10.1.0.2" || res.Hops[0].Reply != ReplyTimeExceeded ||
				res.Hops[1].Addr != server || res.Hops[1].Reply != c.reply {
				t.Errorf("%s/%d: hops %+v", c.req.Proto, c.req.Port, res.Hops)
			}
			if a.Verdict != "" || a.Findings[0].Status != report.StatusOK {
				t.Errorf("%s/%d: %+v", c.req.Proto, c.req.Port, a)
			}
		}
	})
}

func TestRealPathSilentAfterRouter(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		r := netnstest.NewRouted(t, ns)
		nftIn(t, r.Router, ns, "table inet f { chain pass { type filter hook forward priority 0; policy drop; }; }")
		res, a := probe(t, Request{Proto: "tcp", Port: 443})
		if a.Verdict != report.VerdictUnreachableUnknown || !strings.Contains(a.Cause, "goes dark after hop 1 (10.1.0.2)") {
			t.Errorf("verdict %s cause %q hops %+v", a.Verdict, a.Cause, res.Hops)
		}
	})
}

func TestRealPathRejectedByRouter(t *testing.T) {
	netnstest.Run(t, func(ns netnstest.NS) {
		r := netnstest.NewRouted(t, ns)
		nftIn(t, r.Router, ns, "table inet f { chain pass { type filter hook forward priority 0; tcp dport 443 reject with icmpx admin-prohibited; }; }")
		res, a := probe(t, Request{Proto: "tcp", Port: 443})
		if a.Verdict != report.VerdictBlocked || !strings.Contains(a.Cause, "hop 1 (10.1.0.2) rejected tcp/443 to 10.2.0.2 with ICMP administratively prohibited") {
			t.Errorf("verdict %s cause %q hops %+v", a.Verdict, a.Cause, res.Hops)
		}
	})
}
