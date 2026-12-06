package run

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

type staticResolver []netip.Addr

func (s staticResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return s, nil
}

type failingResolver struct{}

func (failingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func TestProbeEndToEnd(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port

	p, err := target.Parse("db.internal:"+strconv.Itoa(port), target.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	r := Probe(context.Background(), p, Options{PokeVersion: "test", Resolver: staticResolver{netip.MustParseAddr("127.0.0.1")}})
	if r.Verdict != report.VerdictReachable || r.NextCommand != "" {
		t.Errorf("report: %+v", r)
	}
	if n := len(r.Findings); n < 2 || r.Findings[0].Stage != report.StageResolve || r.Findings[n-1].Stage != report.StageApp {
		t.Errorf("stages: %+v", r.Findings)
	}

	r = Probe(context.Background(), p, Options{PokeVersion: "test", Resolver: failingResolver{}})
	if r.Verdict != report.VerdictBlocked || len(r.Findings) != 1 {
		t.Errorf("resolve failure report: %+v", r)
	}
}
