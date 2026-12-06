package resolve

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

type fakeResolver struct {
	network string
	addrs   []netip.Addr
	err     error
}

func (f *fakeResolver) LookupNetIP(_ context.Context, network, _ string) ([]netip.Addr, error) {
	f.network = network
	return f.addrs, f.err
}

func parse(t *testing.T, in string, fam target.Family) *target.Probe {
	t.Helper()
	p, err := target.Parse(in, target.Options{Family: fam})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLiteral(t *testing.T) {
	r := Resolve(context.Background(), &fakeResolver{}, parse(t, "10.0.0.1", target.FamilyAny))
	if r.Addr != netip.MustParseAddr("10.0.0.1") || r.Finding.Status != report.StatusOK {
		t.Errorf("got %+v", r)
	}
}

func TestPicksFirstAndHonoursFamily(t *testing.T) {
	f := &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1"), netip.MustParseAddr("192.0.2.2")}}
	r := Resolve(context.Background(), f, parse(t, "db.internal", target.FamilyIPv4))
	if f.network != "ip4" {
		t.Errorf("network %q, want ip4", f.network)
	}
	if r.Addr != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("chose %s, want the first address, unmapped", r.Addr)
	}
	if !strings.Contains(r.Finding.Summary, "first of 2") {
		t.Errorf("summary %q", r.Finding.Summary)
	}
}

func TestFailures(t *testing.T) {
	tests := []struct {
		err     error
		addrs   []netip.Addr
		verdict report.Verdict
		cause   string
	}{
		{err: &net.DNSError{Err: "no such host", Name: "db", Server: "10.0.0.53:53", IsNotFound: true}, verdict: report.VerdictBlocked, cause: "does not exist (asked 10.0.0.53:53)"},
		{err: &net.DNSError{Err: "i/o timeout", Name: "db", IsTimeout: true}, verdict: report.VerdictUnreachableUnknown, cause: "did not answer"},
		{err: context.DeadlineExceeded, verdict: report.VerdictUnreachableUnknown, cause: "timeout"},
		{addrs: nil, verdict: report.VerdictBlocked, cause: "no IPv6 addresses"},
	}
	for _, tt := range tests {
		r := Resolve(context.Background(), &fakeResolver{addrs: tt.addrs, err: tt.err}, parse(t, "db", target.FamilyIPv6))
		if r.Addr.IsValid() || r.Verdict != tt.verdict || !strings.Contains(r.Cause, tt.cause) {
			t.Errorf("%v: got addr %v verdict %s cause %q, want %s %q", tt.err, r.Addr, r.Verdict, r.Cause, tt.verdict, tt.cause)
		}
	}
}
