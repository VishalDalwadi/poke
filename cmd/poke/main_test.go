package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"github.com/VishalDalwadi/poke/internal/report"
	"reflect"
	"strings"
	"testing"
)

func runCLI(args ...string) (stdout, stderr string, code int) {
	var out, errb bytes.Buffer
	code = run(args, &out, &errb)
	return out.String(), errb.String(), code
}

func TestDryRun(t *testing.T) {
	out, errOut, code := runCLI("db.internal:5432", "--dry-run")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	for _, want := range []string{"poke db.internal:5432 · tcp", "would resolve db.internal", "NOT RUN", "        poke listen --proto tcp --port 5432"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestProbeClosedPort(t *testing.T) {
	out, _, code := runCLI("127.0.0.1:1", "--timeout", "2s")
	if code != 1 || !strings.Contains(out, "refused") {
		t.Errorf("exit %d, want 1 with a refused connection:\n%s", code, out)
	}
}

func TestJSONOutput(t *testing.T) {
	out, _, code := runCLI("--json", "--dry-run", "-6", "https://api.internal/health")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var r struct {
		Verdict string `json:"verdict"`
		Probe   struct {
			Template string            `json:"template"`
			Port     int               `json:"port"`
			Family   string            `json:"family"`
			Options  map[string]string `json:"options"`
		} `json:"probe"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if r.Verdict != "not-run" || r.Probe.Template != "https" || r.Probe.Port != 443 || r.Probe.Family != "ipv6" || r.Probe.Options["path"] != "/health" {
		t.Errorf("unexpected report: %+v", r)
	}
}

func TestRemoteCmd(t *testing.T) {
	out, _, code := runCLI("--proto", "udp", "vpn:51820", "--remote-cmd")
	if code != 0 || out != "poke listen --proto udp --port 51820\n" {
		t.Errorf("exit %d, output %q", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	tests := [][]string{
		{},
		{"a", "b"},
		{"-4", "-6", "db"},
		{"--timeout", "0s", "db"},
		{"--timeout", "soon", "db"},
		{"ftp://db"},
		{"--nope", "db"},
		{"listen"},
		{"listen", "--proto", "tcp"},
		{"listen", "--proto", "icmp", "--port", "1"},
		{"listen", "--proto", "tcp", "--port", "70000"},
		{"listen", "--proto", "udp", "--port", "53", "--from", "nope"},
		{"listen", "--proto", "udp", "--port", "53", "target"},
	}
	for _, args := range tests {
		if _, _, code := runCLI(args...); code != 3 {
			t.Errorf("%v: exit %d, want 3", args, code)
		}
	}
}

func TestListenTimesOutWithNothing(t *testing.T) {
	out, errOut, code := runCLI("listen", "--proto", "tcp", "--port", "5999", "--from", "198.51.100.7", "--timeout", "300ms", "--no-trace", "--json")
	if code == report.ExitUnsupported {
		t.Skipf("can't capture here: %s", errOut)
	}
	if code != report.VerdictUnreachableUnknown.ExitCode() || !strings.Contains(out, `"mode": "listen"`) || !strings.Contains(out, "no poke tcp packets to port 5999") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
}

func TestDoctor(t *testing.T) {
	out, _, code := runCLI("doctor", "--json")
	if code != 0 && code != 4 {
		t.Errorf("doctor: exit %d, want 0 or 4", code)
	}
	var res struct {
		Requirements []struct{ Name, Status string } `json:"requirements"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Requirements) == 0 {
		t.Errorf("doctor --json: %v\n%s", err, out)
	}
	if _, _, code := runCLI("doctor", "extra"); code != 3 {
		t.Errorf("doctor extra: exit %d, want 3", code)
	}
}

func TestReportCarriesEnvironment(t *testing.T) {
	out, _, _ := runCLI("--json", "--dry-run", "10.0.0.1")
	var r struct {
		Environment []struct{ Name string } `json:"environment"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || len(r.Environment) == 0 {
		t.Errorf("report has no environment: %v\n%s", err, out)
	}
}

func TestParseInterleaved(t *testing.T) {
	tests := []struct {
		args []string
		pos  []string
		json bool
	}{
		{args: []string{"--json", "a"}, pos: []string{"a"}, json: true},
		{args: []string{"a", "--json"}, pos: []string{"a"}, json: true},
		{args: []string{"a", "b"}, pos: []string{"a", "b"}},
		{args: []string{"--", "--json"}, pos: []string{"--json"}},
		{args: []string{"a", "--", "--json"}, pos: []string{"a", "--json"}},
	}
	for _, tt := range tests {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		j := fs.Bool("json", false, "")
		pos, err := parseInterleaved(fs, tt.args)
		if err != nil {
			t.Fatalf("%v: %v", tt.args, err)
		}
		if !reflect.DeepEqual(pos, tt.pos) || *j != tt.json {
			t.Errorf("%v: positional %v json %v, want %v %v", tt.args, pos, *j, tt.pos, tt.json)
		}
	}
}
