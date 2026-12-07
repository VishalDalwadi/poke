package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sample() *Report {
	r := New(ModeProbe, "test")
	r.Probe = Probe{Input: "db:5432", Template: "tcp", Transport: "tcp", Host: "db", Port: 5432, Family: "any", Resolve: true, Timeout: "5s", Success: "a SYN-ACK"}
	r.Verdict = VerdictBlocked
	r.Cause = "dropped by rule 42"
	r.Hint = "remove rule 42"
	r.StartedAt = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	r.Add(Finding{Stage: StageFirewall, Status: StatusFail, Confidence: ConfidenceCertain, Summary: "dropped by rule 42", Evidence: map[string]any{"handle": 42, "chain": "output"}})
	r.Hops = append(r.Hops, Hop{TTL: 1, Addr: "10.0.0.1", Reply: "time-exceeded", RTTMillis: 1.5}, Hop{TTL: 2, Reply: "none"})
	return r
}

func TestJSONShape(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"schema_version", "mode", "poke_version", "probe", "verdict", "cause", "hint", "findings", "hops", "started_at", "duration_ms"} {
		if _, ok := m[k]; !ok {
			t.Errorf("JSON is missing %q", k)
		}
	}
	if m["schema_version"] != float64(SchemaVersion) {
		t.Errorf("schema_version = %v", m["schema_version"])
	}
	f := m["findings"].([]any)[0].(map[string]any)
	if f["confidence"] != "certain" || f["evidence"].(map[string]any)["chain"] != "output" {
		t.Errorf("finding = %v", f)
	}
}

func TestEmptyReportHasArrays(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, New(ModeListen, "test")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) || !strings.Contains(buf.String(), `"hops": []`) {
		t.Errorf("empty report should have empty arrays, got:\n%s", buf.String())
	}
}

func TestConsole(t *testing.T) {
	var plain, verbose bytes.Buffer
	if err := WriteConsole(&plain, sample(), ConsoleOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := WriteConsole(&verbose, sample(), ConsoleOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"poke db:5432", "✗ firewall", "BLOCKED  dropped by rule 42", "hint: remove rule 42", "2  *", "no answer"} {
		if !strings.Contains(plain.String(), want) {
			t.Errorf("console output missing %q:\n%s", want, plain.String())
		}
	}
	if strings.Contains(plain.String(), "handle=42") {
		t.Errorf("evidence shown without --verbose:\n%s", plain.String())
	}
	for _, want := range []string{"chain=output", "handle=42", "success: a SYN-ACK"} {
		if !strings.Contains(verbose.String(), want) {
			t.Errorf("verbose output missing %q:\n%s", want, verbose.String())
		}
	}
}

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// TestConsoleGolden renders reports captured from the network namespace
// lab (testdata/*.json) and compares them with testdata/*.txt. Run with
// -update to accept a change.
func TestConsoleGolden(t *testing.T) {
	cases := []struct {
		name     string
		decisive []Stage
	}{
		{"firewall", []Stage{StageFirewall, StageKernel}},
		{"silent", []Stage{StagePath}},
		{"tunnel-dropped", []Stage{StageTunnel}},
		{"tunnel-ok", []Stage{StageApp}},
		{"container", []Stage{StageApp}},
		{"listen-fwd-drop", nil},
		{"listen-dest", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", c.name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var r Report
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			if c.decisive != nil {
				r.MarkDecisive(c.decisive...)
			} else {
				r.MarkFirstFailure()
			}
			for _, v := range []struct {
				suffix string
				opts   ConsoleOptions
			}{
				{".txt", ConsoleOptions{}},
				{".80col.txt", ConsoleOptions{Width: 80}},
				{".verbose.txt", ConsoleOptions{Verbose: true, Width: 100}},
			} {
				var buf bytes.Buffer
				if err := WriteConsole(&buf, &r, v.opts); err != nil {
					t.Fatal(err)
				}
				golden := filepath.Join("testdata", c.name+v.suffix)
				if *update {
					if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(golden)
				if err != nil {
					t.Fatal(err)
				}
				if buf.String() != string(want) {
					t.Errorf("%s differs (run go test ./internal/report -update to accept):\n%s", golden, buf.String())
				}
			}
		})
	}
}

func TestWrapKeepsColour(t *testing.T) {
	lines := wrap(ansiDim+"one two three four five six seven eight nine ten eleven twelve"+ansiReset, 30, 0, 4)
	if len(lines) < 2 {
		t.Fatalf("not wrapped: %q", lines)
	}
	for i, l := range lines {
		if visibleLen(l)+map[bool]int{true: 0, false: 4}[i == 0] > 30 {
			t.Errorf("line %d too long: %q", i, l)
		}
		if i > 0 && !strings.HasPrefix(l, ansiDim) {
			t.Errorf("line %d lost its colour: %q", i, l)
		}
	}
}

func TestExitCodes(t *testing.T) {
	tests := map[Verdict]int{
		VerdictReachable:          0,
		VerdictNotRun:             0,
		VerdictBlocked:            1,
		VerdictUnreachableUnknown: 2,
		VerdictError:              4,
	}
	for v, want := range tests {
		if got := v.ExitCode(); got != want {
			t.Errorf("%s: exit code %d, want %d", v, got, want)
		}
	}
}

func TestMarkDecisive(t *testing.T) {
	r := New(ModeProbe, "test")
	r.Verdict = VerdictBlocked
	r.Add(Finding{Stage: StageRoute, Status: StatusOK})
	r.Add(Finding{Stage: StageInterface, Status: StatusUnknown})
	r.Add(Finding{Stage: StageFirewall, Status: StatusFail})
	r.Add(Finding{Stage: StageKernel, Status: StatusFail})
	r.Add(Finding{Stage: StagePath, Status: StatusUnknown})
	r.Add(Finding{Stage: StageApp, Status: StatusUnknown})
	r.MarkDecisive(StageFirewall, StageKernel)
	var got []string
	for _, f := range r.Findings {
		got = append(got, fmt.Sprintf("%s:%t:%t", f.Stage, f.Decisive, f.Downstream))
	}
	want := "route:false:false interface:false:false firewall:true:false kernel:false:false path:false:true app:false:true"
	if strings.Join(got, " ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
}
