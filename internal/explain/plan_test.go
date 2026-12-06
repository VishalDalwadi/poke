package explain

import (
	"strings"
	"testing"

	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

func plan(t *testing.T, input string, opts PlanOptions) map[report.Stage]string {
	t.Helper()
	p, err := target.Parse(input, target.Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[report.Stage]string{}
	for _, f := range Plan(p, opts) {
		if f.Status != report.StatusSkipped {
			t.Errorf("%s: status %s, want skipped", f.Stage, f.Status)
		}
		out[f.Stage] = f.Summary
	}
	return out
}

func TestPlan(t *testing.T) {
	got := plan(t, "dns://1.1.1.1", PlanOptions{})
	if !strings.Contains(got[report.StageResolve], "nothing to resolve") {
		t.Errorf("resolve: %q", got[report.StageResolve])
	}
	if !strings.Contains(got[report.StagePath], "UDP datagrams to port 53") {
		t.Errorf("path: %q", got[report.StagePath])
	}
	if !strings.Contains(got[report.StageApp], "NOERROR") {
		t.Errorf("app: %q", got[report.StageApp])
	}
	if !strings.Contains(got[report.StageFirewall], "would trace") {
		t.Errorf("firewall: %q", got[report.StageFirewall])
	}
}

func TestPlanNoTrace(t *testing.T) {
	got := plan(t, "db.internal", PlanOptions{NoTrace: true})
	for _, s := range []report.Stage{report.StageFirewall, report.StageKernel} {
		if !strings.Contains(got[s], "--no-trace") {
			t.Errorf("%s: %q", s, got[s])
		}
	}
	if !strings.Contains(got[report.StagePath], "ICMP echo") || !strings.Contains(got[report.StageResolve], "would resolve db.internal") {
		t.Errorf("unexpected plan: %v", got)
	}
}
