package doctor

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VishalDalwadi/poke/internal/report"
)

const allCaps = 1<<capNetAdmin | 1<<capNetRaw | 1<<capBPF | 1<<capPerfmon

// fakeRoot builds a /proc and /sys tree from path -> content. An empty
// content makes an empty file; a trailing slash makes a directory.
func fakeRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, content := range files {
		full := filepath.Join(root, p)
		if strings.HasSuffix(p, "/") {
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func byName(reqs []report.Requirement) map[string]report.Requirement {
	m := map[string]report.Requirement{}
	for _, r := range reqs {
		m[r.Name] = r
	}
	return m
}

func TestFullyEquippedMachine(t *testing.T) {
	root := fakeRoot(t, map[string]string{
		"/sys/kernel/btf/vmlinux":             "",
		"/sys/module/nf_tables/":              "",
		"/sys/module/nf_conntrack/":           "",
		"/sys/class/net/wg0/uevent":           "DEVTYPE=wireguard\nINTERFACE=wg0\n",
		"/sys/class/net/eth0/uevent":          "INTERFACE=eth0\n",
		"/proc/sys/net/ipv4/ping_group_range": "0 2147483647\n",
		"/var/run/docker.sock":                "",
	})
	reqs := byName(CheckLinux(System{Root: root, UID: 0, CapEff: allCaps, Kernel: "6.8.0-45-generic", NFTables: true}))
	for name, r := range reqs {
		if r.Status != report.StatusOK {
			t.Errorf("%s: %s %q", name, r.Status, r.Summary)
		}
	}
	if !strings.Contains(reqs["wireguard"].Summary, "wg0") || strings.Contains(reqs["wireguard"].Summary, "eth0") {
		t.Errorf("wireguard: %q", reqs["wireguard"].Summary)
	}
	if !strings.Contains(reqs["docker"].Summary, "/var/run/docker.sock") {
		t.Errorf("docker: %q", reqs["docker"].Summary)
	}
}

func TestUnprivilegedOldKernel(t *testing.T) {
	root := fakeRoot(t, map[string]string{
		"/proc/sys/net/ipv4/ping_group_range": "1 0\n",
		"/proc/net/ip_tables_names":           "filter\n",
		"/sys/module/nf_tables/":              "",
	})
	res := Result{Requirements: CheckLinux(System{Root: root, UID: 1000, Kernel: "5.4.0"})}
	reqs := byName(res.Requirements)
	for _, name := range []string{"cap_net_raw", "cap_net_admin", "cap_bpf", "ping_socket"} {
		if reqs[name].Status != report.StatusFail || reqs[name].Degrades == "" || reqs[name].Fix == "" {
			t.Errorf("%s: %+v, want fail with degrades and fix", name, reqs[name])
		}
	}
	for _, name := range []string{"kernel", "ebpf_btf", "firewall"} {
		if reqs[name].Status != report.StatusWarn {
			t.Errorf("%s: %s, want warn", name, reqs[name].Status)
		}
	}
	if res.ExitCode() != report.ExitUnsupported || !res.Failed() || len(res.Missing()) != 7 {
		t.Errorf("exit %d failed %v missing %d", res.ExitCode(), res.Failed(), len(res.Missing()))
	}

	var buf bytes.Buffer
	if err := WriteConsole(&buf, res); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cap_net_raw      FAIL", "fix: run poke with sudo", "kernel: the kernel doesn't report drop reasons"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("console output missing %q:\n%s", want, buf.String())
		}
	}
}

func TestSysAdminCoversBPF(t *testing.T) {
	r := checkBPF(System{CapEff: 1 << capSysAdmin})
	if r.Status != report.StatusOK {
		t.Errorf("CAP_SYS_ADMIN should cover eBPF: %+v", r)
	}
	if r := checkBPF(System{CapEff: 1 << capBPF}); r.Status != report.StatusFail {
		t.Errorf("CAP_BPF without CAP_PERFMON can't attach to tracepoints: %+v", r)
	}
}

func TestParsers(t *testing.T) {
	caps, err := parseCapEff("Name:\tpoke\nCapPrm:\t0\nCapEff:\t000001ffffffffff\n")
	if err != nil || caps != 0x1ffffffffff {
		t.Errorf("parseCapEff = %x, %v", caps, err)
	}
	if _, err := parseCapEff("Name: poke\n"); err == nil {
		t.Error("parseCapEff accepted input without CapEff")
	}
	for in, want := range map[string][2]int{"6.8.0-45-generic": {6, 8}, "5.17": {5, 17}, "6.18.44-fc-v1252": {6, 18}, "4.19rc1": {4, 19}} {
		major, minor, ok := kernelVersion(in)
		if !ok || major != want[0] || minor != want[1] {
			t.Errorf("kernelVersion(%q) = %d.%d %v", in, major, minor, ok)
		}
	}
	if _, _, ok := kernelVersion("garbage"); ok {
		t.Error("kernelVersion accepted garbage")
	}
}

func TestCheckRunsOnThisMachine(t *testing.T) {
	res := Check("test")
	if len(res.Requirements) == 0 || res.Platform == "" {
		t.Errorf("Check returned %+v", res)
	}
}
