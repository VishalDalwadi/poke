package doctor

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/VishalDalwadi/poke/internal/report"
)

// Linux capability bits, from include/uapi/linux/capability.h.
const (
	capNetAdmin = 12
	capNetRaw   = 13
	capSysAdmin = 21
	capPerfmon  = 38
	capBPF      = 39
)

// System is what the Linux checks look at. Gather fills it from the running
// machine; tests build one by hand with Root pointing at a fake tree.
type System struct {
	// Root is prepended to every /proc and /sys path. Empty means "/".
	Root string
	// UID is the effective user ID.
	UID int
	// CapEff is the effective capability set.
	CapEff uint64
	// Kernel is the kernel release, e.g. "6.8.0-45-generic".
	Kernel string
	// NFTables is true when nf_tables answered over netlink. It may be
	// built into the kernel, so /sys/module alone can't tell.
	NFTables bool
}

func (s System) path(p string) string { return filepath.Join(s.Root, p) }

func (s System) exists(p string) bool {
	_, err := os.Stat(s.path(p))
	return err == nil
}

func (s System) read(p string) string {
	b, err := os.ReadFile(s.path(p))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (s System) has(bit uint) bool { return s.CapEff&(1<<bit) != 0 }

// parseCapEff reads the CapEff line from /proc/<pid>/status content.
func parseCapEff(status string) (uint64, error) {
	sc := bufio.NewScanner(strings.NewReader(status))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CapEff:"); ok {
			return strconv.ParseUint(strings.TrimSpace(v), 16, 64)
		}
	}
	return 0, fmt.Errorf("no CapEff line")
}

// kernelVersion parses the major and minor version from a release string.
func kernelVersion(release string) (int, int, bool) {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(parts[0])
	minorStr := parts[1]
	if i := strings.IndexFunc(minorStr, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		minorStr = minorStr[:i]
	}
	minor, err2 := strconv.Atoi(minorStr)
	return major, minor, err1 == nil && err2 == nil
}

// CheckLinux runs every Linux check against s.
func CheckLinux(s System) []report.Requirement {
	return []report.Requirement{
		checkNetRaw(s),
		checkNetAdmin(s),
		checkBPF(s),
		checkKernel(s),
		checkBTF(s),
		checkFirewall(s),
		checkConntrack(s),
		checkWireGuard(s),
		checkPingGroup(s),
		checkDocker(s),
	}
}

func ok(name, summary string) report.Requirement {
	return report.Requirement{Name: name, Status: report.StatusOK, Summary: summary}
}

func who(s System) string {
	if s.UID == 0 {
		return "running as root"
	}
	return fmt.Sprintf("running as uid %d", s.UID)
}

func checkNetRaw(s System) report.Requirement {
	if s.has(capNetRaw) {
		return ok("cap_net_raw", who(s)+" with CAP_NET_RAW")
	}
	return report.Requirement{
		Name: "cap_net_raw", Status: report.StatusFail,
		Summary:  who(s) + " without CAP_NET_RAW",
		Degrades: "no hop-by-hop path probe, no marked TCP SYNs, and listen mode can't capture packets; only end-to-end checks run",
		Fix:      "run poke with sudo, or: sudo setcap cap_net_raw,cap_net_admin,cap_bpf,cap_perfmon+ep $(which poke)",
	}
}

func checkNetAdmin(s System) report.Requirement {
	if s.has(capNetAdmin) {
		return ok("cap_net_admin", "CAP_NET_ADMIN present")
	}
	return report.Requirement{
		Name: "cap_net_admin", Status: report.StatusFail,
		Summary:  "CAP_NET_ADMIN missing",
		Degrades: "poke can't add firewall trace rules, read conntrack, or inspect WireGuard; a firewall drop is detected but its rule is not named",
		Fix:      "run poke with sudo, or grant cap_net_admin with setcap",
	}
}

func checkBPF(s System) report.Requirement {
	if s.has(capSysAdmin) || (s.has(capBPF) && s.has(capPerfmon)) {
		return ok("cap_bpf", "can load eBPF programs and attach to tracepoints")
	}
	return report.Requirement{
		Name: "cap_bpf", Status: report.StatusFail,
		Summary:  "CAP_BPF and CAP_PERFMON (or CAP_SYS_ADMIN) missing",
		Degrades: "no eBPF drop reasons: drops outside the firewall (rp_filter, no socket, no route) are inferred, not observed",
		Fix:      "run poke with sudo, or grant cap_bpf,cap_perfmon with setcap",
	}
}

func checkKernel(s System) report.Requirement {
	major, minor, parsed := kernelVersion(s.Kernel)
	switch {
	case !parsed:
		return report.Requirement{Name: "kernel", Status: report.StatusWarn,
			Summary:  fmt.Sprintf("can't parse kernel release %q", s.Kernel),
			Degrades: "poke assumes kernel drop reasons are available and will say so if attaching fails"}
	case major > 5 || (major == 5 && minor >= 17):
		return ok("kernel", fmt.Sprintf("Linux %s reports why it drops packets (5.17+)", s.Kernel))
	}
	return report.Requirement{
		Name: "kernel", Status: report.StatusWarn,
		Summary:  fmt.Sprintf("Linux %s is older than 5.17", s.Kernel),
		Degrades: "the kernel doesn't report drop reasons, so poke sees that a packet was dropped but not why",
		Fix:      "upgrade to Linux 5.17 or newer for drop reasons",
	}
}

func checkBTF(s System) report.Requirement {
	if s.exists("/sys/kernel/btf/vmlinux") {
		return ok("ebpf_btf", "kernel BTF available at /sys/kernel/btf/vmlinux")
	}
	return report.Requirement{
		Name: "ebpf_btf", Status: report.StatusWarn,
		Summary:  "no kernel BTF at /sys/kernel/btf/vmlinux",
		Degrades: "poke's eBPF programs can't adapt to this kernel's layout, so the eBPF drop watcher is off",
		Fix:      "use a kernel built with CONFIG_DEBUG_INFO_BTF=y (the default on most current distributions)",
	}
}

func checkFirewall(s System) report.Requirement {
	nft := s.NFTables || s.exists("/sys/module/nf_tables")
	legacy := s.read("/proc/net/ip_tables_names") != "" || s.read("/proc/net/ip6_tables_names") != ""
	switch {
	case nft && legacy:
		return report.Requirement{
			Name: "firewall", Status: report.StatusWarn,
			Summary:  "iptables-legacy tables are loaded alongside nftables",
			Degrades: "poke traces nftables rules (including iptables-nft) to the exact rule, but a drop by an iptables-legacy rule is only seen as a netfilter drop, without the rule",
			Fix:      "migrate the legacy rules to nftables (iptables-nft) if you can",
		}
	case nft:
		return ok("firewall", "nftables available; drops can be traced to the rule")
	case legacy:
		return report.Requirement{
			Name: "firewall", Status: report.StatusWarn,
			Summary:  "only iptables-legacy tables are loaded",
			Degrades: "a drop by an iptables-legacy rule is seen as a netfilter drop, without naming the rule",
			Fix:      "use iptables-nft (the default on current distributions) so poke can name the rule",
		}
	}
	return ok("firewall", "no nftables module or iptables-legacy tables found")
}

func checkConntrack(s System) report.Requirement {
	if s.exists("/sys/module/nf_conntrack") || s.exists("/proc/sys/net/netfilter/nf_conntrack_max") {
		return ok("conntrack", "connection tracking loaded; NAT and flow state can be read")
	}
	return ok("conntrack", "connection tracking not loaded; no NAT or stateful rules on this machine")
}

func checkWireGuard(s System) report.Requirement {
	var ifaces []string
	entries, _ := os.ReadDir(s.path("/sys/class/net"))
	for _, e := range entries {
		if strings.Contains(s.read("/sys/class/net/"+e.Name()+"/uevent"), "DEVTYPE=wireguard") {
			ifaces = append(ifaces, e.Name())
		}
	}
	// Userspace implementations (wireguard-go, boringtun) leave a UAPI
	// socket per interface.
	socks, _ := os.ReadDir(s.path("/var/run/wireguard"))
	for _, e := range socks {
		if name, ok := strings.CutSuffix(e.Name(), ".sock"); ok {
			ifaces = append(ifaces, name+" (userspace)")
		}
	}
	switch {
	case len(ifaces) > 0:
		return ok("wireguard", "WireGuard interfaces: "+strings.Join(ifaces, ", "))
	case s.exists("/sys/module/wireguard"):
		return ok("wireguard", "WireGuard module loaded, no interfaces")
	}
	return ok("wireguard", "no WireGuard interfaces")
}

func checkPingGroup(s System) report.Requirement {
	r := s.read("/proc/sys/net/ipv4/ping_group_range")
	fields := strings.Fields(r)
	if len(fields) == 2 {
		lo, err1 := strconv.Atoi(fields[0])
		hi, err2 := strconv.Atoi(fields[1])
		if err1 == nil && err2 == nil && lo <= hi {
			return ok("ping_socket", fmt.Sprintf("unprivileged ICMP echo allowed for groups %d-%d", lo, hi))
		}
	}
	if s.has(capNetRaw) {
		return ok("ping_socket", "unprivileged ICMP echo is off, but CAP_NET_RAW covers it")
	}
	return report.Requirement{
		Name: "ping_socket", Status: report.StatusFail,
		Summary:  "unprivileged ICMP echo is off and CAP_NET_RAW is missing",
		Degrades: "icmp targets can't be checked",
		Fix:      "run with sudo, or allow your group: sudo sysctl net.ipv4.ping_group_range='0 2147483647'",
	}
}

func checkDocker(s System) report.Requirement {
	for _, p := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		if s.exists(p) {
			return ok("docker", "Docker API at "+p+"; containers can be named")
		}
	}
	return ok("docker", "no Docker API socket; containers are identified by process and cgroup only")
}
