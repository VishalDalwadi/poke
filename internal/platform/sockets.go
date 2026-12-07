package platform

import (
	"net/netip"
	"regexp"
	"strings"
)

// Listener is a socket waiting for traffic on a port, and who owns it.
type Listener struct {
	// Addr is the bound address; unspecified means every address.
	Addr  netip.AddrPort
	Proto string
	// PID, Exe and Comm identify the owning process; PID is 0 if poke
	// could not find it (another user's process without root, say).
	PID  int
	Exe  string
	Comm string
	// Workload names what the process runs in when it can be told from
	// its cgroup: "container 3f2a9c1b7e4d", "unit nginx.service", ...
	Workload string
}

// Sockets finds the sockets listening on a port.
type Sockets interface {
	Listeners(proto string, port uint16) ([]Listener, error)
}

var (
	containerID = regexp.MustCompile(`(?:docker|cri-containerd|crio|libpod)[-/]([0-9a-f]{12,64})`)
	unitName    = regexp.MustCompile(`/([^/]+\.(?:service|scope))$`)
)

// WorkloadFromCgroup names the container or systemd unit a process runs in
// from the contents of /proc/<pid>/cgroup, or returns "".
func WorkloadFromCgroup(cgroup string) string {
	for _, line := range strings.Split(strings.TrimSpace(cgroup), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		path := parts[2]
		if m := containerID.FindStringSubmatch(path); m != nil {
			id := m[1]
			if len(id) > 12 {
				id = id[:12]
			}
			if strings.Contains(path, "kubepods") {
				return "kubernetes container " + id
			}
			return "container " + id
		}
		if m := unitName.FindStringSubmatch(path); m != nil && !strings.HasPrefix(m[1], "session-") {
			return "unit " + m[1]
		}
	}
	return ""
}

// Forwarding reports whether an interface forwards packets it receives
// (net.ipv4.conf.<iface>.forwarding or its IPv6 counterpart).
type Forwarding interface {
	Forwarding(linkName string, ipv6 bool) (bool, error)
}
