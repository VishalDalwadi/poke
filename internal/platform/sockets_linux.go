//go:build linux

package platform

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const tcpListen = 10

// Listeners implements Sockets with sock_diag, and finds the owning
// process by the socket's inode in /proc/*/fd.
func (l *Linux) Listeners(proto string, port uint16) ([]Listener, error) {
	var out []Listener
	inodes := map[uint32]int{}
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		var socks []*netlink.Socket
		var err error
		switch proto {
		case "tcp":
			socks, err = l.h.SocketDiagTCP(fam)
		case "udp":
			socks, err = l.h.SocketDiagUDP(fam)
		default:
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, s := range socks {
			if s.ID.SourcePort != port || (proto == "tcp" && s.State != tcpListen) {
				continue
			}
			addr := toAddr(s.ID.Source)
			if !addr.IsValid() {
				addr = netip.IPv4Unspecified()
			}
			inodes[s.INode] = len(out)
			out = append(out, Listener{Proto: proto, Addr: netip.AddrPortFrom(addr, port)})
		}
	}
	if len(out) > 0 {
		l.owners(inodes, out)
	}
	return out, nil
}

// owners fills in the process owning each socket inode.
func (l *Linux) owners(inodes map[uint32]int, out []Listener) {
	proc := l.ProcRoot + "/proc"
	pids, _ := os.ReadDir(proc)
	left := len(inodes)
	for _, p := range pids {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		fds, _ := os.ReadDir(filepath.Join(proc, p.Name(), "fd"))
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(proc, p.Name(), "fd", fd.Name()))
			if err != nil {
				continue
			}
			ino, ok := strings.CutPrefix(link, "socket:[")
			if !ok {
				continue
			}
			n, err := strconv.ParseUint(strings.TrimSuffix(ino, "]"), 10, 32)
			if err != nil {
				continue
			}
			i, ok := inodes[uint32(n)]
			if !ok || out[i].PID != 0 {
				continue
			}
			out[i].PID = pid
			out[i].Exe, _ = os.Readlink(filepath.Join(proc, p.Name(), "exe"))
			comm, _ := os.ReadFile(filepath.Join(proc, p.Name(), "comm"))
			out[i].Comm = strings.TrimSpace(string(comm))
			cg, _ := os.ReadFile(filepath.Join(proc, p.Name(), "cgroup"))
			out[i].Workload = WorkloadFromCgroup(string(cg))
			if left--; left == 0 {
				return
			}
		}
	}
}
