//go:build linux

package platform

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	mnl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

var stpStates = map[uint8]string{0: "disabled", 1: "listening", 2: "learning", 3: "forwarding", 4: "blocking"}

// BridgePorts implements Virtual. The STP state of each port comes from an
// AF_BRIDGE link dump (IFLA_PROTINFO), which vishvananda/netlink doesn't
// expose.
func (l *Linux) BridgePorts(bridgeIndex int) ([]BridgePort, error) {
	cfg := &mnl.Config{}
	if l.NSFD >= 0 {
		cfg.NetNS = l.NSFD
	}
	c, err := mnl.Dial(unix.NETLINK_ROUTE, cfg)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	ifi := make([]byte, unix.SizeofIfInfomsg)
	ifi[0] = unix.AF_BRIDGE
	msgs, err := c.Execute(mnl.Message{
		Header: mnl.Header{Type: unix.RTM_GETLINK, Flags: mnl.Request | mnl.Dump},
		Data:   ifi,
	})
	if err != nil {
		return nil, fmt.Errorf("list bridge ports: %w", err)
	}
	var ports []BridgePort
	for _, m := range msgs {
		if len(m.Data) < unix.SizeofIfInfomsg {
			continue
		}
		index := int(int32(binary.NativeEndian.Uint32(m.Data[4:8])))
		ad, err := mnl.NewAttributeDecoder(m.Data[unix.SizeofIfInfomsg:])
		if err != nil {
			continue
		}
		master := 0
		port := BridgePort{State: "unknown"}
		for ad.Next() {
			switch ad.Type() {
			case unix.IFLA_MASTER:
				master = int(ad.Uint32())
			case unix.IFLA_PROTINFO:
				ad.Nested(func(nad *mnl.AttributeDecoder) error {
					for nad.Next() {
						switch nad.Type() {
						case nl.IFLA_BRPORT_STATE:
							if s, ok := stpStates[nad.Uint8()]; ok {
								port.State = s
							}
						case nl.IFLA_BRPORT_ISOLATED:
							port.Isolated = nad.Uint8() != 0
						}
					}
					return nil
				})
			}
		}
		if master != bridgeIndex {
			continue
		}
		if port.Link, err = l.LinkByIndex(index); err != nil {
			continue
		}
		ports = append(ports, port)
	}
	return ports, nil
}

// BridgePortFor implements Virtual with the bridge's forwarding database.
func (l *Linux) BridgePortFor(bridgeIndex int, mac string) (BridgePort, bool, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return BridgePort{}, false, err
	}
	fdb, err := l.h.NeighList(0, unix.AF_BRIDGE)
	if err != nil {
		return BridgePort{}, false, fmt.Errorf("read the bridge forwarding database: %w", err)
	}
	ports, err := l.BridgePorts(bridgeIndex)
	if err != nil {
		return BridgePort{}, false, err
	}
	for _, e := range fdb {
		if e.HardwareAddr.String() != hw.String() {
			continue
		}
		for _, p := range ports {
			if p.Link.Index == e.LinkIndex {
				return p, true, nil
			}
		}
	}
	return BridgePort{}, false, nil
}

// BridgeNetfilter implements Virtual.
func (l *Linux) BridgeNetfilter() BridgeNF {
	read := func(name string) (bool, bool) {
		b, err := os.ReadFile(l.ProcRoot + "/proc/sys/net/bridge/" + name)
		if err != nil {
			return false, false
		}
		return strings.TrimSpace(string(b)) == "1", true
	}
	var nf BridgeNF
	nf.IPTables, nf.Loaded = read("bridge-nf-call-iptables")
	nf.IP6Tables, _ = read("bridge-nf-call-ip6tables")
	return nf
}

// namespace is another network namespace on this machine.
type namespace struct {
	inode uint64
	name  string
	fd    int
	pids  []int
}

// selfInode is the inode of the namespace l works in.
func (l *Linux) selfInode() uint64 {
	return uint64(l.netnsInode())
}

// namespaces finds the network namespaces on this machine other than l's:
// those of processes, named ones (ip netns, Docker) and ones this process
// holds open. Close the fds when done.
func (l *Linux) namespaces() []*namespace {
	byInode := map[uint64]*namespace{}
	self := l.selfInode()
	open := func(path, name string, pid int) {
		var st unix.Stat_t
		if unix.Stat(path, &st) != nil || st.Ino == self {
			return
		}
		ns := byInode[st.Ino]
		if ns == nil {
			fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				return
			}
			ns = &namespace{inode: st.Ino, fd: fd}
			byInode[st.Ino] = ns
		}
		if name != "" && ns.name == "" {
			ns.name = name
		}
		if pid != 0 {
			ns.pids = append(ns.pids, pid)
		}
	}
	proc := l.ProcRoot + "/proc"
	entries, _ := os.ReadDir(proc)
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		open(filepath.Join(proc, e.Name(), "ns", "net"), "", pid)
	}
	for _, dir := range []string{"/run/netns", "/var/run/docker/netns"} {
		files, _ := os.ReadDir(l.ProcRoot + dir)
		for _, f := range files {
			open(filepath.Join(l.ProcRoot+dir, f.Name()), f.Name(), 0)
		}
	}
	// Namespaces held open by this process (tests, mostly).
	fds, _ := os.ReadDir(proc + "/self/fd")
	for _, f := range fds {
		p := filepath.Join(proc, "self", "fd", f.Name())
		if t, err := os.Readlink(p); err == nil && strings.HasPrefix(t, "net:[") {
			open(p, "", 0)
		}
	}
	out := make([]*namespace, 0, len(byInode))
	for _, ns := range byInode {
		sort.Ints(ns.pids)
		out = append(out, ns)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].inode < out[j].inode })
	return out
}

func closeNamespaces(nss []*namespace) {
	for _, ns := range nss {
		unix.Close(ns.fd)
	}
}

func (ns *namespace) describe() string {
	switch {
	case ns.name != "":
		return "netns " + ns.name
	case len(ns.pids) > 0:
		return fmt.Sprintf("netns of pid %d", ns.pids[0])
	}
	return fmt.Sprintf("netns [%d]", ns.inode)
}

func (l *Linux) processes(pids []int) []Process {
	var out []Process
	proc := l.ProcRoot + "/proc"
	for _, pid := range pids {
		if len(out) == 3 {
			break
		}
		p := Process{PID: pid}
		dir := filepath.Join(proc, strconv.Itoa(pid))
		p.Exe, _ = os.Readlink(filepath.Join(dir, "exe"))
		comm, _ := os.ReadFile(filepath.Join(dir, "comm"))
		p.Comm = strings.TrimSpace(string(comm))
		cg, _ := os.ReadFile(filepath.Join(dir, "cgroup"))
		p.Workload = WorkloadFromCgroup(string(cg))
		out = append(out, p)
	}
	return out
}

func addrsOf(h *netlink.Handle, link netlink.Link) []netip.Prefix {
	as, err := h.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range as {
		if p := toPrefix(a.IPNet); p.IsValid() && !p.Addr().IsLinkLocalUnicast() {
			out = append(out, p)
		}
	}
	return out
}

func convertLink(nl netlink.Link) Link {
	a := nl.Attrs()
	link := Link{
		Index: a.Index, Name: a.Name, Kind: nl.Type(),
		AdminUp: a.Flags&net.FlagUp != 0,
		Carrier: a.RawFlags&unix.IFF_LOWER_UP != 0,
		State:   LinkState(strings.ToLower(a.OperState.String())),
		MTU:     a.MTU,
	}
	return link
}

// VethPeer implements Virtual.
func (l *Linux) VethPeer(linkIndex int) (Peer, error) {
	nl, err := l.h.LinkByIndex(linkIndex)
	if err != nil {
		return Peer{}, err
	}
	if nl.Type() != "veth" {
		return Peer{}, fmt.Errorf("%s is not a veth", nl.Attrs().Name)
	}
	peerIndex := nl.Attrs().ParentIndex
	if peerIndex == 0 {
		if idx, err := netlink.VethPeerIndex(&netlink.Veth{LinkAttrs: *nl.Attrs()}); err == nil {
			peerIndex = idx
		}
	}
	if nl.Attrs().NetNsID < 0 {
		pl, err := l.h.LinkByIndex(peerIndex)
		if err != nil {
			return Peer{}, err
		}
		return Peer{Link: convertLink(pl), Addrs: addrsOf(l.h, pl), SameNamespace: true}, nil
	}
	nss := l.namespaces()
	defer closeNamespaces(nss)
	for _, ns := range nss {
		id, err := l.h.GetNetNsIdByFd(ns.fd)
		if err != nil || id != nl.Attrs().NetNsID {
			continue
		}
		h, err := netlink.NewHandleAt(netns.NsHandle(ns.fd))
		if err != nil {
			return Peer{}, err
		}
		defer h.Close()
		pl, err := h.LinkByIndex(peerIndex)
		if err != nil {
			return Peer{}, err
		}
		return Peer{Link: convertLink(pl), Addrs: addrsOf(h, pl), Namespace: ns.describe(), Procs: l.processes(ns.pids)}, nil
	}
	return Peer{Namespace: fmt.Sprintf("netns id %d (not found)", nl.Attrs().NetNsID)}, nil
}

// LinkChildren implements Virtual.
func (l *Linux) LinkChildren(parentIndex int) ([]Peer, error) {
	var out []Peer
	child := func(nl netlink.Link) (string, bool) {
		switch v := nl.(type) {
		case *netlink.Macvlan:
			return "macvlan " + macvlanMode(v.Mode), true
		case *netlink.Macvtap:
			return "macvtap " + macvlanMode(v.Mode), true
		case *netlink.IPVlan:
			return fmt.Sprintf("ipvlan l%d", int(v.Mode)+2), true
		}
		return "", false
	}
	links, err := l.h.LinkList()
	if err != nil {
		return nil, err
	}
	for _, nl := range links {
		if mode, ok := child(nl); ok && nl.Attrs().ParentIndex == parentIndex && nl.Attrs().NetNsID < 0 {
			out = append(out, Peer{Link: convertLink(nl), Addrs: addrsOf(l.h, nl), SameNamespace: true, Mode: mode})
		}
	}
	nss := l.namespaces()
	defer closeNamespaces(nss)
	self, err := l.selfFD()
	if err != nil {
		return out, nil
	}
	defer unix.Close(self)
	for _, ns := range nss {
		h, err := netlink.NewHandleAt(netns.NsHandle(ns.fd))
		if err != nil {
			continue
		}
		ourID, err := h.GetNetNsIdByFd(self)
		if err != nil || ourID < 0 {
			h.Close()
			continue
		}
		links, _ := h.LinkList()
		for _, nl := range links {
			if mode, ok := child(nl); ok && nl.Attrs().ParentIndex == parentIndex && nl.Attrs().NetNsID == ourID {
				out = append(out, Peer{Link: convertLink(nl), Addrs: addrsOf(h, nl), Namespace: ns.describe(), Procs: l.processes(ns.pids), Mode: mode})
			}
		}
		h.Close()
	}
	return out, nil
}

func (l *Linux) selfFD() (int, error) {
	if l.NSFD >= 0 {
		return unix.Dup(l.NSFD)
	}
	return unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
}

func macvlanMode(m netlink.MacvlanMode) string {
	switch m {
	case netlink.MACVLAN_MODE_PRIVATE:
		return "private"
	case netlink.MACVLAN_MODE_VEPA:
		return "vepa"
	case netlink.MACVLAN_MODE_BRIDGE:
		return "bridge"
	case netlink.MACVLAN_MODE_PASSTHRU:
		return "passthru"
	case netlink.MACVLAN_MODE_SOURCE:
		return "source"
	}
	return "default"
}
