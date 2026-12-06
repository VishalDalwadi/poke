package install

import (
	"encoding/binary"
)

// CapNames are the Linux capabilities poke uses: raw sockets for probes and
// capture, netlink administration for firewall tracing and WireGuard, and
// BPF with perfmon for the eBPF drop watcher.
var CapNames = []string{"cap_net_admin", "cap_net_raw", "cap_perfmon", "cap_bpf"}

var capBits = []uint{12, 13, 38, 39}

// capData encodes VFS_CAP_REVISION_2 file capabilities with the effective
// flag set and capBits permitted, as stored in the security.capability
// extended attribute (see linux/capability.h).
func capData() []byte {
	const (
		revision2     = 0x02000000
		flagEffective = 0x000001
	)
	var permitted [2]uint32
	for _, b := range capBits {
		permitted[b/32] |= 1 << (b % 32)
	}
	data := make([]byte, 20)
	binary.LittleEndian.PutUint32(data[0:], revision2|flagEffective)
	binary.LittleEndian.PutUint32(data[4:], permitted[0])
	binary.LittleEndian.PutUint32(data[8:], 0) // inheritable
	binary.LittleEndian.PutUint32(data[12:], permitted[1])
	binary.LittleEndian.PutUint32(data[16:], 0)
	return data
}
