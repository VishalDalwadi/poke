//go:build linux

package platform

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
)

func ipv4(proto byte, l4 []byte) []byte {
	b := make([]byte, 20)
	b[0], b[9] = 0x45, proto
	return append(b, l4...)
}

func ipv6(proto byte, l4 []byte) []byte {
	b := make([]byte, 40)
	b[0], b[6] = 0x60, proto
	return append(b, l4...)
}

func ports(sport, dport uint16, rest ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, sport)
	b = binary.BigEndian.AppendUint16(b, dport)
	return append(b, rest...)
}

func TestCaptureFilter(t *testing.T) {
	for _, c := range []struct {
		proto string
		pkt   []byte
		want  bool
	}{
		{"tcp", ipv4(6, ports(40000, 443, 0, 0, 0, 0)), true},
		{"tcp", ipv4(6, ports(443, 40000, 0, 0, 0, 0)), true},
		{"tcp", ipv4(6, ports(40000, 8443, 0x50, 0x4B, 0, 1)), true}, // marked SYN after DNAT
		{"tcp", ipv4(6, ports(40000, 80, 0, 0, 0, 0)), false},
		{"tcp", ipv6(6, ports(40000, 443, 0, 0, 0, 0)), true},
		{"tcp", ipv6(6, ports(40000, 80, 0, 0, 0, 0)), false},
		{"tcp", ipv4(17, ports(40000, 443, 0, 0, 0, 0)), false},
		{"tcp", ipv4(1, []byte{11, 0, 0, 0, 0, 0, 0, 0}), true},
		{"udp", ipv4(17, ports(40000, 53, 0, 0, 0, 0)), true},
		{"udp", ipv4(17, ports(40000, 5353, 0, 0, 0, 0, 'P', 'O', 'K', 'E')), true},
		{"udp", ipv4(17, ports(40000, 5353, 0, 0, 0, 0, 'X', 'O', 'K', 'E')), false},
		{"icmp", ipv6(58, []byte{128, 0, 0, 0}), true},
		{"icmp", ipv4(6, ports(1, 2)), false},
	} {
		prog, err := captureFilter(CaptureFilter{Proto: c.proto, Port: map[string]uint16{"tcp": 443, "udp": 53}[c.proto]})
		if err != nil {
			t.Fatal(err)
		}
		vm, err := bpf.NewVM(prog)
		if err != nil {
			t.Fatal(err)
		}
		n, err := vm.Run(c.pkt)
		if err != nil {
			t.Fatal(err)
		}
		if (n > 0) != c.want {
			t.Errorf("%s % x: got %d, want accept=%v", c.proto, c.pkt, n, c.want)
		}
	}
}
