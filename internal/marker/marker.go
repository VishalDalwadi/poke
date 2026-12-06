// Package marker defines how poke marks its packets, so `poke listen` on a
// forwarding or destination machine can tell them apart from other traffic.
// The marker is fixed and versioned, the network equivalent of a
// User-Agent: it identifies poke, not a particular run.
//
// Every encoding here goes in a field that is cleartext on the wire,
// survives NAT, and does not change how the target treats the packet.
package marker

import "fmt"

// Version is the marker format version. It changes only when the encodings
// below change.
const Version = 1

// Magic starts the payload of UDP datagrams and ICMP echo requests.
var Magic = []byte{'P', 'O', 'K', 'E', Version}

// Payload returns a probe payload: the magic followed by a short readable
// tag, so the packet is self-describing in a capture.
func Payload(pokeVersion string) []byte {
	return append(append([]byte{}, Magic...), []byte(" poke/"+pokeVersion)...)
}

// HasMagic reports whether b starts with the poke magic.
func HasMagic(b []byte) bool {
	if len(b) < len(Magic) {
		return false
	}
	for i := range Magic {
		if b[i] != Magic[i] {
			return false
		}
	}
	return true
}

// UserAgent is the HTTP User-Agent header value.
func UserAgent(pokeVersion string) string {
	return "poke/" + pokeVersion
}

// SSHVersion is the SSH client identification string, without CRLF. RFC
// 4253 allows printable US-ASCII without spaces or '-' in the software
// version, so '-' and spaces in pokeVersion are replaced.
func SSHVersion(pokeVersion string) string {
	v := []byte(pokeVersion)
	for i, c := range v {
		if c == '-' || c == ' ' || c < 0x21 || c > 0x7e {
			v[i] = '_'
		}
	}
	return fmt.Sprintf("SSH-2.0-poke_%s", v)
}

// ALPN is the protocol name added to the TLS ClientHello's ALPN list.
const ALPN = "poke/1"

// EDNSOptionCode is the EDNS0 option code carried by DNS queries. It is in
// the range RFC 6891 reserves for local and experimental use (65001-65534).
const EDNSOptionCode = 65428

// EDNSOptionData is the payload of the EDNS0 option.
func EDNSOptionData(pokeVersion string) []byte {
	return []byte("poke/" + pokeVersion)
}

// TCP SYNs that poke builds itself (the path probe) carry two marks that
// survive NAT and middleboxes that leave options alone: the high 16 bits of
// the initial sequence number are SYNSeqPrefix, and the TCP timestamp
// option's TSval is SYNTSval. The low 16 bits of the sequence number are
// free for the sender's own use.
const (
	SYNSeqPrefix uint16 = 0x504B     // "PK"
	SYNTSval     uint32 = 0x504F4B45 // "POKE"
)

// SYNSeq returns a marked initial sequence number carrying low.
func SYNSeq(low uint16) uint32 { return uint32(SYNSeqPrefix)<<16 | uint32(low) }

// IsMarkedSYN reports whether a SYN's sequence number and timestamp carry
// the poke marks. tsval is 0 if the SYN had no timestamp option; then the
// sequence number alone decides, which is weaker.
func IsMarkedSYN(seq, tsval uint32) bool {
	if uint16(seq>>16) != SYNSeqPrefix {
		return false
	}
	return tsval == 0 || tsval == SYNTSval
}
