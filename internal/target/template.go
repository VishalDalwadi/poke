package target

import "fmt"

// Transport is the protocol a probe uses on the wire.
type Transport string

const (
	TCP  Transport = "tcp"
	UDP  Transport = "udp"
	ICMP Transport = "icmp"
)

// ParseTransport parses a --proto value.
func ParseTransport(s string) (Transport, error) {
	switch Transport(s) {
	case TCP, UDP, ICMP:
		return Transport(s), nil
	}
	return "", fmt.Errorf("unknown protocol %q: use tcp, udp or icmp", s)
}

// Template holds everything poke needs to know about one kind of check: what
// to send, on which transport and port, and what counts as success. A URI
// scheme maps to exactly one template, and so does a bare --proto.
//
// Templates are an internal concept. Users pick one by scheme
// (https://host) or by protocol (--proto udp host:port), never by name.
//
// Later milestones extend Template with the code that builds the probe,
// marks it as coming from poke, and judges the reply.
type Template struct {
	// Name identifies the template in reports. It equals the URI scheme.
	Name string
	// Transport is the protocol on the wire.
	Transport Transport
	// DefaultPort is used when the target gives no port. Zero means a port
	// must be given (tcp://, udp://) or makes no sense (icmp://).
	DefaultPort uint16
	// Success describes, in words, what counts as success.
	Success string
	// Marker describes, in words, how poke marks its packets for this
	// template, so `poke listen` can tell them apart from other traffic.
	Marker string
	// UsesPath is true when the URI path carries meaning, such as the HTTP
	// path or the DNS name to query. For other templates a path is an error.
	UsesPath bool
}

// NeedsPort reports whether the target must give a port explicitly.
func (t *Template) NeedsPort() bool {
	return t.Transport != ICMP && t.DefaultPort == 0
}

// templates is the registry, keyed by URI scheme.
var templates = map[string]*Template{
	"tcp": {
		Name:      "tcp",
		Transport: TCP,
		Success:   "the SYN is answered with a SYN-ACK",
		Marker:    "fixed prefix in the initial sequence number and a fixed TCP timestamp value",
	},
	"udp": {
		Name:      "udp",
		Transport: UDP,
		Success:   "any UDP reply; silence without an ICMP error is unknown, not failure",
		Marker:    "payload starts with the POKE magic",
	},
	"icmp": {
		Name:      "icmp",
		Transport: ICMP,
		Success:   "an ICMP echo reply",
		Marker:    "payload starts with the POKE magic",
	},
	"dns": {
		Name:        "dns",
		Transport:   UDP,
		DefaultPort: 53,
		Success:     "an answer with rcode NOERROR",
		Marker:      "EDNS0 option from the experimental range",
		UsesPath:    true,
	},
	"http": {
		Name:        "http",
		Transport:   TCP,
		DefaultPort: 80,
		Success:     "a 2xx status; a redirect counts as a failure and is not followed",
		Marker:      "User-Agent: poke/<version>, after a marked SYN",
		UsesPath:    true,
	},
	"https": {
		Name:        "https",
		Transport:   TCP,
		DefaultPort: 443,
		Success:     "a TLS handshake, then a 2xx status; a redirect counts as a failure and is not followed",
		Marker:      "marked TLS ClientHello (session ID prefix and poke/1 ALPN), after a marked SYN",
		UsesPath:    true,
	},
	"ssh": {
		Name:        "ssh",
		Transport:   TCP,
		DefaultPort: 22,
		Success:     "an SSH version banner from the server",
		Marker:      "client version string SSH-2.0-poke_<version>, after a marked SYN",
	},
}

// Lookup returns the template for a URI scheme.
func Lookup(scheme string) (*Template, bool) {
	t, ok := templates[scheme]
	return t, ok
}

// forTransport returns the template used for a host[:port] target.
func forTransport(t Transport) *Template {
	return templates[string(t)]
}

// Schemes returns the supported URI schemes, for help text and errors.
func Schemes() []string {
	return []string{"tcp", "udp", "icmp", "dns", "http", "https", "ssh"}
}
