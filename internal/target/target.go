// Package target turns what the user typed into a Probe: what to reach, over
// which transport and port, and which template judges the result.
package target

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Family is the address family preference when resolving a name.
type Family string

const (
	FamilyAny  Family = "any"
	FamilyIPv4 Family = "ipv4"
	FamilyIPv6 Family = "ipv6"
)

// DefaultTimeout is used when no --timeout is given.
const DefaultTimeout = 5 * time.Second

// Options are the command line settings that shape how a target is parsed.
type Options struct {
	// Proto is the --proto value, empty if not given. It applies only to
	// host[:port] targets.
	Proto string
	// Family is the -4 / -6 preference. The zero value means FamilyAny.
	Family Family
	// Timeout is the overall run timeout. Zero means DefaultTimeout.
	Timeout time.Duration
}

// Probe is a fully parsed target.
type Probe struct {
	// Input is the target exactly as given.
	Input string
	// Template decides how to probe and how to judge the reply.
	Template *Template
	// Host is the name or address, without brackets or port.
	Host string
	// Addr is set when Host is an IP literal.
	Addr netip.Addr
	// Port is the destination port, 0 for ICMP.
	Port uint16
	// Family is the address family preference.
	Family Family
	// Timeout is the overall run timeout.
	Timeout time.Duration
	// Path is the URI path for templates that use it (HTTP path, DNS name).
	Path string
	// Query is the raw URI query for templates that use the path.
	Query string
}

// Transport returns the protocol on the wire.
func (p *Probe) Transport() Transport { return p.Template.Transport }

// NeedsResolve reports whether Host is a name rather than an IP literal.
func (p *Probe) NeedsResolve() bool { return !p.Addr.IsValid() }

// Parse turns a target into a Probe. Accepted forms are an IP or name with
// an optional port (host, host:port, [v6]:port), or a URI whose scheme is a
// known template.
func Parse(input string, opts Options) (*Probe, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, errors.New("no target given")
	}
	if opts.Family == "" {
		opts.Family = FamilyAny
	}
	if opts.Timeout == 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.Timeout < 0 {
		return nil, fmt.Errorf("timeout must be positive, got %s", opts.Timeout)
	}

	var (
		p   *Probe
		err error
	)
	if strings.Contains(input, "://") {
		if opts.Proto != "" {
			return nil, errors.New("--proto can't be combined with a URI: the scheme already sets the protocol")
		}
		p, err = parseURI(input)
	} else {
		p, err = parseHostPort(input, opts.Proto)
	}
	if err != nil {
		return nil, err
	}

	p.Input = input
	p.Family = opts.Family
	p.Timeout = opts.Timeout
	if err := checkFamily(p); err != nil {
		return nil, err
	}
	return p, nil
}

func parseURI(input string) (*Probe, error) {
	u, err := url.Parse(input)
	if err != nil {
		return nil, fmt.Errorf("invalid URI %q: %w", input, err)
	}
	scheme := strings.ToLower(u.Scheme)
	tmpl, ok := Lookup(scheme)
	if !ok {
		return nil, fmt.Errorf("unsupported scheme %q: use one of %s", u.Scheme, strings.Join(Schemes(), ", "))
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s: user information in the URI is not supported", input)
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("%s: expected %s://host", input, scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%s: no host given", input)
	}
	p := &Probe{Template: tmpl}
	if err := setHost(p, host); err != nil {
		return nil, err
	}

	switch portStr := u.Port(); {
	case portStr != "" && tmpl.Transport == ICMP:
		return nil, fmt.Errorf("%s: icmp has no ports", input)
	case portStr != "":
		port, err := parsePort(portStr)
		if err != nil {
			return nil, err
		}
		p.Port = port
	case tmpl.NeedsPort():
		return nil, fmt.Errorf("%s: %s needs a port, e.g. %s://%s:443", input, scheme, scheme, u.Host)
	default:
		p.Port = tmpl.DefaultPort
	}

	if tmpl.UsesPath {
		p.Path = u.EscapedPath()
		p.Query = u.RawQuery
	} else if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, fmt.Errorf("%s: %s takes no path or query", input, scheme)
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("%s: fragments are not supported", input)
	}
	return p, nil
}

func parseHostPort(input, proto string) (*Probe, error) {
	host, portStr, err := splitHostPort(input)
	if err != nil {
		return nil, err
	}

	var transport Transport
	switch {
	case proto != "":
		if transport, err = ParseTransport(proto); err != nil {
			return nil, err
		}
	case portStr != "":
		transport = TCP
	default:
		transport = ICMP
	}

	p := &Probe{Template: forTransport(transport)}
	if err := setHost(p, host); err != nil {
		return nil, err
	}
	switch {
	case transport == ICMP && portStr != "":
		return nil, fmt.Errorf("%s: icmp has no ports; drop the port or pick --proto tcp or udp", input)
	case transport != ICMP && portStr == "":
		return nil, fmt.Errorf("%s: %s needs a port, e.g. %s", input, transport, net.JoinHostPort(host, "443"))
	case portStr != "":
		if p.Port, err = parsePort(portStr); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// splitHostPort splits host[:port]. It accepts a bare IPv6 address, which
// has colons but no port, and a bracketed one with or without a port.
func splitHostPort(s string) (host, port string, err error) {
	if strings.HasPrefix(s, "[") {
		if strings.HasSuffix(s, "]") {
			return s[1 : len(s)-1], "", nil
		}
		host, port, err = net.SplitHostPort(s)
		if err != nil {
			return "", "", fmt.Errorf("invalid target %q: %w", s, err)
		}
		return host, port, nil
	}
	switch strings.Count(s, ":") {
	case 0:
		return s, "", nil
	case 1:
		host, port, err = net.SplitHostPort(s)
		if err != nil {
			return "", "", fmt.Errorf("invalid target %q: %w", s, err)
		}
		return host, port, nil
	default:
		// More than one colon without brackets: only a bare IPv6 address
		// makes sense.
		if _, err := netip.ParseAddr(s); err != nil {
			return "", "", fmt.Errorf("invalid target %q: put IPv6 addresses in brackets to give a port, e.g. [%s]:443", s, s)
		}
		return s, "", nil
	}
}

func setHost(p *Probe, host string) error {
	if addr, err := netip.ParseAddr(host); err == nil {
		p.Addr = addr.Unmap()
		p.Host = p.Addr.String()
		return nil
	}
	if !validHostname(host) {
		return fmt.Errorf("invalid host %q: not an IP address or a valid DNS name", host)
	}
	p.Host = strings.ToLower(strings.TrimSuffix(host, "."))
	return nil
}

// validHostname checks a DNS name loosely: labels of letters, digits,
// hyphens and underscores, 1 to 63 characters, 253 in total. Underscores are
// allowed because they appear in real service names.
func validHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid port %q: use a number from 1 to 65535", s)
	}
	return uint16(n), nil
}

func checkFamily(p *Probe) error {
	if !p.Addr.IsValid() {
		return nil
	}
	switch {
	case p.Family == FamilyIPv4 && !p.Addr.Is4():
		return fmt.Errorf("-4 given but %s is an IPv6 address", p.Host)
	case p.Family == FamilyIPv6 && p.Addr.Is4():
		return fmt.Errorf("-6 given but %s is an IPv4 address", p.Host)
	}
	return nil
}
