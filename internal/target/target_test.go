package target

import (
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	tests := []struct {
		input     string
		opts      Options
		template  string
		transport Transport
		host      string
		port      uint16
		resolve   bool
		path      string
	}{
		{input: "10.0.0.5", template: "icmp", transport: ICMP, host: "10.0.0.5"},
		{input: "db.internal", template: "icmp", transport: ICMP, host: "db.internal", resolve: true},
		{input: "DB.Internal.", template: "icmp", transport: ICMP, host: "db.internal", resolve: true},
		{input: "db.internal:5432", template: "tcp", transport: TCP, host: "db.internal", port: 5432, resolve: true},
		{input: "db.internal:53", opts: Options{Proto: "udp"}, template: "udp", transport: UDP, host: "db.internal", port: 53, resolve: true},
		{input: "fd00::5", template: "icmp", transport: ICMP, host: "fd00::5"},
		{input: "[fd00::5]", template: "icmp", transport: ICMP, host: "fd00::5"},
		{input: "[fd00::5]:53", opts: Options{Proto: "udp"}, template: "udp", transport: UDP, host: "fd00::5", port: 53},
		{input: "::ffff:10.0.0.1", template: "icmp", transport: ICMP, host: "10.0.0.1"},
		{input: "tcp://db:5432", template: "tcp", transport: TCP, host: "db", port: 5432, resolve: true},
		{input: "udp://vpn.example.com:51820", template: "udp", transport: UDP, host: "vpn.example.com", port: 51820, resolve: true},
		{input: "icmp://10.0.0.1", template: "icmp", transport: ICMP, host: "10.0.0.1"},
		{input: "dns://1.1.1.1", template: "dns", transport: UDP, host: "1.1.1.1", port: 53},
		{input: "dns://1.1.1.1:5353/example.com", template: "dns", transport: UDP, host: "1.1.1.1", port: 5353, path: "/example.com"},
		{input: "http://web", template: "http", transport: TCP, host: "web", port: 80, resolve: true},
		{input: "HTTPS://api.internal/health", template: "https", transport: TCP, host: "api.internal", port: 443, resolve: true, path: "/health"},
		{input: "https://[fd00::1]:8443/", template: "https", transport: TCP, host: "fd00::1", port: 8443, path: "/"},
		{input: "ssh://bastion", template: "ssh", transport: TCP, host: "bastion", port: 22, resolve: true},
		{input: "ssh://bastion:2222/", template: "ssh", transport: TCP, host: "bastion", port: 2222, resolve: true},
		{input: "_sip._udp.example.com", template: "icmp", transport: ICMP, host: "_sip._udp.example.com", resolve: true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			p, err := Parse(tt.input, tt.opts)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if p.Template.Name != tt.template {
				t.Errorf("template = %q, want %q", p.Template.Name, tt.template)
			}
			if p.Transport() != tt.transport {
				t.Errorf("transport = %q, want %q", p.Transport(), tt.transport)
			}
			if p.Host != tt.host {
				t.Errorf("host = %q, want %q", p.Host, tt.host)
			}
			if p.Port != tt.port {
				t.Errorf("port = %d, want %d", p.Port, tt.port)
			}
			if p.NeedsResolve() != tt.resolve {
				t.Errorf("NeedsResolve = %v, want %v", p.NeedsResolve(), tt.resolve)
			}
			if p.Path != tt.path {
				t.Errorf("path = %q, want %q", p.Path, tt.path)
			}
			if p.Timeout != DefaultTimeout {
				t.Errorf("timeout = %s, want default %s", p.Timeout, DefaultTimeout)
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		input string
		opts  Options
		want  string
	}{
		{input: "", want: "no target"},
		{input: "db:5432", opts: Options{Proto: "icmp"}, want: "icmp has no ports"},
		{input: "db", opts: Options{Proto: "tcp"}, want: "needs a port"},
		{input: "db", opts: Options{Proto: "sctp"}, want: "unknown protocol"},
		{input: "db:0", want: "invalid port"},
		{input: "db:65536", want: "invalid port"},
		{input: "db:http", want: "invalid port"},
		{input: "fd00::5::1", want: "brackets"},
		{input: "bad host", want: "invalid host"},
		{input: "-bad.example", want: "invalid host"},
		{input: "ftp://host", want: "unsupported scheme"},
		{input: "tcp://host", want: "needs a port"},
		{input: "udp://host", want: "needs a port"},
		{input: "icmp://host:1", want: "icmp has no ports"},
		{input: "ssh://host/path", want: "no path"},
		{input: "tcp://host:1?x=1", want: "no path"},
		{input: "https://user@host", want: "user information"},
		{input: "https://", want: "no host"},
		{input: "https://host#frag", want: "fragments"},
		{input: "https://host", opts: Options{Proto: "tcp"}, want: "--proto can't be combined"},
		{input: "[::1]:80", opts: Options{Family: FamilyIPv4}, want: "-4 given"},
		{input: "10.0.0.1", opts: Options{Family: FamilyIPv6}, want: "-6 given"},
		{input: "db", opts: Options{Timeout: -time.Second}, want: "timeout must be positive"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			_, err := Parse(tt.input, tt.opts)
			if err == nil {
				t.Fatalf("Parse(%q) succeeded, want error containing %q", tt.input, tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParseOptions(t *testing.T) {
	p, err := Parse("db.internal", Options{Family: FamilyIPv6, Timeout: 250 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if p.Family != FamilyIPv6 || p.Timeout != 250*time.Millisecond {
		t.Errorf("family %q timeout %s, want ipv6 250ms", p.Family, p.Timeout)
	}
}

func TestListenCommand(t *testing.T) {
	tests := map[string]string{
		"db:5432":         "poke listen --proto tcp --port 5432",
		"https://api":     "poke listen --proto tcp --port 443",
		"dns://1.1.1.1":   "poke listen --proto udp --port 53",
		"10.0.0.1":        "poke listen --proto icmp",
		"udp://vpn:51820": "poke listen --proto udp --port 51820",
	}
	for in, want := range tests {
		p, err := Parse(in, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := p.ListenCommand(); got != want {
			t.Errorf("%s: ListenCommand = %q, want %q", in, got, want)
		}
	}
}

func TestEverySchemeHasATemplate(t *testing.T) {
	for _, s := range Schemes() {
		tmpl, ok := Lookup(s)
		if !ok {
			t.Errorf("scheme %q has no template", s)
			continue
		}
		if tmpl.Name != s || tmpl.Success == "" || tmpl.Marker == "" {
			t.Errorf("template %q is incomplete: %+v", s, tmpl)
		}
	}
	if len(Schemes()) != len(templates) {
		t.Errorf("Schemes() lists %d schemes, registry has %d", len(Schemes()), len(templates))
	}
}
