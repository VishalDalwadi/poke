package check

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/VishalDalwadi/poke/internal/marker"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

const testVersion = "test"

var loopback = netip.MustParseAddr("127.0.0.1")

func probe(t *testing.T, input string) *target.Probe {
	t.Helper()
	p, err := target.Parse(input, target.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func runCheck(t *testing.T, input string, env Env) Result {
	t.Helper()
	p := probe(t, input)
	ctx, cancel := context.WithTimeout(context.Background(), p.Timeout)
	defer cancel()
	env.PokeVersion = testVersion
	return Run(ctx, env, p, p.Addr)
}

func expect(t *testing.T, r Result, verdict report.Verdict, status report.Status, causeHas string) {
	t.Helper()
	if r.Verdict != verdict || r.Finding.Status != status {
		t.Errorf("verdict %s status %s, want %s %s (cause %q)", r.Verdict, r.Finding.Status, verdict, status, r.Cause)
	}
	if !strings.Contains(r.Cause, causeHas) {
		t.Errorf("cause %q does not contain %q", r.Cause, causeHas)
	}
	if r.Finding.Stage != report.StageApp {
		t.Errorf("stage %s, want app", r.Finding.Stage)
	}
}

// closedPort returns a TCP or UDP port on loopback with nothing listening.
func closedPort(t *testing.T, network string) string {
	t.Helper()
	var addr string
	if network == "tcp" {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = l.Addr().String()
		l.Close()
	} else {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = c.LocalAddr().String()
		c.Close()
	}
	return addr
}

func TestEveryTemplateHasACheck(t *testing.T) {
	for _, s := range target.Schemes() {
		tmpl, _ := target.Lookup(s)
		if _, ok := For(tmpl); !ok {
			t.Errorf("template %q has no check", s)
		}
	}
}

func TestTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	expect(t, runCheck(t, "tcp://"+l.Addr().String(), Env{}), report.VerdictReachable, report.StatusOK, "accepted")
	expect(t, runCheck(t, "tcp://"+closedPort(t, "tcp"), Env{}), report.VerdictBlocked, report.StatusFail, "refused")
}

func TestUDP(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	marked := make(chan bool, 1)
	go func() {
		buf := make([]byte, 1500)
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		marked <- marker.HasMagic(buf[:n])
		c.WriteTo([]byte("pong"), from)
	}()
	expect(t, runCheck(t, "udp://"+c.LocalAddr().String(), Env{}), report.VerdictReachable, report.StatusOK, "replied")
	if !<-marked {
		t.Error("UDP probe payload does not carry the poke marker")
	}
	expect(t, runCheck(t, "udp://"+closedPort(t, "udp"), Env{}), report.VerdictBlocked, report.StatusFail, "port unreachable")
}

func TestUDPSilence(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p := probe(t, "udp://"+c.LocalAddr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	r := Run(ctx, Env{PokeVersion: testVersion}, p, p.Addr)
	expect(t, r, report.VerdictUnreachableUnknown, report.StatusUnknown, "sent nothing back")
	if r.Finding.Confidence != report.ConfidenceUnknown {
		t.Errorf("confidence %s, want unknown", r.Finding.Confidence)
	}
}

func TestICMP(t *testing.T) {
	if _, _, err := listenICMP(loopback); err != nil {
		t.Skipf("no ICMP socket available: %v", err)
	}
	expect(t, runCheck(t, "127.0.0.1", Env{}), report.VerdictReachable, report.StatusOK, "answered ICMP echo")
}

func sshServer(t *testing.T, lines ...string) (string, chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for _, line := range lines {
			io.WriteString(c, line+"\r\n")
		}
		client, _ := bufio.NewReader(c).ReadString('\n')
		got <- strings.TrimSpace(client)
	}()
	return l.Addr().String(), got
}

func TestSSH(t *testing.T) {
	addr, client := sshServer(t, "hello", "SSH-2.0-OpenSSH_9.9")
	expect(t, runCheck(t, "ssh://"+addr, Env{}), report.VerdictReachable, report.StatusOK, "SSH-2.0-OpenSSH_9.9")
	if got := <-client; got != marker.SSHVersion(testVersion) {
		t.Errorf("client sent %q, want %q", got, marker.SSHVersion(testVersion))
	}

	addr, _ = sshServer(t, "HTTP/1.1 400 Bad Request")
	expect(t, runCheck(t, "ssh://"+addr, Env{}), report.VerdictBlocked, report.StatusFail, "not an SSH server")
}

// dnsServer answers every query with rcode, and reports whether the query
// carried poke's EDNS0 option. If truncate is set, UDP answers have TC set
// and a TCP listener on the same port gives the real answer.
func dnsServer(t *testing.T, rcode dnsmessage.RCode, truncate bool) (string, chan bool) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	marked := make(chan bool, 2)
	answer := func(q []byte, tc bool) []byte {
		var m dnsmessage.Message
		if err := m.Unpack(q); err != nil {
			return nil
		}
		found := false
		for _, a := range m.Additionals {
			if opt, ok := a.Body.(*dnsmessage.OPTResource); ok {
				for _, o := range opt.Options {
					found = found || (o.Code == marker.EDNSOptionCode && string(o.Data) == "poke/"+testVersion)
				}
			}
		}
		marked <- found
		m.Header.Response, m.Header.RCode, m.Header.Truncated = true, rcode, tc
		m.Additionals = nil
		if rcode == dnsmessage.RCodeSuccess && !tc {
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
			}}
		}
		b, _ := m.Pack()
		return b
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(answer(buf[:n], truncate), from)
		}
	}()
	if truncate {
		l, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var lb [2]byte
			io.ReadFull(c, lb[:])
			q := make([]byte, binary.BigEndian.Uint16(lb[:]))
			io.ReadFull(c, q)
			a := answer(q, false)
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
		}()
	}
	return pc.LocalAddr().String(), marked
}

func TestDNS(t *testing.T) {
	addr, marked := dnsServer(t, dnsmessage.RCodeSuccess, false)
	r := runCheck(t, "dns://"+addr+"/example.com?type=A", Env{})
	expect(t, r, report.VerdictReachable, report.StatusOK, "NOERROR")
	if !<-marked {
		t.Error("DNS query does not carry the poke EDNS0 option")
	}
	if r.Finding.Evidence["answers"] != 1 {
		t.Errorf("answers = %v, want 1", r.Finding.Evidence["answers"])
	}

	addr, _ = dnsServer(t, dnsmessage.RCodeNameError, false)
	expect(t, runCheck(t, "dns://"+addr+"/nope.example", Env{}), report.VerdictBlocked, report.StatusFail, "NXDOMAIN")

	addr, _ = dnsServer(t, dnsmessage.RCodeRefused, false)
	expect(t, runCheck(t, "dns://"+addr, Env{}), report.VerdictBlocked, report.StatusFail, "REFUSED")

	addr, _ = dnsServer(t, dnsmessage.RCodeSuccess, true)
	r = runCheck(t, "dns://"+addr+"/example.com", Env{})
	expect(t, r, report.VerdictReachable, report.StatusOK, "NOERROR")
	if r.Finding.Evidence["transport"] != "tcp" {
		t.Errorf("truncated answer not retried over TCP: %v", r.Finding.Evidence)
	}
}

func TestDNSQuestion(t *testing.T) {
	tests := map[string]string{
		"dns://1.1.1.1":                       ". NS",
		"dns://1.1.1.1/example.com":           "example.com. A",
		"dns://1.1.1.1/example.com?type=aaaa": "example.com. AAAA",
	}
	for in, want := range tests {
		name, qtype, err := dnsQuestion(probe(t, in))
		if err != nil {
			t.Fatal(err)
		}
		if got := name.String() + " " + strings.TrimPrefix(qtype.String(), "Type"); got != want {
			t.Errorf("%s: question %q, want %q", in, got, want)
		}
	}
	if _, _, err := dnsQuestion(probe(t, "dns://1.1.1.1/x?type=BOGUS")); err == nil {
		t.Error("bogus type accepted")
	}
}

func TestHTTP(t *testing.T) {
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.UserAgent()
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(204)
		case "/moved":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		default:
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	expect(t, runCheck(t, "http://"+host+"/ok", Env{}), report.VerdictReachable, report.StatusOK, "204")
	if ua != marker.UserAgent(testVersion) {
		t.Errorf("User-Agent %q, want %q", ua, marker.UserAgent(testVersion))
	}
	r := runCheck(t, "http://"+host+"/moved", Env{})
	expect(t, r, report.VerdictBlocked, report.StatusFail, "redirects to /elsewhere")
	expect(t, runCheck(t, "http://"+host+"/broken", Env{}), report.VerdictBlocked, report.StatusFail, "503")
	expect(t, runCheck(t, "http://"+closedPort(t, "tcp"), Env{}), report.VerdictBlocked, report.StatusFail, "refused")
}

func TestHTTPS(t *testing.T) {
	var alpn []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		alpn = hello.SupportedProtos
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	expect(t, runCheck(t, "https://"+host+"/", Env{TLSConfig: &tls.Config{RootCAs: pool}}), report.VerdictReachable, report.StatusOK, "200")
	if len(alpn) == 0 || alpn[len(alpn)-1] != marker.ALPN {
		t.Errorf("ClientHello ALPN %v does not end with %q", alpn, marker.ALPN)
	}
	expect(t, runCheck(t, "https://"+host+"/", Env{}), report.VerdictBlocked, report.StatusFail, "not trusted")

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	expect(t, runCheck(t, "https://"+strings.TrimPrefix(plain.URL, "http://"), Env{}), report.VerdictBlocked, report.StatusFail, "does not speak TLS")
}
