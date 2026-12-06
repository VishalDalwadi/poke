package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/VishalDalwadi/poke/internal/marker"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

// checkHTTP handles http and https. It connects to the resolved address but
// sends the original host name in the Host header and TLS SNI, as a browser
// would. Redirects are reported as failures and never followed.
func checkHTTP(ctx context.Context, env Env, p *target.Probe, addr netip.Addr) Result {
	tcpWhat := "tcp " + endpoint(addr, p.Port)
	reqURL := (&url.URL{
		Scheme:   p.Template.Name,
		Host:     hostPort(p),
		RawPath:  p.Path,
		RawQuery: p.Query,
	})
	if path, err := url.PathUnescape(p.Path); err == nil {
		reqURL.Path = path
	}
	if reqURL.Path == "" {
		reqURL.Path = "/"
	}
	evidence := map[string]any{"url": reqURL.String(), "connect_to": endpoint(addr, p.Port)}

	var tlsConf *tls.Config
	if env.TLSConfig != nil {
		tlsConf = env.TLSConfig.Clone()
	} else {
		tlsConf = &tls.Config{}
	}
	if p.NeedsResolve() {
		tlsConf.ServerName = p.Host
	}
	// Offer poke's ALPN after the real protocol so the ClientHello carries
	// the marker; a server only ever picks a protocol it supports.
	tlsConf.NextProtos = []string{"http/1.1", marker.ALPN}

	var dialErr error
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			c, err := dialTCP(ctx, addr, p.Port)
			dialErr = err
			return c, err
		},
		TLSClientConfig:   tlsConf,
		ForceAttemptHTTP2: false,
		DisableKeepAlives: true,
		Proxy:             nil,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return Result{Finding: errFinding(err), Verdict: report.VerdictError, Cause: err.Error()}
	}
	req.Header.Set("User-Agent", marker.UserAgent(env.PokeVersion))

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if dialErr != nil {
			return netFailure(dialErr, tcpWhat, remaining(ctx, start), evidence)
		}
		return httpFailure(err, p, evidence, remaining(ctx, start))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	took := time.Since(start)

	evidence["status"] = resp.StatusCode
	evidence["elapsed_ms"] = millis(took)
	if resp.TLS != nil {
		evidence["tls_version"] = tls.VersionName(resp.TLS.Version)
		if len(resp.TLS.PeerCertificates) > 0 {
			evidence["certificate_subject"] = resp.TLS.PeerCertificates[0].Subject.String()
		}
	}
	if server := resp.Header.Get("Server"); server != "" {
		evidence["server"] = server
	}
	status := resp.Status
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return ok(fmt.Sprintf("%s answered %s (%s)", reqURL, status, took.Round(time.Millisecond)), evidence)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		loc := resp.Header.Get("Location")
		evidence["location"] = loc
		return fail(fmt.Sprintf("%s answered %s, redirecting to %s", reqURL, status, loc),
			fmt.Sprintf("%s is reachable but redirects to %s (poke does not follow redirects; probe that URL instead)", reqURL, loc), evidence)
	default:
		return fail(fmt.Sprintf("%s answered %s", reqURL, status),
			fmt.Sprintf("%s is reachable, but the server answered %s", reqURL, status), evidence)
	}
}

func hostPort(p *target.Probe) string {
	return net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port)))
}

func httpFailure(err error, p *target.Probe, evidence map[string]any, timeout time.Duration) Result {
	evidence["error"] = err.Error()
	var (
		certErr    *tls.CertificateVerificationError
		hostErr    x509.HostnameError
		unknownCA  x509.UnknownAuthorityError
		invalidErr x509.CertificateInvalidError
		alert      tls.AlertError
		recordErr  tls.RecordHeaderError
	)
	what := p.Template.Name + " " + hostPort(p)
	switch {
	case errors.As(err, &hostErr):
		return fail(fmt.Sprintf("the TLS certificate is not valid for %s", hostErr.Host),
			fmt.Sprintf("%s is reachable, but its certificate is not valid for %s", what, hostErr.Host), evidence)
	case errors.As(err, &unknownCA):
		return fail("the TLS certificate is signed by an authority this machine does not trust",
			fmt.Sprintf("%s is reachable, but its certificate is not trusted here (unknown authority)", what), evidence)
	case errors.As(err, &invalidErr):
		return fail("the TLS certificate is invalid: "+invalidErr.Error(),
			fmt.Sprintf("%s is reachable, but its certificate is invalid: %v", what, invalidErr), evidence)
	case errors.As(err, &certErr):
		return fail("the TLS certificate failed verification",
			fmt.Sprintf("%s is reachable, but its certificate failed verification: %v", what, certErr.Err), evidence)
	case errors.As(err, &alert):
		return fail("the server aborted the TLS handshake: "+alert.Error(),
			fmt.Sprintf("%s accepted the TCP connection but aborted the TLS handshake (%v)", what, alert), evidence)
	case errors.As(err, &recordErr), strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"):
		return fail("the server did not answer with TLS",
			fmt.Sprintf("%s accepted the TCP connection but does not speak TLS on that port", what), evidence)
	}
	r := netFailure(err, what, timeout, evidence)
	if isTimeout(err) {
		r.Cause = fmt.Sprintf("%s accepted the TCP connection, but the request did not complete in time", what)
	}
	return r
}
