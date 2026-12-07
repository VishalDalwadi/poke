package check

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/VishalDalwadi/poke/internal/marker"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

var dnsTypes = map[string]dnsmessage.Type{
	"A": dnsmessage.TypeA, "AAAA": dnsmessage.TypeAAAA, "NS": dnsmessage.TypeNS,
	"MX": dnsmessage.TypeMX, "TXT": dnsmessage.TypeTXT, "SOA": dnsmessage.TypeSOA,
	"CNAME": dnsmessage.TypeCNAME, "PTR": dnsmessage.TypePTR, "SRV": dnsmessage.TypeSRV,
}

// dnsQuestion works out what to ask from the URI: dns://server/name?type=AAAA.
// With no name it asks for the root's NS records, which any recursive
// resolver can answer.
func dnsQuestion(p *target.Probe) (dnsmessage.Name, dnsmessage.Type, error) {
	name := strings.Trim(p.Path, "/")
	if unescaped, err := url.PathUnescape(name); err == nil {
		name = unescaped
	}
	qtype := dnsmessage.TypeA
	if name == "" {
		qtype = dnsmessage.TypeNS
	}
	if p.Query != "" {
		q, err := url.ParseQuery(p.Query)
		if err != nil {
			return dnsmessage.Name{}, 0, fmt.Errorf("invalid query %q: %w", p.Query, err)
		}
		if t := q.Get("type"); t != "" {
			var ok bool
			if qtype, ok = dnsTypes[strings.ToUpper(t)]; !ok {
				return dnsmessage.Name{}, 0, fmt.Errorf("unsupported DNS type %q", t)
			}
		}
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	n, err := dnsmessage.NewName(name)
	return n, qtype, err
}

// PathPayload returns the UDP payload the path probe should send for p, as
// a function of the probe ID, so the destination answers the probe like
// real traffic. It returns nil when the default marker payload will do.
// For DNS it is a real query whose DNS ID is the probe ID.
func PathPayload(p *target.Probe, pokeVersion string) func(id uint16) []byte {
	if p.Template.Name != "dns" {
		return nil
	}
	name, qtype, err := dnsQuestion(p)
	if err != nil {
		return nil
	}
	return func(id uint16) []byte {
		msg, err := buildDNSQueryID(name, qtype, id, pokeVersion)
		if err != nil {
			return nil
		}
		return msg
	}
}

func buildDNSQuery(name dnsmessage.Name, qtype dnsmessage.Type, pokeVersion string) (uint16, []byte, error) {
	id := uint16(rand.N(1 << 16))
	msg, err := buildDNSQueryID(name, qtype, id, pokeVersion)
	return id, msg, err
}

func buildDNSQueryID(name dnsmessage.Name, qtype dnsmessage.Type, id uint16, pokeVersion string) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	err := b.OPTResource(opt, dnsmessage.OPTResource{Options: []dnsmessage.Option{
		{Code: marker.EDNSOptionCode, Data: marker.EDNSOptionData(pokeVersion)},
	}})
	if err != nil {
		return nil, err
	}
	return b.Finish()
}

func checkDNS(ctx context.Context, env Env, p *target.Probe, addr netip.Addr) Result {
	name, qtype, err := dnsQuestion(p)
	if err != nil {
		return Result{Finding: errFinding(err), Verdict: report.VerdictError, Cause: err.Error()}
	}
	id, query, err := buildDNSQuery(name, qtype, env.PokeVersion)
	if err != nil {
		return Result{Finding: errFinding(err), Verdict: report.VerdictError, Cause: err.Error()}
	}

	server := endpoint(addr, p.Port)
	question := fmt.Sprintf("%s %s", name, strings.TrimPrefix(qtype.String(), "Type"))
	evidence := map[string]any{"server": server, "question": question, "transport": "udp"}
	start := time.Now()

	raw, _, err := udpExchange(ctx, addr, p.Port, query)
	if err != nil {
		r := netFailure(err, "dns "+server, remaining(ctx, start), evidence)
		if isTimeout(err) {
			r.Cause = fmt.Sprintf("the DNS server %s did not answer: it is down, not serving DNS on that address, or the traffic was dropped on the way", server)
		}
		return r
	}
	resp, err := parseDNSResponse(raw, id)
	if err == nil && resp.Header.Truncated {
		evidence["transport"] = "tcp"
		evidence["truncated_over_udp"] = true
		raw, err = dnsOverTCP(ctx, addr, p.Port, query)
		if err != nil {
			return netFailure(err, "dns over tcp "+server, remaining(ctx, start), evidence)
		}
		resp, err = parseDNSResponse(raw, id)
	}
	if err != nil {
		return fail(fmt.Sprintf("%s answered with something that is not a valid DNS response", server),
			fmt.Sprintf("something answered on %s, but not with a valid DNS response (%v)", server, err), evidence)
	}

	took := time.Since(start)
	rcode := rcodeName(resp.Header.RCode)
	evidence["rcode"] = rcode
	evidence["answers"] = len(resp.Answers)
	evidence["rtt_ms"] = millis(took)
	evidence["authoritative"] = resp.Header.Authoritative
	evidence["recursion_available"] = resp.Header.RecursionAvailable
	if resp.Header.RCode == dnsmessage.RCodeSuccess {
		return ok(fmt.Sprintf("%s answered %s with NOERROR, %d answers (%s)", server, question, len(resp.Answers), took.Round(time.Microsecond)), evidence)
	}
	cause := fmt.Sprintf("the DNS server %s is reachable, but answered %s for %s", server, rcode, question)
	switch resp.Header.RCode {
	case dnsmessage.RCodeRefused:
		cause += ": it refuses to answer this client, often because recursion is limited to certain networks"
	case dnsmessage.RCodeServerFailure:
		cause += ": it could not get an answer itself (upstream or DNSSEC problem)"
	case dnsmessage.RCodeNameError:
		cause += ": the name does not exist"
	}
	return fail(fmt.Sprintf("%s answered %s with %s", server, question, rcode), cause, evidence)
}

func parseDNSResponse(raw []byte, id uint16) (*dnsmessage.Message, error) {
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		return nil, err
	}
	if !m.Header.Response || m.Header.ID != id {
		return nil, fmt.Errorf("not a response to our query")
	}
	return &m, nil
}

func dnsOverTCP(ctx context.Context, addr netip.Addr, port uint16, query []byte) ([]byte, error) {
	conn, err := dialTCP(ctx, addr, port)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	msg := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := conn.Write(append(msg, query...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err = io.ReadFull(conn, resp)
	return resp, err
}

// rcodeName returns the conventional mnemonic for an rcode, as dig shows it.
func rcodeName(c dnsmessage.RCode) string {
	switch c {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", c)
}
