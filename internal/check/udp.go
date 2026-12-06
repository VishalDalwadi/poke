package check

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/VishalDalwadi/poke/internal/marker"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

func checkUDP(ctx context.Context, env Env, p *target.Probe, addr netip.Addr) Result {
	what := "udp " + endpoint(addr, p.Port)
	start := time.Now()
	reply, evidence, err := udpExchange(ctx, addr, p.Port, marker.Payload(env.PokeVersion))
	if err != nil {
		r := netFailure(err, what, remaining(ctx, start), evidence)
		if isTimeout(err) {
			// For UDP, silence is the normal answer of many services to a
			// payload they don't understand.
			r.Finding.Summary = fmt.Sprintf("no UDP reply and no ICMP error from %s within %s", what, remaining(ctx, start))
			r.Cause = fmt.Sprintf("%s sent nothing back: the service may ignore unexpected packets, or the traffic was dropped on the way", what)
			r.Finding.Confidence = report.ConfidenceUnknown
		}
		if r.Verdict == report.VerdictBlocked && r.Finding.Confidence == report.ConfidenceLikely {
			r.Finding.Summary = fmt.Sprintf("ICMP port unreachable for %s", what)
			r.Cause = fmt.Sprintf("%s answered ICMP port unreachable: nothing is listening on that UDP port, or a firewall rejected it", what)
		}
		return r
	}
	evidence["reply_bytes"] = len(reply)
	return ok(fmt.Sprintf("%s replied (%d bytes in %s)", what, len(reply), time.Since(start).Round(time.Microsecond)), evidence)
}

// udpExchange sends payload on a connected UDP socket and waits for one
// reply. A connected socket makes the kernel report ICMP errors, such as
// port unreachable, as ECONNREFUSED on read.
func udpExchange(ctx context.Context, addr netip.Addr, port uint16, payload []byte) ([]byte, map[string]any, error) {
	evidence := map[string]any{}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", endpoint(addr, port))
	if err != nil {
		return nil, evidence, err
	}
	defer conn.Close()
	evidence["local"] = conn.LocalAddr().String()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if _, err := conn.Write(payload); err != nil {
		return nil, evidence, err
	}
	buf := make([]byte, 64*1024)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, evidence, err
	}
	return buf[:n], evidence, nil
}
