package check

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/VishalDalwadi/poke/internal/target"
)

func checkTCP(ctx context.Context, env Env, p *target.Probe, addr netip.Addr) Result {
	what := "tcp " + endpoint(addr, p.Port)
	start := time.Now()
	conn, err := dialTCP(ctx, addr, p.Port)
	if err != nil {
		return netFailure(err, what, remaining(ctx, start), nil)
	}
	defer conn.Close()
	took := time.Since(start)
	return ok(fmt.Sprintf("%s accepted the connection (SYN-ACK in %s)", what, took.Round(time.Microsecond)),
		map[string]any{"connect_ms": millis(took), "local": conn.LocalAddr().String()})
}

func dialTCP(ctx context.Context, addr netip.Addr, port uint16) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", endpoint(addr, port))
}
