package check

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/VishalDalwadi/poke/internal/marker"
	"github.com/VishalDalwadi/poke/internal/target"
)

func checkSSH(ctx context.Context, env Env, p *target.Probe, addr netip.Addr) Result {
	what := "ssh " + endpoint(addr, p.Port)
	start := time.Now()
	conn, err := dialTCP(ctx, addr, p.Port)
	if err != nil {
		return netFailure(err, "tcp "+endpoint(addr, p.Port), remaining(ctx, start), nil)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	if _, err := fmt.Fprintf(conn, "%s\r\n", marker.SSHVersion(env.PokeVersion)); err != nil {
		return netFailure(err, what, remaining(ctx, start), nil)
	}

	// RFC 4253 lets the server send other lines before its version line.
	r := bufio.NewReaderSize(conn, 512)
	var other []string
	for range 10 {
		line, err := r.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			return ok(fmt.Sprintf("%s sent its banner %q", what, line),
				map[string]any{"banner": line, "elapsed_ms": millis(time.Since(start))})
		}
		if line != "" {
			other = append(other, line)
		}
		if err != nil {
			if len(other) > 0 {
				break
			}
			res := netFailure(err, what, remaining(ctx, start), nil)
			if isTimeout(err) {
				res.Finding.Summary = fmt.Sprintf("the TCP connection to %s opened, but no SSH banner came within %s", what, remaining(ctx, start))
				res.Cause = fmt.Sprintf("port %d accepts connections but sent no SSH banner: it may not be an SSH server, or the server is overloaded", p.Port)
			}
			return res
		}
	}
	return fail(fmt.Sprintf("%s answered, but not with an SSH banner", what),
		fmt.Sprintf("something listens on port %d, but it is not an SSH server (first line: %q)", p.Port, first(other)),
		map[string]any{"received": other})
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}
