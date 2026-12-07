package target

import (
	"fmt"
	"strings"

	"github.com/VishalDalwadi/poke/internal/report"
)

// Report returns the probe as it appears in a report.
func (p *Probe) Report() report.Probe {
	rp := report.Probe{
		Input:     p.Input,
		Template:  p.Template.Name,
		Transport: string(p.Transport()),
		Host:      p.Host,
		Port:      p.Port,
		Family:    string(p.Family),
		Resolve:   p.NeedsResolve(),
		Timeout:   p.Timeout.String(),
		Success:   p.Template.Success,
	}
	if p.Template.UsesPath && (p.Path != "" || p.Query != "") {
		rp.Options = map[string]string{}
		if p.Path != "" {
			rp.Options["path"] = p.Path
		}
		if p.Query != "" {
			rp.Options["query"] = p.Query
		}
	}
	return rp
}

// ListenCommand returns the `poke listen` command to run on a forwarding or
// destination machine so it reports this probe's packets as they arrive.
//
// The source address is not included: it is only known after the route
// stage, and NAT on the way may change it anyway.
func (p *Probe) ListenCommand() string {
	args := []string{"poke", "listen", "--proto", string(p.Transport())}
	if p.Port != 0 {
		args = append(args, "--port", fmt.Sprint(p.Port))
	}
	return strings.Join(args, " ")
}
