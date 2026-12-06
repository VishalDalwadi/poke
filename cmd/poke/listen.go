package main

import (
	"flag"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/VishalDalwadi/poke/internal/doctor"
	"github.com/VishalDalwadi/poke/internal/report"
	"github.com/VishalDalwadi/poke/internal/target"
)

func runListen(args []string, stdout, stderr io.Writer) int {
	var (
		proto   string
		port    uint
		from    string
		all     bool
		timeout time.Duration
		count   uint
		jsonOut bool
		verbose bool
	)
	fs := flag.NewFlagSet("poke listen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&proto, "proto", "", "protocol to watch for: tcp, udp or icmp (required)")
	fs.UintVar(&port, "port", 0, "destination port to watch for (required for tcp and udp)")
	fs.StringVar(&from, "from", "", "only report packets from this source address")
	fs.BoolVar(&all, "all", false, "also report packets that match the flow but carry no poke marker")
	fs.DurationVar(&timeout, "timeout", 0, "stop after this long (default: until Ctrl-C)")
	fs.UintVar(&count, "count", 0, "stop after this many matching packets (default: no limit)")
	fs.BoolVar(&jsonOut, "json", false, "print the full report as JSON")
	fs.BoolVar(&verbose, "verbose", false, "show the evidence behind each finding")
	fs.BoolVar(&verbose, "v", false, "shorthand for --verbose")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: poke listen --proto tcp|udp|icmp [--port N] [flags]\n\nFlags:\n")
		fs.PrintDefaults()
	}

	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return usageError(stderr, err)
	}
	if len(positional) > 0 {
		return usageError(stderr, fmt.Errorf("listen takes no target, got %v", positional))
	}
	if proto == "" {
		return usageError(stderr, fmt.Errorf("--proto is required"))
	}
	transport, err := target.ParseTransport(proto)
	if err != nil {
		return usageError(stderr, err)
	}
	switch {
	case transport == target.ICMP && port != 0:
		return usageError(stderr, fmt.Errorf("icmp has no ports"))
	case transport != target.ICMP && port == 0:
		return usageError(stderr, fmt.Errorf("--port is required for %s", transport))
	case port > 65535:
		return usageError(stderr, fmt.Errorf("invalid port %d", port))
	}
	if from != "" {
		if _, err := netip.ParseAddr(from); err != nil {
			return usageError(stderr, fmt.Errorf("--from must be an IP address: %w", err))
		}
	}
	if timeout < 0 {
		return usageError(stderr, fmt.Errorf("--timeout must be positive, got %s", timeout))
	}
	_, _, _, _ = all, count, jsonOut, verbose

	fmt.Fprintln(stderr, "poke: listen mode is not implemented yet")
	return report.ExitUnsupported
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	var jsonOut bool
	fs := flag.NewFlagSet("poke doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&jsonOut, "json", false, "print the result as JSON")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: poke doctor [--json]\n\nChecks privileges, kernel features and tools poke uses, and says what is lost without them.\nExit code 0 when nothing is missing outright, 4 otherwise.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return usageError(stderr, err)
	}
	if len(positional) > 0 {
		return usageError(stderr, fmt.Errorf("doctor takes no arguments"))
	}
	res := doctor.Check(pokeVersion())
	if jsonOut {
		err = doctor.WriteJSON(stdout, res)
	} else {
		err = doctor.WriteConsole(stdout, res)
	}
	if err != nil {
		fmt.Fprintf(stderr, "poke: %v\n", err)
		return report.ExitUnsupported
	}
	return res.ExitCode()
}
