package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/VishalDalwadi/poke/internal/doctor"
	"github.com/VishalDalwadi/poke/internal/explain"
	"github.com/VishalDalwadi/poke/internal/report"
	runpkg "github.com/VishalDalwadi/poke/internal/run"
	"github.com/VishalDalwadi/poke/internal/target"
	"github.com/VishalDalwadi/poke/internal/workload"
)

type probeFlags struct {
	proto     string
	ipv4      bool
	ipv6      bool
	timeout   time.Duration
	verbose   bool
	json      bool
	remoteCmd bool
	noTrace   bool
	noPath    bool
	dryRun    bool
}

func runProbe(args []string, stdout, stderr io.Writer) int {
	var f probeFlags
	fs := flag.NewFlagSet("poke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.proto, "proto", "", "protocol for host[:port] targets: tcp, udp or icmp (default tcp with a port, icmp without)")
	fs.BoolVar(&f.ipv4, "4", false, "prefer IPv4 when resolving a name")
	fs.BoolVar(&f.ipv6, "6", false, "prefer IPv6 when resolving a name")
	fs.DurationVar(&f.timeout, "timeout", target.DefaultTimeout, "overall run timeout, e.g. 500ms, 10s")
	fs.BoolVar(&f.verbose, "verbose", false, "show the evidence behind each finding")
	fs.BoolVar(&f.verbose, "v", false, "shorthand for --verbose")
	fs.BoolVar(&f.json, "json", false, "print the full report as JSON")
	fs.BoolVar(&f.remoteCmd, "remote-cmd", false, "print the poke listen command to run on the forwarding or destination machine, and exit")
	fs.BoolVar(&f.noTrace, "no-trace", false, "don't add firewall trace rules or load eBPF programs (less detail)")
	fs.BoolVar(&f.noPath, "no-path", false, "don't send the hop-by-hop path probe")
	fs.BoolVar(&f.dryRun, "dry-run", false, "explain what poke would do without sending anything")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: poke [flags] <target>\n\nFlags:\n")
		fs.PrintDefaults()
	}

	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return usageError(stderr, err)
	}
	switch len(positional) {
	case 0:
		fmt.Fprint(stderr, usage)
		return report.ExitUsage
	case 1:
	default:
		return usageError(stderr, fmt.Errorf("expected one target, got %d: %v", len(positional), positional))
	}

	opts := target.Options{Proto: f.proto, Timeout: f.timeout, Family: target.FamilyAny}
	switch {
	case f.ipv4 && f.ipv6:
		return usageError(stderr, errors.New("-4 and -6 can't be used together"))
	case f.ipv4:
		opts.Family = target.FamilyIPv4
	case f.ipv6:
		opts.Family = target.FamilyIPv6
	}
	if f.timeout <= 0 {
		return usageError(stderr, fmt.Errorf("--timeout must be positive, got %s", f.timeout))
	}

	p, err := target.Parse(positional[0], opts)
	if err != nil {
		return usageError(stderr, err)
	}

	if f.remoteCmd {
		fmt.Fprintln(stdout, p.ListenCommand())
		return report.ExitReachable
	}

	var r *report.Report
	if f.dryRun {
		started := time.Now()
		r = report.New(report.ModeProbe, pokeVersion())
		r.Probe = p.Report()
		r.StartedAt = started.UTC()
		r.Findings = explain.Plan(p, explain.PlanOptions{NoTrace: f.noTrace, NoPath: f.noPath})
		r.NextCommand = p.ListenCommand()
		r.Verdict = report.VerdictNotRun
		r.Cause = "dry run, nothing was sent"
	} else {
		r = runpkg.Probe(context.Background(), p, runpkg.Options{PokeVersion: pokeVersion(), NoTrace: f.noTrace, NoPath: f.noPath, Namer: workload.Default()})
	}

	r.Environment = doctor.Check(pokeVersion()).Requirements

	if err := output(stdout, r, f.json, f.verbose); err != nil {
		fmt.Fprintf(stderr, "poke: %v\n", err)
		return report.ExitUnsupported
	}
	return r.Verdict.ExitCode()
}
