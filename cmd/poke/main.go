// Command poke explains why traffic to a destination is or isn't getting
// through, one hop at a time: EXPLAIN ANALYZE for networks.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"golang.org/x/term"

	"github.com/VishalDalwadi/poke/internal/report"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = ""

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main without the process exit, so it can be tested.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "listen":
			return runListen(args[1:], stdout, stderr)
		case "doctor":
			return runDoctor(args[1:], stdout, stderr)
		case "install":
			return runInstall(args[1:], stdout, stderr)
		case "uninstall":
			return runUninstall(args[1:], stdout, stderr)
		case "version", "--version", "-version", "-V":
			fmt.Fprintf(stdout, "poke %s\n", pokeVersion())
			return 0
		case "help":
			fmt.Fprint(stdout, usage)
			return 0
		}
	}
	return runProbe(args, stdout, stderr)
}

const usage = `poke explains why traffic to a destination is or isn't getting through.

Usage:
  poke [flags] <target>     diagnose traffic from this machine to a target
  poke listen [flags]       report poke traffic arriving at, or passing through, this machine
  poke doctor               check privileges and dependencies
  poke install              install this binary on your PATH
  poke uninstall            undo poke install
  poke version              print the version

Targets:
  10.0.0.5, db.internal               ICMP echo (or --proto)
  db.internal:5432, [fd00::5]:53      TCP (or --proto udp)
  tcp://, udp://, icmp://, dns://, http://, https://, ssh://

Run "poke -h" or "poke listen -h" for flags.

Exit codes: 0 reachable, 1 blocked, 2 unreachable (cause unknown),
3 usage error, 4 missing privileges or not supported.
`

func pokeVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// parseInterleaved parses flags that may appear before or after positional
// arguments, so "poke db:5432 --json" works as well as "poke --json db:5432".
// Everything after "--" is positional.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		// flag stops at "--" and drops it; if the remaining arguments are
		// exactly what followed a "--" in args, take them all as positional.
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(positional, rest...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// usageError reports a problem with the command line and returns the usage
// exit code.
func usageError(stderr io.Writer, err error) int {
	if !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(stderr, "poke: %v\n", err)
	}
	return report.ExitUsage
}

// output writes a report as JSON or console text.
func output(stdout io.Writer, r *report.Report, asJSON, verbose bool) error {
	if asJSON {
		return report.WriteJSON(stdout, r)
	}
	return report.WriteConsole(stdout, r, consoleOptions(stdout, verbose))
}

// consoleOptions wraps and colours the console output when it goes to a
// terminal. NO_COLOR (https://no-color.org) turns colour off.
func consoleOptions(stdout io.Writer, verbose bool) report.ConsoleOptions {
	opts := report.ConsoleOptions{Verbose: verbose}
	f, ok := stdout.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return opts
	}
	if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
		opts.Width = w
	}
	_, noColor := os.LookupEnv("NO_COLOR")
	opts.Color = !noColor && os.Getenv("TERM") != "dumb"
	return opts
}
