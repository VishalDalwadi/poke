package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/VishalDalwadi/poke/internal/install"
	"github.com/VishalDalwadi/poke/internal/report"
)

func runInstall(args []string, stdout, stderr io.Writer) int {
	var opts install.Options
	fs := flag.NewFlagSet("poke install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.Dir, "dir", "", "install into this directory (default: ~/.local/bin, /usr/local/bin as root, %LOCALAPPDATA%\\Programs\\poke on Windows)")
	fs.BoolVar(&opts.NoPath, "no-path", false, "don't add the directory to PATH")
	fs.BoolVar(&opts.NoCaps, "no-caps", false, "on Linux as root, don't grant poke the capabilities it uses")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: poke install [flags]

Copies this poke binary into a directory on your PATH, adding the directory
to PATH if it isn't there (a marked line in your shell's startup file, or
your user PATH on Windows). On Linux as root it also grants the capabilities
poke uses, so it runs its checks without sudo. "poke uninstall" undoes it.

Flags:
`)
		fs.PrintDefaults()
	}
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return usageError(stderr, err)
	}
	if len(positional) > 0 {
		return usageError(stderr, fmt.Errorf("install takes no arguments, got %v", positional))
	}
	env, err := install.DefaultEnv(stdout)
	if err != nil {
		fmt.Fprintf(stderr, "poke: %v\n", err)
		return report.ExitUnsupported
	}
	if _, err := install.Install(env, opts); err != nil {
		fmt.Fprintf(stderr, "poke: install failed: %v\n", err)
		return report.ExitUnsupported
	}
	return 0
}

func runUninstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("poke uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: poke uninstall\n\nRemoves the binary and the PATH entry that \"poke install\" added.\n")
	}
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return usageError(stderr, err)
	}
	if len(positional) > 0 {
		return usageError(stderr, fmt.Errorf("uninstall takes no arguments, got %v", positional))
	}
	env, err := install.DefaultEnv(stdout)
	if err != nil {
		fmt.Fprintf(stderr, "poke: %v\n", err)
		return report.ExitUnsupported
	}
	if err := install.Uninstall(env); err != nil {
		fmt.Fprintf(stderr, "poke: uninstall incomplete: %v\n", err)
		return report.ExitUnsupported
	}
	return 0
}
