package report

// Exit codes for the poke command. They are part of poke's interface:
// scripts may depend on them.
const (
	ExitReachable          = 0
	ExitBlocked            = 1
	ExitUnreachableUnknown = 2
	ExitUsage              = 3
	ExitUnsupported        = 4
)

// ExitCode maps a verdict to the process exit code.
func (v Verdict) ExitCode() int {
	switch v {
	case VerdictReachable, VerdictNotRun:
		return ExitReachable
	case VerdictBlocked:
		return ExitBlocked
	case VerdictUnreachableUnknown:
		return ExitUnreachableUnknown
	default:
		return ExitUnsupported
	}
}
