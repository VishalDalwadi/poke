// Package report defines the result of a poke run: the verdict, the findings
// that support it and the hops seen along the way. The same types back the
// console output and the JSON output, so anything a person can read, a
// machine can read too.
package report

import (
	"slices"
	"time"
)

// SchemaVersion is the version of the JSON report format. It changes only
// when a change would break a consumer: removing or renaming a field, or
// changing a field's meaning or type. Adding a field does not bump it.
const SchemaVersion = 1

// Mode says which side of the path a report was produced on.
type Mode string

const (
	// ModeProbe is a report from `poke <target>`, run on the source.
	ModeProbe Mode = "probe"
	// ModeListen is a report from `poke listen`, run on a forwarding or
	// destination machine.
	ModeListen Mode = "listen"
)

// Verdict is the overall answer of a run.
type Verdict string

const (
	// VerdictReachable means the target answered and the template's success
	// criterion was met.
	VerdictReachable Verdict = "reachable"
	// VerdictBlocked means the traffic did not get through and poke located
	// the cause.
	VerdictBlocked Verdict = "blocked"
	// VerdictUnreachableUnknown means the traffic did not get through and
	// poke can say where it went dark, but not why.
	VerdictUnreachableUnknown Verdict = "unreachable-unknown"
	// VerdictError means poke could not complete its checks, for example
	// because it lacks privileges.
	VerdictError Verdict = "error"
	// VerdictNotRun means no traffic was sent: the report only describes
	// what poke would do (a dry run).
	VerdictNotRun Verdict = "not-run"
)

// Stage names the part of the pipeline a finding came from.
type Stage string

const (
	StageParse     Stage = "parse"
	StageResolve   Stage = "resolve"
	StageRoute     Stage = "route"
	StageInterface Stage = "interface"
	StageTunnel    Stage = "tunnel"
	StageVirtual   Stage = "virtual"
	StageFirewall  Stage = "firewall"
	StageKernel    Stage = "kernel"
	StagePath      Stage = "path"
	StageApp       Stage = "app"
)

// Stages lists the pipeline stages of a probe run in the order they run.
var Stages = []Stage{
	StageParse,
	StageResolve,
	StageRoute,
	StageInterface,
	StageTunnel,
	StageVirtual,
	StageFirewall,
	StageKernel,
	StagePath,
	StageApp,
}

// Status is the outcome of a single finding.
type Status string

const (
	StatusOK      Status = "ok"
	StatusWarn    Status = "warn"
	StatusFail    Status = "fail"
	StatusUnknown Status = "unknown"
	StatusSkipped Status = "skipped"
)

// Confidence says how a finding was established.
type Confidence string

const (
	// ConfidenceCertain means poke observed it directly, for example a
	// firewall verdict reported by a kernel trace.
	ConfidenceCertain Confidence = "certain"
	// ConfidenceLikely means a strong inference, for example the last hop
	// that answered before silence.
	ConfidenceLikely Confidence = "likely"
	// ConfidenceUnknown means poke cannot tell.
	ConfidenceUnknown Confidence = "unknown"
)

// Finding is one fact poke established, or failed to establish, about the
// path to the target.
type Finding struct {
	Stage      Stage      `json:"stage"`
	Status     Status     `json:"status"`
	Confidence Confidence `json:"confidence"`
	// Summary is one plain sentence a person can act on.
	Summary string `json:"summary"`
	// Evidence holds the structured data behind the summary, such as the
	// rule that matched or the ICMP message received. Keys are snake_case.
	Evidence map[string]any `json:"evidence,omitempty"`
	// Decisive marks the finding the verdict rests on. At most one finding
	// in a report is decisive.
	Decisive bool `json:"-"`
	// Downstream marks a finding that only reports a consequence of the
	// decisive one, such as an application check that timed out because
	// a firewall earlier on the path dropped the traffic.
	Downstream bool `json:"-"`
}

// Hop is one step on the path, as seen by the path probe.
type Hop struct {
	// TTL is the time-to-live the probe was sent with.
	TTL int `json:"ttl"`
	// Addr is the address that answered, empty if nothing did.
	Addr string `json:"addr,omitempty"`
	// Reply describes what came back, for example "time-exceeded",
	// "syn-ack" or "none".
	Reply string `json:"reply"`
	// RTTMillis is the round-trip time in milliseconds, if anything answered.
	RTTMillis float64 `json:"rtt_ms,omitempty"`
}

// Probe describes what poke sends. It mirrors the parsed target so the
// report can be read without knowing how poke parses input.
type Probe struct {
	// Input is the target exactly as given on the command line.
	Input string `json:"input"`
	// Template is the name of the template that decides how to probe and
	// how to judge the reply, for example "tcp" or "https".
	Template string `json:"template"`
	// Transport is the protocol on the wire: tcp, udp or icmp.
	Transport string `json:"transport"`
	// Host is the name or address to reach, without brackets or port.
	Host string `json:"host"`
	// Port is the destination port, 0 for ICMP.
	Port uint16 `json:"port,omitempty"`
	// Family is the address family preference: any, ipv4 or ipv6.
	Family string `json:"family"`
	// Resolve is true when Host is a name that needs resolving.
	Resolve bool `json:"resolve"`
	// Timeout is the overall run timeout, in Go duration syntax.
	Timeout string `json:"timeout"`
	// Success describes, in words, what counts as success for the template.
	Success string `json:"success"`
	// Options holds template specific settings, such as the DNS query name
	// or the HTTP path.
	Options map[string]string `json:"options,omitempty"`
}

// Report is the complete result of a run.
type Report struct {
	SchemaVersion int     `json:"schema_version"`
	Mode          Mode    `json:"mode"`
	PokeVersion   string  `json:"poke_version"`
	Probe         Probe   `json:"probe"`
	Verdict       Verdict `json:"verdict"`
	// Cause is the one sentence explanation of the verdict.
	Cause string `json:"cause"`
	// Hint suggests what to do next, if poke has a suggestion.
	Hint string `json:"hint,omitempty"`
	// NextCommand is a command to run elsewhere to learn more, typically
	// `poke listen` on the next machine on the path.
	NextCommand string    `json:"next_command,omitempty"`
	Findings    []Finding `json:"findings"`
	Hops        []Hop     `json:"hops"`
	// Environment lists what poke had to work with on this machine, as
	// `poke doctor` reports it.
	Environment []Requirement `json:"environment"`
	StartedAt   time.Time     `json:"started_at"`
	// DurationMillis is how long the run took, in milliseconds.
	DurationMillis float64 `json:"duration_ms"`
}

// New returns an empty report with the schema version set and empty, non-nil
// slices, so the JSON always has arrays rather than nulls.
func New(mode Mode, pokeVersion string) *Report {
	return &Report{
		SchemaVersion: SchemaVersion,
		Mode:          mode,
		PokeVersion:   pokeVersion,
		Findings:      []Finding{},
		Hops:          []Hop{},
		Environment:   []Requirement{},
	}
}

// MarkDecisive flags the finding the verdict rests on: the first finding in
// one of stages with the worst status there. Findings in later stages that
// could not tell anything (unknown or skipped) are flagged downstream
// unless the run was reachable. It does nothing if no stage is given.
func (r *Report) MarkDecisive(stages ...Stage) {
	best := -1
	for i, f := range r.Findings {
		if !slices.Contains(stages, f.Stage) {
			continue
		}
		if best < 0 || severity(f.Status) > severity(r.Findings[best].Status) {
			best = i
		}
	}
	if best < 0 {
		return
	}
	r.Findings[best].Decisive = true
	if r.Verdict == VerdictReachable {
		return
	}
	at := stageRank(r.Findings[best].Stage)
	for i := range r.Findings {
		f := &r.Findings[i]
		if stageRank(f.Stage) > at && (f.Status == StatusUnknown || f.Status == StatusSkipped) {
			f.Downstream = true
		}
	}
}

// MarkFirstFailure marks the first failed finding decisive when the verdict
// is not reachable, for pipelines that do not track which stage decided.
func (r *Report) MarkFirstFailure() {
	if r.Verdict == VerdictReachable {
		return
	}
	for _, f := range r.Findings {
		if f.Status == StatusFail {
			r.MarkDecisive(f.Stage)
			return
		}
	}
}

func severity(s Status) int {
	switch s {
	case StatusFail:
		return 4
	case StatusWarn:
		return 3
	case StatusUnknown:
		return 2
	case StatusOK:
		return 1
	}
	return 0
}

func stageRank(s Stage) int {
	return slices.Index(Stages, s)
}

// Add appends a finding.
func (r *Report) Add(f Finding) {
	r.Findings = append(r.Findings, f)
}

// Requirement is one thing poke needs from the machine it runs on, such as a
// privilege or a kernel feature, and whether it is there. `poke doctor`
// lists them all; probe and listen reports carry them in Environment.
type Requirement struct {
	// Name is a stable identifier, e.g. "cap_net_raw" or "ebpf_btf".
	Name   string `json:"name"`
	Status Status `json:"status"`
	// Summary says what was found, in one sentence.
	Summary string `json:"summary"`
	// Degrades says what poke can't do, or does with less detail, when this
	// is missing. Empty when Status is ok.
	Degrades string `json:"degrades,omitempty"`
	// Fix says how to provide it, if poke knows.
	Fix string `json:"fix,omitempty"`
}
