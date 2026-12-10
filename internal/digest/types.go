// Package digest defines the core types and interfaces every module
// implements. It depends on nothing else in this repository.
package digest

import (
	"encoding/json"
	"fmt"
	"time"
)

type Severity int

const (
	SeverityInfo Severity = iota
	SeverityWarning
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "critical"
	case SeverityWarning:
		return "warning"
	default:
		return "info"
	}
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch v {
	case "info":
		*s = SeverityInfo
	case "warning":
		*s = SeverityWarning
	case "critical":
		*s = SeverityCritical
	default:
		return fmt.Errorf("unknown severity %q", v)
	}
	return nil
}

// Window is the time range covered by one run.
type Window struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// Finding is one aggregated observation from a source. Severity is always
// computed in Go (see severity.go), never by the LLM.
type Finding struct {
	Source   string         `json:"source"`
	Title    string         `json:"title"`
	Count    int            `json:"count"`
	Severity Severity       `json:"severity"`
	Details  map[string]int `json:"details,omitempty"` // breakdown, e.g. IP -> count

	// Groups, Omitted and Silent are filled by log sources that read raw
	// lines (victorialogs). Lines are compressed into templates in Go before
	// anything reaches the LLM; Omitted says how much the caps left out, so a
	// digest never passes a sample off as the whole.
	Groups  []LogGroup     `json:"groups,omitempty"`
	Omitted *LogOmitted    `json:"omitted,omitempty"`
	Silent  []SilentStream `json:"silent,omitempty"`
}

// LogGroup is every selected line of one stream that normalizes to the same
// template: variable parts (IPs, ids, numbers, timestamps) are masked, so a
// thousand retries of one failure are one group with a count.
type LogGroup struct {
	Node      string    `json:"node,omitempty"`
	Scope     string    `json:"scope"` // namespace/container, unit or service
	Template  string    `json:"template"`
	Count     int       `json:"count"`
	Severity  Severity  `json:"severity"` // of the worst line, decided in Go
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Sample    string    `json:"sample,omitempty"` // one redacted raw line
}

// LogOmitted counts what a log finding does not show: groups beyond the caps
// (max groups, prompt character budget) and their lines, plus matching lines
// that were never read because of the row cap.
type LogOmitted struct {
	Groups int `json:"groups,omitempty"`
	Lines  int `json:"lines,omitempty"`
	Unread int `json:"unread,omitempty"`
}

// SilentStream is a log stream that was active over the lookback period and
// wrote nothing during the window.
type SilentStream struct {
	Node     string    `json:"node,omitempty"`
	Scope    string    `json:"scope"`
	LastSeen time.Time `json:"last_seen"`
	// Expected is how many lines the stream writes in a window of this
	// length on average over the lookback: why its silence is notable.
	Expected int `json:"expected"`
}

// Actor is one source IP among the most active of the window, with what it
// did: the evidence the LLM needs to describe a behaviour rather than repeat
// a count. Ranking and every field come from Go; the model only interprets.
type Actor struct {
	IP       string         `json:"ip"`
	Internal bool           `json:"internal,omitempty"` // private, loopback or link-local
	Events   int            `json:"events"`             // sum of its counts across findings
	Findings map[string]int `json:"findings"`           // finding title -> count

	// Filled by investigators (sources that can drill into one IP).
	FirstSeen time.Time                 `json:"first_seen,omitempty"`
	LastSeen  time.Time                 `json:"last_seen,omitempty"`
	Facets    map[string]map[string]int `json:"facets,omitempty"`  // e.g. "dst_port" -> "22" -> 40
	Samples   []string                  `json:"samples,omitempty"` // a few raw log lines, truncated

	// Filled by the enricher: who the address belongs to.
	Hostname string `json:"hostname,omitempty"` // reverse DNS
	Network  string `json:"network,omitempty"`  // RDAP network name / owner
	Country  string `json:"country,omitempty"`
}

// SourceStats records one module's outcome for rendering, the UI and metrics.
type SourceStats struct {
	Source   string        `json:"source"`
	Findings int           `json:"findings"`
	Duration time.Duration `json:"duration"`
	Err      string        `json:"error,omitempty"`
}

// Partial reports a source that failed yet still delivered findings: some of
// its queries answered and some did not. Derived rather than stored, so the
// run history written by older versions keeps the same meaning.
func (s SourceStats) Partial() bool { return s.Err != "" && s.Findings > 0 }

// LLMStats records the summarization cost of one run.
type LLMStats struct {
	Provider string `json:"provider,omitempty"`
	Model    string `json:"model,omitempty"` // the name asked for
	// ModelDigest and ModelSize identify the weights that actually answered,
	// when the provider can tell: a model name is an alias the server may
	// point at another build (e.g. "4.7B Q4_K_M" behind a "9b" tag).
	ModelDigest      string        `json:"model_digest,omitempty"`
	ModelSize        string        `json:"model_size,omitempty"`
	PromptTokens     int           `json:"prompt_tokens,omitempty"`
	CompletionTokens int           `json:"completion_tokens,omitempty"`
	Duration         time.Duration `json:"duration,omitempty"`
	Err              string        `json:"error,omitempty"`
}

// SinkStats records one delivery attempt.
type SinkStats struct {
	Sink     string        `json:"sink"`
	Duration time.Duration `json:"duration"`
	Err      string        `json:"error,omitempty"`
}

// Report is the single canonical type flowing between stages. Sinks receive
// it with Sinks empty; the run history stores it with Sinks filled in.
type Report struct {
	Title       string        `json:"title"`
	Window      Window        `json:"window"`
	Verdict     Severity      `json:"verdict"`
	Summary     string        `json:"summary"` // LLM analysis rendered by Go; empty in degraded mode
	Findings    []Finding     `json:"findings"`
	Actors      []Actor       `json:"actors,omitempty"`
	Stats       []SourceStats `json:"stats"`
	LLM         LLMStats      `json:"llm"`
	Sinks       []SinkStats   `json:"sinks,omitempty"`
	GeneratedAt time.Time     `json:"generated_at"`
	// Cancelled is set by Run itself, at the exact point it notices its
	// context is done and stops early — never inferred afterwards from a
	// second, separately-timed read of the context. A caller that checked
	// ctx.Err() only after Run returned could see a context cancelled a
	// moment too late, after the run had already delivered in full, and
	// wrongly mark a delivered digest as cancelled.
	Cancelled bool `json:"cancelled,omitempty"`
}

// Request is the LLM input: System carries instructions, User carries the
// fenced untrusted data.
type Request struct {
	System string
	User   string
	// Schema, when set, is a JSON schema the reply must follow. Providers
	// that support constrained output enforce it; the others get it only
	// through the prompt, and a reply that does not parse is not published
	// (the digest goes out with its counters only).
	Schema json.RawMessage
}

// Response is the LLM output with its token cost.
type Response struct {
	Text  string
	Model string
	// ModelDigest and ModelSize identify the weights behind Model, when the
	// provider knows them; empty otherwise.
	ModelDigest      string
	ModelSize        string
	PromptTokens     int
	CompletionTokens int
}
