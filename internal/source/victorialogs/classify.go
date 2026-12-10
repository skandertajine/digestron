package victorialogs

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/skandertajine/digestron/internal/digest"
)

// row is one log entry as VictoriaLogs returns it: every value is a string.
type row map[string]string

// missingMsg is what VictoriaLogs stores as _msg when the ingested entry had
// none: a JSON line pushed through the Loki API is unpacked into fields, and
// the text the application wrote lives in msg or message instead.
const missingMsg = "missing _msg field"

// message returns the text of a row. For an unpacked JSON entry it is
// rebuilt from msg/message plus every error-like field (err, error,
// grpc.error...), which is where the useful part of a structured error is.
func (r row) message() string {
	m := r["_msg"]
	if m != "" && !strings.HasPrefix(m, missingMsg) {
		if strings.HasPrefix(m, "{") {
			var obj map[string]any
			if json.Unmarshal([]byte(m), &obj) == nil {
				return fromFields(obj)
			}
		}
		return m
	}
	fields := make(map[string]any, len(r))
	for k, v := range r {
		fields[k] = v
	}
	return fromFields(fields)
}

func fromFields(f map[string]any) string {
	var parts []string
	for _, k := range []string{"msg", "message", "MESSAGE", "log"} {
		if v, ok := f[k].(string); ok && v != "" {
			parts = append(parts, v)
			break
		}
	}
	var errKeys []string
	for k := range f {
		lk := strings.ToLower(k)
		if lk == "err" || strings.Contains(lk, "error") || strings.Contains(lk, "exception") {
			errKeys = append(errKeys, k)
		}
	}
	sort.Strings(errKeys)
	for _, k := range errKeys {
		if v, ok := f[k].(string); ok && v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	return strings.Join(parts, " ")
}

// scope names the stream a row belongs to, below the node: namespace and
// container for a pod, the systemd unit for the journal, the service or file
// for file and syslog sources. Unit-less journal lines are the kernel's.
func (r row) scope() string {
	switch {
	case r["namespace"] != "":
		if c := r["container"]; c != "" {
			return r["namespace"] + "/" + c
		}
		return r["namespace"]
	case r["unit"] != "":
		return r["unit"]
	case r["service"] != "":
		return r["service"]
	case r["file"] != "":
		return r["file"]
	case r["app"] != "":
		return r["app"]
	case r["source"] == "journal":
		return "kernel"
	}
	return r["source"]
}

// Severity of a log level word. Unknown words return ok=false.
func levelSeverity(level string) (sev digest.Severity, selected, known bool) {
	switch strings.ToLower(level) {
	case "emerg", "emergency", "alert", "crit", "critical", "fatal", "panic", "f":
		return digest.SeverityCritical, true, true
	case "err", "error", "eror", "e":
		return digest.SeverityWarning, true, true
	case "warn", "warning", "w", "notice", "info", "information", "i", "debug", "trace", "dbug":
		return digest.SeverityInfo, false, true
	}
	return digest.SeverityInfo, false, false
}

var (
	// Explicit level markers, in the order they are trusted. Each has one
	// submatch: the level word. A weak marker is a guess from the position
	// of a word, and a weak error level still yields to the benign shapes.
	levelMarkers = []struct {
		re   *regexp.Regexp
		weak bool
	}{
		{regexp.MustCompile(`(?i)\blevel=["']?([a-z]+)`), false},                           // logfmt
		{regexp.MustCompile(`(?i)"(?:level|severity|lvl)"\s*:\s*"([a-z]+)"`), false},       // JSON
		{regexp.MustCompile(`^([IWEF])\d{4} \d{2}:\d{2}:\d{2}`), false},                    // klog
		{regexp.MustCompile(`\[(debug|info|notice|warn|error|crit|alert|emerg)\]`), false}, // nginx error log
		// A level word among the first tokens: Python and Home Assistant
		// ("2026-12-10 21:31:14.108 ERROR (MainThread)"), postgres
		// ("FATAL:  password..."), the GitHub runner ("[WORKER ... INFO ...").
		{regexp.MustCompile(`^.{0,48}?\b(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|FATAL|CRITICAL|PANIC)\b`), true},
	}

	// Content markers that mean trouble whatever level the line claims.
	criticalMarkers = regexp.MustCompile(`\bpanic: |\bOOMKilled\b|\bCrashLoopBackOff\b|\bsegfault\b|(?i:\bout of memory\b)|\bKernel panic\b`)
	errorMarkers    = regexp.MustCompile(`\bTraceback \(most recent call last\)`)

	// weakToken is an uppercase level word anywhere in a line that declared
	// no level of its own.
	weakToken = regexp.MustCompile(`\b(ERROR|FATAL|CRITICAL)\b`)

	// benign rejects a weak match on the shapes that say "no error":
	// error=nil, errors=0, "error": null, 0 errors, no errors.
	benign = regexp.MustCompile(`(?i)\b(?:err|errors?)["']?\s*[=:]\s*(?:nil|null|none|false|0|""|\[\]|\{\})(?:\W|$)|\b(?:0|no|zero|without)\s+errors?\b`)
)

// classifyError decides whether a row is an error worth reporting, and how
// bad. It is the Go half of the errors preset: the LogsQL filter is a coarse
// superset, this is the final word, unit-tested on both sides.
//
// Journal entries are judged by their priority alone. Other lines by, in
// order: an explicit level (field, logfmt, JSON, klog, nginx, leading word);
// then content markers that override any level (panic:, OOMKilled,
// CrashLoopBackOff, segfault, out of memory, a Python traceback); then, for
// a line without a level, an uppercase ERROR/FATAL/CRITICAL token unless the
// line says the error is nil or zero.
func classifyError(r row) (digest.Severity, bool) {
	if p := r["priority"]; p != "" && r["source"] == "journal" {
		sev, sel, _ := levelSeverity(p)
		return sev, sel
	}
	msg := r.message()

	if criticalMarkers.MatchString(msg) {
		return digest.SeverityCritical, true
	}

	level, weak := r["level"], false
	if level == "" {
		// The raw _msg first: a JSON line keeps its level there, and
		// message() rebuilds the text without it.
	search:
		for _, text := range []string{r["_msg"], msg} {
			for _, mk := range levelMarkers {
				if m := mk.re.FindStringSubmatch(text); m != nil {
					if _, _, known := levelSeverity(m[1]); known {
						level, weak = m[1], mk.weak
						break search
					}
				}
			}
		}
	}
	if level != "" {
		if sev, sel, known := levelSeverity(level); known {
			if sel && (!weak || !benign.MatchString(msg)) {
				return sev, true
			}
			if errorMarkers.MatchString(msg) {
				return digest.SeverityWarning, true
			}
			return digest.SeverityInfo, false
		}
	}

	if errorMarkers.MatchString(msg) {
		return digest.SeverityWarning, true
	}
	if m := weakToken.FindString(msg); m != "" && !benign.MatchString(msg) {
		if m == "ERROR" {
			return digest.SeverityWarning, true
		}
		return digest.SeverityCritical, true
	}
	return digest.SeverityInfo, false
}
