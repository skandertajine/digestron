package digest

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func logFindings() []Finding {
	t0 := time.Date(2026, 12, 10, 20, 5, 0, 0, time.UTC)
	return []Finding{
		{
			Source: "vl", Title: "platform errors", Count: 40, Severity: SeverityWarning,
			Details: map[string]int{"n1/n8n/postgres": 12},
			Groups: []LogGroup{
				{Node: "n1", Scope: "n8n/postgres", Template: "<ts> FATAL: terminating connection", Count: 12,
					Severity: SeverityCritical, FirstSeen: t0, LastSeen: t0.Add(time.Minute),
					Sample: "2026-12-10 20:05:00 FATAL: terminating connection, contact jane@example.com"},
				{Node: "n1", Scope: "ha/ha", Template: "ERROR a", Count: 6, Severity: SeverityWarning},
				{Node: "n1", Scope: "ha/ha", Template: "ERROR b", Count: 5, Severity: SeverityWarning},
				{Node: "n1", Scope: "ha/ha", Template: "ERROR c", Count: 4, Severity: SeverityWarning},
				{Node: "n1", Scope: "ha/ha", Template: "ERROR d", Count: 3, Severity: SeverityWarning},
				{Node: "n1", Scope: "ha/ha", Template: "ERROR e", Count: 2, Severity: SeverityWarning},
			},
			Omitted: &LogOmitted{Groups: 7, Lines: 8, Unread: 120},
		},
		{
			Source: "vl", Title: "silent log streams", Count: 1, Severity: SeverityWarning,
			Silent: []SilentStream{{Node: "pi", Scope: "cron.service", LastSeen: t0.Add(-12 * time.Hour), Expected: 21}},
		},
	}
}

func TestRenderTextShowsGroupsSilentAndOmissions(t *testing.T) {
	r := Report{Title: "Platform", Verdict: SeverityWarning, Findings: logFindings()}
	out := RenderText(r)
	for _, want := range []string{
		"- [warning] platform errors: 40\n",
		"    12× n1/n8n/postgres: <ts> FATAL: terminating connection\n",
		"    … 1 more groups in the report\n",
		"    omitted: 7 groups (8 lines) beyond the caps, 120 matching lines not read (row cap)\n",
		"    silent: pi/cron.service, last line 12-10 08:05 UTC (~21 expected)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered text lacks %q:\n%s", want, out)
		}
	}
	// The per-stream breakdown repeats what the groups already show.
	if strings.Contains(out, "n1/n8n/postgres=12") {
		t.Errorf("details printed next to groups:\n%s", out)
	}
}

func TestRunRedactsLogExcerpts(t *testing.T) {
	sink := &fakeSink{name: "s"}
	r := &Runner{
		Title: "t", Window: time.Hour, Log: quietLogger(),
		Sources: []RunSource{{Source: fakeSource{name: "vl", findings: logFindings()}}},
		Sinks:   []RunSink{{Sink: sink}},
		Redact:  func(s string) string { return strings.ReplaceAll(s, "jane@example.com", "<email>") },
	}
	rep := r.Run(context.Background())
	got := rep.Findings[0].Groups[0].Sample
	if strings.Contains(got, "jane@") || !strings.Contains(got, "<email>") {
		t.Errorf("sample not redacted: %q", got)
	}
	if s := sink.received[0].Findings[0].Groups[0].Sample; strings.Contains(s, "jane@") {
		t.Errorf("sink received an unredacted sample: %q", s)
	}
}

func TestBuildRequestCarriesLogGroups(t *testing.T) {
	req, err := BuildRequest(Report{Findings: logFindings()}, "en", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"groups":[`, `"template":"\u003cts\u003e FATAL: terminating connection"`, `"silent":[`, `"omitted":{"groups":7`} {
		if !strings.Contains(req.User, want) {
			t.Errorf("prompt data lacks %s", want)
		}
	}
	if !strings.Contains(req.System, "logs:") {
		t.Error("instructions must ask for the logs summary")
	}
	var schema struct {
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(req.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	if strings.Join(schema.Required, ",") != "headline,logs,actors" {
		t.Errorf("schema required = %v", schema.Required)
	}
}

func TestRenderAnalysisIncludesLogsSummary(t *testing.T) {
	a, err := ParseAnalysis(`{"headline":"Two errors.","logs":"Postgres in n8n restarted 12 times.","actors":[]}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := RenderAnalysis(a, nil, "en"); got != "Two errors.\n\nPostgres in n8n restarted 12 times." {
		t.Errorf("rendered = %q", got)
	}
	// A reply from before the field existed still renders.
	a, _ = ParseAnalysis(`{"headline":"Quiet.","actors":[]}`)
	if got := RenderAnalysis(a, nil, "en"); got != "Quiet." {
		t.Errorf("rendered = %q", got)
	}
}
