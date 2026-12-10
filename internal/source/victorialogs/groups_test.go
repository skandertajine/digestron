package victorialogs

import (
	"strings"
	"testing"
	"time"

	"github.com/skandertajine/digestron/internal/digest"
)

func TestGrouperFoldsAndRedacts(t *testing.T) {
	g := newGrouper()
	t0 := time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC)
	g.add("n1", "web/app", "contact form from jane@example.com: ERROR smtp 10.0.0.1 refused", digest.SeverityWarning, t0.Add(2*time.Minute))
	g.add("n1", "web/app", "contact form from bob@example.org: ERROR smtp 10.0.0.2 refused", digest.SeverityWarning, t0)
	g.add("n1", "web/app", "panic: nil map", digest.SeverityCritical, t0.Add(time.Minute))
	g.add("n2", "web/app", "contact form from bob@example.org: ERROR smtp 10.0.0.2 refused", digest.SeverityWarning, t0)

	gs := g.list()
	if len(gs) != 3 || g.lines != 4 {
		t.Fatalf("groups = %d, lines = %d; want 3 groups over 4 lines: %+v", len(gs), g.lines, gs)
	}
	if gs[0].Severity != digest.SeverityCritical {
		t.Errorf("first group = %+v, want the critical one first", gs[0])
	}
	top := gs[1]
	if top.Count != 2 || top.Node != "n1" || !top.FirstSeen.Equal(t0) || !top.LastSeen.Equal(t0.Add(2*time.Minute)) {
		t.Errorf("folded group = %+v", top)
	}
	if strings.Contains(top.Sample, "@") || !strings.Contains(top.Sample, "<email>") {
		t.Errorf("sample leaks an email: %q", top.Sample)
	}
	if top.Template != "contact form from <email>: ERROR smtp <ip> refused" {
		t.Errorf("template = %q", top.Template)
	}
	if gs[0].Sample != "" {
		t.Errorf("a sample identical to its template should be dropped, got %q", gs[0].Sample)
	}
}

func mkGroups(n int, sev digest.Severity, size int) []digest.LogGroup {
	out := make([]digest.LogGroup, n)
	for i := range out {
		out[i] = digest.LogGroup{Scope: "s", Template: strings.Repeat("x", size) + string(rune('a'+i)), Count: 100 - i, Severity: sev}
	}
	return out
}

func TestCapGroups(t *testing.T) {
	cases := []struct {
		name          string
		a, b          []digest.LogGroup
		maxGroups     int
		maxChars      int
		keptA, keptB  int
		omittedGroups int
	}{
		{"under both caps", mkGroups(3, digest.SeverityWarning, 10), mkGroups(2, digest.SeverityWarning, 10), 30, 6000, 3, 2, 0},
		{"group cap", mkGroups(20, digest.SeverityWarning, 10), mkGroups(20, digest.SeverityWarning, 10), 30, 1 << 20, 15, 15, 10},
		// Severity first: the critical groups of b win over a's warnings.
		{"severity beats count", mkGroups(5, digest.SeverityWarning, 10), mkGroups(3, digest.SeverityCritical, 10), 4, 6000, 1, 3, 4},
		// Each group costs 100 + 110 overhead + scope: 4 fit in 900 chars.
		{"char budget", mkGroups(10, digest.SeverityWarning, 99), nil, 30, 900, 4, 0, 6},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fa := &digest.Finding{Title: "a", Groups: tc.a}
			fb := &digest.Finding{Title: "b", Groups: tc.b}
			capGroups([]*digest.Finding{fa, fb}, tc.maxGroups, tc.maxChars)
			if len(fa.Groups) != tc.keptA || len(fb.Groups) != tc.keptB {
				t.Errorf("kept %d+%d, want %d+%d", len(fa.Groups), len(fb.Groups), tc.keptA, tc.keptB)
			}
			omitted, lines := 0, 0
			for _, f := range []*digest.Finding{fa, fb} {
				if f.Omitted != nil {
					omitted += f.Omitted.Groups
					lines += f.Omitted.Lines
				}
			}
			if omitted != tc.omittedGroups {
				t.Errorf("omitted groups = %d, want %d", omitted, tc.omittedGroups)
			}
			if tc.omittedGroups > 0 && lines == 0 {
				t.Error("omitted groups must report their lines")
			}
			chars := 0
			for _, f := range []*digest.Finding{fa, fb} {
				for i, g := range f.Groups {
					chars += groupCost(g)
					if i > 0 && ranksBefore(g, f.Groups[i-1]) {
						t.Errorf("finding %s: groups out of rank order at %d", f.Title, i)
					}
				}
			}
			if chars > tc.maxChars {
				t.Errorf("kept %d chars, budget %d", chars, tc.maxChars)
			}
		})
	}
}
