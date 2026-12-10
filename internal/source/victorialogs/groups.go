package victorialogs

import (
	"sort"
	"time"

	"github.com/skandertajine/digestron/internal/digest"
	"github.com/skandertajine/digestron/internal/redact"
)

const (
	// maxSample caps the one raw line kept per group, in bytes.
	maxSample = 200
	// groupOverhead approximates what a group costs in the prompt besides its
	// text: JSON keys, the count, two timestamps, the severity.
	groupOverhead = 110
)

type groupKey struct{ node, scope, template string }

// grouper folds selected lines into templates as they stream in. Memory is
// one entry per distinct (node, scope, template), bounded by the row cap.
type grouper struct {
	groups map[groupKey]*digest.LogGroup
	lines  int
}

func newGrouper() *grouper { return &grouper{groups: map[groupKey]*digest.LogGroup{}} }

func (g *grouper) add(node, scope, msg string, sev digest.Severity, at time.Time) {
	g.lines++
	// Personal data goes before the template is computed, so it neither
	// splits groups nor reaches the sample.
	msg = redact.PII(msg)
	k := groupKey{node: node, scope: scope, template: Normalize(msg)}
	gr, ok := g.groups[k]
	if !ok {
		gr = &digest.LogGroup{Node: node, Scope: scope, Template: k.template,
			Severity: sev, FirstSeen: at, LastSeen: at, Sample: clean(msg, maxSample)}
		g.groups[k] = gr
	}
	gr.Count++
	if sev > gr.Severity {
		// The sample shows the worst line of the group.
		gr.Severity = sev
		gr.Sample = clean(msg, maxSample)
	}
	if !at.IsZero() && (gr.FirstSeen.IsZero() || at.Before(gr.FirstSeen)) {
		gr.FirstSeen = at
	}
	if at.After(gr.LastSeen) {
		gr.LastSeen = at
	}
}

// list returns the groups ranked: severity, then count, then a stable key.
// A sample that says nothing the template does not is dropped: it would
// only spend prompt characters.
func (g *grouper) list() []digest.LogGroup {
	out := make([]digest.LogGroup, 0, len(g.groups))
	for _, gr := range g.groups {
		if gr.Sample == gr.Template {
			gr.Sample = ""
		}
		out = append(out, *gr)
	}
	rankGroups(out)
	return out
}

func rankGroups(gs []digest.LogGroup) {
	sort.SliceStable(gs, func(i, j int) bool { return ranksBefore(gs[i], gs[j]) })
}

func ranksBefore(a, b digest.LogGroup) bool {
	if a.Severity != b.Severity {
		return a.Severity > b.Severity
	}
	if a.Count != b.Count {
		return a.Count > b.Count
	}
	if a.Node != b.Node {
		return a.Node < b.Node
	}
	if a.Scope != b.Scope {
		return a.Scope < b.Scope
	}
	return a.Template < b.Template
}

func groupCost(g digest.LogGroup) int {
	return len(g.Node) + len(g.Scope) + len(g.Template) + len(g.Sample) + groupOverhead
}

// capGroups keeps the best-ranked groups of every finding within a shared
// budget: at most maxGroups groups and maxChars characters across the whole
// source, since that is what one source adds to the prompt. A group that
// does not fit the remaining characters is skipped and a smaller one further
// down may still be kept. What is dropped is counted on its own finding.
func capGroups(findings []*digest.Finding, maxGroups, maxChars int) {
	type ref struct {
		f *digest.Finding
		g digest.LogGroup
	}
	var all []ref
	for _, f := range findings {
		for _, g := range f.Groups {
			all = append(all, ref{f, g})
		}
		f.Groups = nil
	}
	sort.SliceStable(all, func(i, j int) bool { return ranksBefore(all[i].g, all[j].g) })

	kept, chars := 0, 0
	for _, r := range all {
		cost := groupCost(r.g)
		if kept < maxGroups && chars+cost <= maxChars {
			r.f.Groups = append(r.f.Groups, r.g)
			kept++
			chars += cost
			continue
		}
		if r.f.Omitted == nil {
			r.f.Omitted = &digest.LogOmitted{}
		}
		r.f.Omitted.Groups++
		r.f.Omitted.Lines += r.g.Count
	}
}
