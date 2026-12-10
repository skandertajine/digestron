package victorialogs

import (
	"context"
	"path"
	"sort"
	"time"

	"github.com/skandertajine/digestron/internal/digest"
)

// streamStat is one stream's activity over the lookback.
type streamStat struct {
	node, scope string
	count       int
	last        time.Time
}

// silent lists the streams that logged over the lookback period and wrote
// nothing in the window. One stats query, no rows: per (source, node,
// namespace, unit, service), how many lines and when the last one.
//
// Pods are keyed by namespace across the cluster, not per node: a pod that
// moves to another node is not a namespace going quiet. Journal units and
// file services are keyed per node, since each node runs its own.
func (s *Source) silent(ctx context.Context, w digest.Window) (digest.Finding, error) {
	cfg := s.cfg.Silent
	from := w.From.Add(-cfg.Lookback)
	logsql := window(from, w.To) + s.base +
		" | stats by (source, node, namespace, unit, service) count() c, max(_time) last"
	rows, err := s.client.stats(ctx, logsql, maxStatsRows)
	if err != nil {
		return digest.Finding{}, err
	}

	streams := map[[2]string]*streamStat{}
	for _, r := range rows {
		var node, scope string
		switch {
		case r["namespace"] != "":
			scope = r["namespace"]
		case r["unit"] != "":
			node, scope = r["node"], r["unit"]
		case r["service"] != "":
			node, scope = r["node"], r["service"]
		default:
			continue // kernel lines and unlabelled entries: no stream to name
		}
		n, err := atoi(r["c"])
		if err != nil {
			return digest.Finding{}, err
		}
		last, err := time.Parse(time.RFC3339Nano, r["last"])
		if err != nil {
			continue
		}
		k := [2]string{node, scope}
		st := streams[k]
		if st == nil {
			st = &streamStat{node: node, scope: scope}
			streams[k] = st
		}
		st.count += n
		if last.After(st.last) {
			st.last = last
		}
	}

	ignore := append(append([]string{}, defaultSilentIgnore...), cfg.Ignore...)
	perWindow := float64(w.To.Sub(w.From)) / float64(cfg.Lookback)
	var out []digest.SilentStream
	for _, st := range streams {
		if !st.last.Before(w.From) || ignored(ignore, st.node, st.scope) {
			continue
		}
		expected := int(float64(st.count)*perWindow + 0.5)
		if expected < cfg.MinExpected {
			continue
		}
		out = append(out, digest.SilentStream{Node: st.node, Scope: st.scope, LastSeen: st.last, Expected: expected})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Expected != out[j].Expected {
			return out[i].Expected > out[j].Expected
		}
		return streamKey(out[i].Node, out[i].Scope) < streamKey(out[j].Node, out[j].Scope)
	})

	f := digest.Finding{Source: s.name, Title: cfg.Name, Count: len(out),
		Severity: digest.Score(len(out), cfg.Severity), Silent: out}
	return f, nil
}

func ignored(patterns []string, node, scope string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, scope); ok {
			return true
		}
		if node != "" {
			if ok, _ := path.Match(p, node+"/"+scope); ok {
				return true
			}
		}
	}
	return false
}
