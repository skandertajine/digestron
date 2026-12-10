// Package victorialogs pulls from a VictoriaLogs server over its LogsQL HTTP
// API. Two kinds of queries:
//
//   - stats queries (the security presets) count matching lines and break the
//     count down by fields on the server; no log line leaves VictoriaLogs.
//   - line queries (the errors preset, custom kind "lines") stream the matching
//     rows, classify them in Go, and compress them into templates grouped by
//     stream, each with a count, first/last seen and one redacted sample. The
//     groups are ranked and capped (count and characters) before they reach
//     the LLM, and the finding says how much was left out.
//
// The source also reports silent streams: namespaces and units that logged
// over the lookback period and wrote nothing in the window. Every number and
// severity is decided here, in Go.
package victorialogs

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/skandertajine/digestron/internal/config"
	"github.com/skandertajine/digestron/internal/digest"
	"github.com/skandertajine/digestron/internal/source"
)

func init() {
	source.Register("victorialogs", New)
}

const (
	defaultMaxRows   = 20000
	defaultMaxGroups = 30
	defaultMaxChars  = 6000
	detailSize       = 10
	// maxStatsRows bounds a stats answer; a breakdown is cut to detailSize
	// on the server, the silent-stream listing is one row per stream.
	maxStatsRows = 5000
)

type Config struct {
	URL         string        `koanf:"url"`
	Username    string        `koanf:"username"`
	Password    config.Secret `koanf:"password"`
	BearerToken config.Secret `koanf:"bearer_token"`
	// MaxRows caps the rows one line query reads. Past it the finding's
	// omitted.unread says how many matching lines were never classified.
	MaxRows int `koanf:"max_rows"`
	// MaxGroups and MaxChars cap the log groups this source hands to the
	// LLM, across all its line queries.
	MaxGroups int `koanf:"max_groups"`
	MaxChars  int `koanf:"max_chars"`
	// ExcludeNamespaces are never queried, whatever the query: a defensive
	// fence for namespaces whose logs must not reach an LLM.
	ExcludeNamespaces []string `koanf:"exclude_namespaces"`
	// TrustedNetworks: addresses an ssh login is expected from (IPv4 CIDRs
	// or addresses; IPv6 entries are matched as address prefixes).
	TrustedNetworks []string      `koanf:"trusted_networks"`
	Probes          ProbeConfig   `koanf:"probes"`
	Silent          SilentConfig  `koanf:"silent"`
	Queries         []QueryConfig `koanf:"queries"`
}

// ProbeConfig excludes health checks from the HTTP presets.
type ProbeConfig struct {
	ClientIPs  []string `koanf:"client_ips"`  // IPv4/IPv6 addresses or IPv4 CIDRs
	UserAgents []string `koanf:"user_agents"` // case-insensitive substrings
}

type SilentConfig struct {
	Enabled  bool          `koanf:"enabled"`
	Name     string        `koanf:"name"`
	Lookback time.Duration `koanf:"lookback"`
	// MinExpected skips streams too quiet for silence to mean anything: a
	// stream is reported only if it averaged at least this many lines per
	// window over the lookback (a daily cron job is silent 23 hours a day).
	MinExpected int `koanf:"min_expected"`
	// Ignore lists glob patterns (path.Match) matched against the scope
	// (namespace, unit, service) and against node/scope; added to the
	// built-in list of ephemeral units.
	Ignore   []string          `koanf:"ignore"`
	Severity digest.Thresholds `koanf:"severity"`
}

type QueryConfig struct {
	Preset   string            `koanf:"preset"`
	Name     string            `koanf:"name"`
	Severity digest.Thresholds `koanf:"severity"`
	// Filter is the LogsQL filter of a custom query; with a preset it is
	// ANDed to the preset's filter (e.g. "-namespace:arc-runners").
	Filter string `koanf:"filter"`
	// Custom queries only.
	Kind  string   `koanf:"kind"`  // lines | stats
	Pipes string   `koanf:"pipes"` // stats: LogsQL pipes before counting
	By    []string `koanf:"by"`    // stats: breakdown fields
}

var (
	plainField = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)
	v6Prefix   = regexp.MustCompile(`^[0-9a-fA-F:]+$`)
)

// defaultSilentIgnore lists units that exist for one session or one run.
var defaultSilentIgnore = []string{"session-*.scope", "run-*.scope", "user@*.service", "user-runtime-dir@*.service"}

type query struct {
	title string
	preset
}

type Source struct {
	name   string
	client *client
	cfg    Config
	// base is ANDed to every query: the namespace fence.
	base    string
	probe   string
	queries []query
}

func New(name string, settings map[string]any) (digest.Source, error) {
	cfg := Config{
		MaxRows: defaultMaxRows, MaxGroups: defaultMaxGroups, MaxChars: defaultMaxChars,
		Silent: SilentConfig{
			Enabled: true, Name: "silent log streams", Lookback: 7 * 24 * time.Hour,
			MinExpected: 10, Severity: digest.Thresholds{Warning: 1},
		},
	}
	if err := config.DecodeSettings(settings, &cfg); err != nil {
		return nil, err
	}
	if cfg.URL == "" {
		return nil, fmt.Errorf("url is required")
	}
	if len(cfg.Queries) == 0 && !cfg.Silent.Enabled {
		return nil, fmt.Errorf("at least one query is required")
	}
	if cfg.MaxRows <= 0 || cfg.MaxGroups <= 0 || cfg.MaxChars <= 0 {
		return nil, fmt.Errorf("max_rows, max_groups and max_chars must be positive")
	}
	if cfg.Silent.Enabled && cfg.Silent.Lookback <= 0 {
		return nil, fmt.Errorf("silent.lookback must be positive")
	}

	s := &Source{
		name: name,
		cfg:  cfg,
		client: &client{url: strings.TrimSuffix(cfg.URL, "/"), username: cfg.Username,
			password: cfg.Password, bearer: cfg.BearerToken},
		base: namespaceFence(cfg.ExcludeNamespaces),
	}
	var err error
	if s.probe, err = probeFilter(cfg.Probes); err != nil {
		return nil, err
	}
	trusted, err := trustedFilter(cfg.TrustedNetworks)
	if err != nil {
		return nil, err
	}
	for i, qc := range cfg.Queries {
		q, err := resolve(qc)
		if err != nil {
			return nil, fmt.Errorf("queries[%d]: %w", i, err)
		}
		q.pipes = strings.ReplaceAll(q.pipes, "{{trusted}}", trusted)
		s.queries = append(s.queries, q)
	}
	return s, nil
}

func resolve(qc QueryConfig) (query, error) {
	var q query
	switch {
	case qc.Preset != "":
		p, err := lookupPreset(qc.Preset)
		if err != nil {
			return q, err
		}
		q = query{title: p.title, preset: p}
		if qc.Name != "" {
			q.title = qc.Name
		}
		if qc.Filter != "" {
			q.filter = "(" + q.filter + ") (" + qc.Filter + ")"
		}
	case qc.Filter != "":
		if qc.Name == "" {
			return q, fmt.Errorf("custom queries need a name")
		}
		q = query{title: qc.Name, preset: preset{filter: qc.Filter, pipes: qc.Pipes}}
		switch qc.Kind {
		case "lines":
			q.kind = kindLines
		case "stats", "":
			q.kind = kindStats
			if len(qc.By) > 0 {
				q.breakdowns = []breakdown{{by: qc.By}}
			}
		default:
			return q, fmt.Errorf("kind %q: want lines or stats", qc.Kind)
		}
	default:
		return q, fmt.Errorf("either preset or filter is required")
	}
	if qc.Severity != (digest.Thresholds{}) {
		q.thresholds = qc.Severity
	}
	return q, nil
}

func namespaceFence(ns []string) string {
	if len(ns) == 0 {
		return ""
	}
	quoted := make([]string, len(ns))
	for i, n := range ns {
		quoted[i] = strconv.Quote(n)
	}
	return " -namespace:in(" + strings.Join(quoted, ", ") + ")"
}

// probeFilter excludes health checks by client address and user agent. It
// runs after a preset's pipes, which name the fields ClientHost and
// user_agent whatever the log format.
func probeFilter(p ProbeConfig) (string, error) {
	var parts []string
	for _, v := range p.ClientIPs {
		cond, err := addrCondition("ClientHost", v)
		if err != nil {
			return "", fmt.Errorf("probes.client_ips: %w", err)
		}
		parts = append(parts, "-"+cond)
	}
	if len(p.UserAgents) > 0 {
		alts := make([]string, len(p.UserAgents))
		for i, ua := range p.UserAgents {
			alts[i] = regexp.QuoteMeta(ua)
		}
		parts = append(parts, "-user_agent:~"+strconv.Quote("(?i)"+strings.Join(alts, "|")))
	}
	if len(parts) == 0 {
		return "", nil
	}
	return " | filter " + strings.Join(parts, " "), nil
}

// trustedFilter excludes the trusted networks from the extracted ip field.
// Defaults to the private, loopback and link-local ranges.
func trustedFilter(nets []string) (string, error) {
	if len(nets) == 0 {
		nets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fe80:", "fc", "fd", "::1"}
	}
	var parts []string
	for _, n := range nets {
		cond, err := addrCondition("ip", n)
		if err != nil {
			return "", fmt.Errorf("trusted_networks: %w", err)
		}
		parts = append(parts, "-"+cond)
	}
	return strings.Join(parts, " "), nil
}

// addrCondition matches a field against an IPv4 CIDR or address, an IPv6
// address, or (anything with a colon or a bare hex prefix) an IPv6 prefix.
func addrCondition(field, v string) (string, error) {
	if pfx, err := netip.ParsePrefix(v); err == nil && pfx.Addr().Is4() {
		return field + ":ipv4_range(" + pfx.Masked().String() + ")", nil
	}
	if a, err := netip.ParseAddr(v); err == nil {
		if a.Is4() {
			return field + ":ipv4_range(" + a.String() + "/32)", nil
		}
		return field + ":=" + strconv.Quote(a.String()), nil
	}
	if v6Prefix.MatchString(v) {
		return field + `:~` + strconv.Quote("(?i)^"+regexp.QuoteMeta(v)), nil
	}
	return "", fmt.Errorf("%q is not an IPv4 CIDR, an address or an IPv6 prefix", v)
}

func (s *Source) Name() string { return s.name }

// window renders the time filter: half-open, so back-to-back runs never
// count a line twice.
func window(from, to time.Time) string {
	return "_time:[" + from.UTC().Format(time.RFC3339Nano) + ", " + to.UTC().Format(time.RFC3339Nano) + ")"
}

func (s *Source) where(w digest.Window, filter string) string {
	return window(w.From, w.To) + " (" + filter + ")" + s.base
}

// Collect runs every query even after one fails, then the silent-stream
// check. Line groups are capped across the whole source at the end.
func (s *Source) Collect(ctx context.Context, w digest.Window) ([]digest.Finding, error) {
	var (
		findings []*digest.Finding
		lineFs   []*digest.Finding
		errs     []error
		total    = len(s.queries)
	)
	for _, q := range s.queries {
		var (
			f   digest.Finding
			err error
		)
		if q.kind == kindLines {
			f, err = s.runLines(ctx, q, w)
		} else {
			f, err = s.runStats(ctx, q, w)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("query %q: %w", q.title, err))
			continue
		}
		findings = append(findings, &f)
		if q.kind == kindLines {
			lineFs = append(lineFs, &f)
		}
	}
	capGroups(lineFs, s.cfg.MaxGroups, s.cfg.MaxChars)

	if s.cfg.Silent.Enabled {
		total++
		f, err := s.silent(ctx, w)
		if err != nil {
			errs = append(errs, fmt.Errorf("query %q: %w", s.cfg.Silent.Name, err))
		} else {
			findings = append(findings, &f)
		}
	}

	out := make([]digest.Finding, len(findings))
	for i, f := range findings {
		out[i] = *f
	}
	return out, source.QueryErrors(total, errs)
}

// lineFields are the only fields a line query fetches: the text, the time
// and the labels that place a line, nothing else of a wide JSON entry.
const lineFields = "_time, _msg, msg, message, log, err, error, grpc.error, exception, level, source, node, namespace, container, pod, app, unit, priority, service, file"

func (s *Source) runLines(ctx context.Context, q query, w digest.Window) (digest.Finding, error) {
	where := s.where(w, q.filter)
	matched, err := s.client.count(ctx, where)
	if err != nil {
		return digest.Finding{}, err
	}

	g := newGrouper()
	read := 0
	scopes := map[string]int{}
	excluded := map[string]bool{}
	for _, ns := range s.cfg.ExcludeNamespaces {
		excluded[ns] = true
	}
	logsql := where + " | fields " + lineFields + " | sort by (_time desc) | limit " + strconv.Itoa(s.cfg.MaxRows)
	_, err = s.client.query(ctx, logsql, func(r row) bool {
		read++ // skipped rows never reach here
		if excluded[r["namespace"]] {
			return true // the server fence already applies; never trust one layer
		}
		sev, ok := digest.SeverityInfo, true
		if q.classify != nil {
			sev, ok = q.classify(r)
		}
		if !ok {
			return true
		}
		at, _ := time.Parse(time.RFC3339Nano, r["_time"])
		scope := r.scope()
		g.add(r["node"], scope, r.message(), sev, at)
		scopes[streamKey(r["node"], scope)]++
		return true
	})
	if err != nil {
		return digest.Finding{}, err
	}

	f := digest.Finding{
		Source:   s.name,
		Title:    q.title,
		Count:    g.lines,
		Severity: digest.Score(g.lines, q.thresholds),
		Groups:   g.list(),
		Details:  topN(scopes, detailSize),
	}
	// Unread: beyond max_rows, plus rows over maxLine that were skipped on
	// the wire. Both matched the filter and were never classified.
	if unread := matched - read; unread > 0 {
		f.Omitted = &digest.LogOmitted{Unread: unread}
	}
	return f, nil
}

func streamKey(node, scope string) string {
	if node == "" {
		return scope
	}
	return node + "/" + scope
}

func topN(m map[string]int, n int) map[string]int {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	out := make(map[string]int, len(keys))
	for _, k := range keys {
		out[k] = m[k]
	}
	return out
}

func (s *Source) runStats(ctx context.Context, q query, w digest.Window) (digest.Finding, error) {
	logsql := s.where(w, q.filter)
	if q.pipes != "" {
		logsql += " " + strings.TrimSpace(q.pipes)
	}
	if q.probes {
		logsql += s.probe
	}
	count, err := s.client.count(ctx, logsql)
	if err != nil {
		return digest.Finding{}, err
	}
	f := digest.Finding{Source: s.name, Title: q.title, Count: count}

	top := 0
	for i, b := range q.breakdowns {
		by := strings.Join(quoteFields(b.by), ", ")
		rows, err := s.client.stats(ctx, logsql+" | stats by ("+by+") count() c | sort by (c desc) | limit "+strconv.Itoa(detailSize), maxStatsRows)
		if err != nil {
			return digest.Finding{}, err
		}
		for _, r := range rows {
			n, err := atoi(r["c"])
			if err != nil {
				return digest.Finding{}, err
			}
			vals := make([]string, 0, len(b.by))
			for _, field := range b.by {
				if v := r[field]; v != "" {
					vals = append(vals, v)
				}
			}
			if len(vals) == 0 {
				continue // the field was not extracted from these lines
			}
			if f.Details == nil {
				f.Details = map[string]int{}
			}
			f.Details[b.prefix+strings.Join(vals, "/")] += n
			if i == 0 && n > top {
				top = n
			}
		}
	}
	score := count
	if q.scoreTop {
		score = top
	}
	f.Severity = digest.Score(score, q.thresholds)
	return f, nil
}

func quoteFields(fs []string) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		if plainField.MatchString(f) {
			out[i] = f
		} else {
			out[i] = strconv.Quote(f)
		}
	}
	return out
}

// Check runs a trivial stats query: it proves the query path the digest
// uses answers, which a /health probe behind an ingress does not.
func (s *Source) Check(ctx context.Context) error {
	_, err := s.client.count(ctx, "_time:5m")
	return err
}
