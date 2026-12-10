package victorialogs

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skandertajine/digestron/internal/digest"
)

var testWindow = digest.Window{
	From: time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC),
	To:   time.Date(2026, 12, 10, 21, 0, 0, 0, time.UTC),
}

// fakeVL answers LogsQL queries by shape, the way the source issues them,
// and records every query it was sent.
type fakeVL struct {
	mu      sync.Mutex
	queries []string
	auth    []string
	answer  func(q string) (status int, body string)
}

func (f *fakeVL) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/select/logsql/query" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	q := r.FormValue("query")
	f.mu.Lock()
	f.queries = append(f.queries, q)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.mu.Unlock()
	status, body := f.answer(q)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func (f *fakeVL) sent(substr string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, q := range f.queries {
		if strings.Contains(q, substr) {
			out = append(out, q)
		}
	}
	return out
}

func newSource(t *testing.T, url string, settings map[string]any) *Source {
	t.Helper()
	settings["url"] = url
	s, err := New("vl", settings)
	if err != nil {
		t.Fatal(err)
	}
	return s.(*Source)
}

func jsonl(lines ...string) string { return strings.Join(lines, "\n") + "\n" }

// Realistic rows of the errors preset, as VictoriaLogs streams them back
// after `| fields ...`. The LogsQL filter is a coarse superset, so some
// candidates are noise the Go classifier must drop.
var errorRows = jsonl(
	// kept
	`{"_time":"2026-12-10T20:22:38.455Z","_msg":"2026-12-10 20:22:38.455 UTC [752094] FATAL:  terminating connection due to administrator command","source":"pod","node":"n1","namespace":"n8n","container":"postgres","pod":"n8n-postgres-0"}`,
	`{"_time":"2026-12-10T20:23:38.455Z","_msg":"2026-12-10 20:23:38.455 UTC [752100] FATAL:  terminating connection due to administrator command","source":"pod","node":"n1","namespace":"n8n","container":"postgres","pod":"n8n-postgres-0"}`,
	`{"_time":"2026-12-10T20:44:58.142Z","_msg":"E1210 20:44:58.142868       1 reflector.go:227] \"Failed to watch\" err=\"failed to list *v1.VolumeSnapshotContent\"","source":"pod","node":"n1","namespace":"kube-system","container":"csi-snapshotter","pod":"csi-snapshotter-7d4b9c6f5d-x2x9q"}`,
	`{"_time":"2026-12-10T20:10:00Z","_msg":"missing _msg field; see https://docs.victoriametrics.com/victorialogs/keyconcepts/#message-field","level":"error","msg":"finished call","grpc.error":"failed to list refs: EOF","source":"pod","node":"n1","namespace":"argocd","container":"repo-server"}`,
	`{"_time":"2026-12-10T20:30:00Z","_msg":"Failed to start host-sync.service - Sync host config (ufw, sysctl) from git.","priority":"error","source":"journal","node":"n2","unit":"init.scope"}`,
	`{"_time":"2026-12-10T20:31:00Z","_msg":"contact form failed ERROR smtp refused for jane.doe@example.com +33 6 12 34 56 78","source":"pod","node":"n1","namespace":"portfolio","container":"web"}`,
	// dropped by the classifier
	`{"_time":"2026-12-10T20:10:08Z","_msg":"[WORKER 2026-12-10 20:10:08Z INFO JobExtension]   \"dnsError\": null","source":"pod","node":"n3","namespace":"arc-runners","container":"runner"}`,
	`{"_time":"2026-12-10T20:11:00Z","_msg":"sync ok ERROR budget: errors=0","source":"pod","node":"n3","namespace":"sre","container":"ui"}`,
	`{"_time":"2026-12-10T20:12:00Z","_msg":"level=info msg=\"retrying after ERROR from upstream\"","source":"pod","node":"n3","namespace":"sre","container":"ui"}`,
	// excluded namespace that slipped past the server fence
	`{"_time":"2026-12-10T20:13:00Z","_msg":"ERROR could not reconcile account 12345","source":"pod","node":"n1","namespace":"finances","container":"app"}`,
)

func TestCollectErrorsPreset(t *testing.T) {
	vl := &fakeVL{answer: func(q string) (int, string) {
		switch {
		case strings.HasSuffix(q, "| stats count() c"):
			return 200, `{"c":"12"}` + "\n" // 10 streamed + 2 beyond max_rows
		case strings.Contains(q, "| fields "):
			return 200, errorRows
		}
		return 400, "unexpected query"
	}}
	srv := httptest.NewServer(vl)
	defer srv.Close()

	s := newSource(t, srv.URL, map[string]any{
		"username":           "reader",
		"password":           "s3cretpass",
		"exclude_namespaces": []any{"finances", "budget"},
		"silent":             map[string]any{"enabled": false},
		"queries":            []any{map[string]any{"preset": "errors", "severity": map[string]any{"warning": 1, "critical": 6}}},
	})
	findings, err := s.Collect(context.Background(), testWindow)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	f := findings[0]
	if f.Title != "platform errors" || f.Count != 6 {
		t.Errorf("finding %q count = %d, want 6 errors kept out of 10 rows", f.Title, f.Count)
	}
	if f.Severity != digest.SeverityCritical {
		t.Errorf("severity = %s, want critical (6 >= 6)", f.Severity)
	}
	if f.Omitted == nil || f.Omitted.Unread != 2 {
		t.Errorf("omitted = %+v, want 2 unread lines (12 matched, 10 read)", f.Omitted)
	}
	if len(f.Groups) != 5 {
		t.Fatalf("groups = %d, want 5 (the two postgres lines fold): %+v", len(f.Groups), f.Groups)
	}
	first := f.Groups[0]
	if first.Severity != digest.SeverityCritical || first.Count != 2 || first.Scope != "n8n/postgres" || first.Node != "n1" {
		t.Errorf("top group = %+v, want the 2 postgres FATALs", first)
	}
	if !first.FirstSeen.Equal(time.Date(2026, 12, 10, 20, 22, 38, 455e6, time.UTC)) {
		t.Errorf("first seen = %s", first.FirstSeen)
	}
	for _, g := range f.Groups {
		if strings.Contains(g.Scope, "finances") || strings.Contains(g.Scope, "arc-runners") || strings.Contains(g.Scope, "sre") {
			t.Errorf("group %+v should not have been selected", g)
		}
		if strings.Contains(g.Sample, "jane") || strings.Contains(g.Sample, "12 34 56") {
			t.Errorf("sample leaks personal data: %q", g.Sample)
		}
	}
	if f.Details["n1/n8n/postgres"] != 2 || f.Details["n2/init.scope"] != 1 {
		t.Errorf("details = %v", f.Details)
	}

	for _, q := range vl.queries {
		if !strings.HasPrefix(q, "_time:[2026-12-10T20:00:00Z, 2026-12-10T21:00:00Z) (") {
			t.Errorf("query does not start with the window: %s", q)
		}
		if !strings.Contains(q, `-namespace:in("finances", "budget")`) {
			t.Errorf("query lacks the namespace fence: %s", q)
		}
	}
	if rows := vl.sent("| fields "); len(rows) != 1 || !strings.HasSuffix(rows[0], "| sort by (_time desc) | limit 20000") {
		t.Errorf("row query = %v, want one, capped by max_rows", rows)
	}
	if !strings.HasPrefix(vl.auth[0], "Basic ") {
		t.Errorf("auth = %q, want basic", vl.auth[0])
	}
}

func TestCollectStatsPresets(t *testing.T) {
	cases := []struct {
		preset    string
		count     string
		buckets   map[string]string // breakdown field list -> JSON lines
		wantCount int
		wantSev   digest.Severity
		wantDet   map[string]int
		probes    bool
	}{
		{
			preset: "ufw_blocks", count: "591",
			buckets: map[string]string{
				"(src)": jsonl(`{"src":"192.168.0.52","c":"261"}`, `{"src":"203.0.113.7","c":"137"}`),
				"(dpt)": jsonl(`{"dpt":"46079","c":"432"}`),
			},
			wantCount: 591, wantSev: digest.SeverityWarning,
			wantDet: map[string]int{"192.168.0.52": 261, "203.0.113.7": 137, "dpt 46079": 432},
		},
		{
			// Scored on the busiest client: 708 from one address is a flood.
			preset: "http_client_errors", count: "718",
			buckets: map[string]string{
				"(ClientHost)":  jsonl(`{"ClientHost":"10.42.0.65","c":"708"}`, `{"ClientHost":"192.168.0.213","c":"10"}`),
				"(RequestHost)": jsonl(`{"RequestHost":"grafana.lab","c":"59"}`),
			},
			wantCount: 718, wantSev: digest.SeverityCritical, probes: true,
			wantDet: map[string]int{"10.42.0.65": 708, "192.168.0.213": 10, "host grafana.lab": 59},
		},
		{
			// 718 spread over 100 clients is a busy hour, not a burst.
			preset: "http_client_errors", count: "718",
			buckets: map[string]string{
				"(ClientHost)": jsonl(`{"ClientHost":"192.168.0.10","c":"8"}`),
			},
			wantCount: 718, wantSev: digest.SeverityInfo, probes: true,
			wantDet: map[string]int{"192.168.0.10": 8},
		},
		{
			preset: "http_errors", count: "79",
			buckets: map[string]string{
				"(KubernetesServiceNamespace, KubernetesServiceName)": jsonl(
					`{"KubernetesServiceNamespace":"open-webui","KubernetesServiceName":"comfyui-mac","c":"59"}`,
					`{"c":"3"}`), // unrouted requests: no service, no key
				"(DownstreamStatus)": jsonl(`{"DownstreamStatus":"502","c":"60"}`),
			},
			wantCount: 79, wantSev: digest.SeverityWarning, probes: true,
			wantDet: map[string]int{"open-webui/comfyui-mac": 59, "http 502": 60},
		},
		{
			preset: "fail2ban", count: "0", buckets: map[string]string{},
			wantCount: 0, wantSev: digest.SeverityInfo,
		},
	}
	for _, tc := range cases {
		t.Run(tc.preset, func(t *testing.T) {
			vl := &fakeVL{answer: func(q string) (int, string) {
				if strings.HasSuffix(q, "| stats count() c") {
					return 200, `{"c":"` + tc.count + `"}` + "\n"
				}
				for by, body := range tc.buckets {
					if strings.Contains(q, "| stats by "+by+" count() c | sort by (c desc) | limit 10") {
						return 200, body
					}
				}
				return 200, "" // a breakdown with no rows
			}}
			srv := httptest.NewServer(vl)
			defer srv.Close()
			s := newSource(t, srv.URL, map[string]any{
				"bearer_token": "tok-abcdefgh",
				"silent":       map[string]any{"enabled": false},
				"probes":       map[string]any{"client_ips": []any{"10.42.0.243", "10.43.0.0/16"}, "user_agents": []any{"Uptime-Kuma"}},
				"queries":      []any{map[string]any{"preset": tc.preset}},
			})
			fs, err := s.Collect(context.Background(), testWindow)
			if err != nil {
				t.Fatal(err)
			}
			f := fs[0]
			if f.Count != tc.wantCount || f.Severity != tc.wantSev {
				t.Errorf("count/severity = %d/%s, want %d/%s", f.Count, f.Severity, tc.wantCount, tc.wantSev)
			}
			if len(f.Details) != len(tc.wantDet) {
				t.Errorf("details = %v, want %v", f.Details, tc.wantDet)
			}
			for k, v := range tc.wantDet {
				if f.Details[k] != v {
					t.Errorf("details[%q] = %d, want %d (all: %v)", k, f.Details[k], v, f.Details)
				}
			}
			probe := `| filter -ClientHost:ipv4_range(10.42.0.243/32) -ClientHost:ipv4_range(10.43.0.0/16) -user_agent:~"(?i)Uptime-Kuma"`
			for _, q := range vl.queries {
				if got := strings.Contains(q, probe); got != tc.probes {
					t.Errorf("probe filter present = %v, want %v: %s", got, tc.probes, q)
				}
				if strings.Contains(q, "| fields") {
					t.Errorf("a stats preset must not fetch rows: %s", q)
				}
			}
			if vl.auth[0] != "Bearer tok-abcdefgh" {
				t.Errorf("auth = %q", vl.auth[0])
			}
		})
	}
}

func TestSilentStreams(t *testing.T) {
	// Lookback 7d, window 1h: a stream is expected to write count/168
	// lines per window.
	rows := jsonl(
		// active in the window: not silent
		`{"source":"journal","node":"n1","unit":"k3s.service","c":"40000","last":"2026-12-10T20:59:00Z"}`,
		// silent, ~119 lines expected per hour
		`{"source":"journal","node":"pi","unit":"cron.service","c":"20000","last":"2026-12-10T08:00:00Z"}`,
		// a namespace on two nodes, one pod moved: keyed cluster-wide, silent
		`{"source":"pod","node":"n1","namespace":"immich","c":"3000","last":"2026-12-09T10:00:00Z"}`,
		`{"source":"pod","node":"n2","namespace":"immich","c":"1000","last":"2026-12-10T18:00:00Z"}`,
		// a namespace that moved node and is active on the new one
		`{"source":"pod","node":"n1","namespace":"atlas","c":"5000","last":"2026-12-08T10:00:00Z"}`,
		`{"source":"pod","node":"n2","namespace":"atlas","c":"5000","last":"2026-12-10T20:30:00Z"}`,
		// a daily job: too quiet for its silence to mean anything
		`{"source":"journal","node":"n1","unit":"apt-daily-upgrade.service","c":"70","last":"2026-12-10T06:00:00Z"}`,
		// ephemeral and operator-ignored units
		`{"source":"journal","node":"pi","unit":"session-2455.scope","c":"9000","last":"2026-12-09T20:27:25Z"}`,
		`{"source":"pod","node":"n3","namespace":"arc-runners","c":"90000","last":"2026-12-09T20:27:25Z"}`,
		// kernel lines: no stream to name
		`{"source":"journal","node":"n1","c":"90000","last":"2026-12-09T20:27:25Z"}`,
	)
	vl := &fakeVL{answer: func(q string) (int, string) {
		if strings.Contains(q, "| stats by (source, node, namespace, unit, service) count() c, max(_time) last") {
			return 200, rows
		}
		return 400, "unexpected"
	}}
	srv := httptest.NewServer(vl)
	defer srv.Close()
	s := newSource(t, srv.URL, map[string]any{
		"silent": map[string]any{"ignore": []any{"arc-*"}, "lookback": "168h"},
	})
	fs, err := s.Collect(context.Background(), testWindow)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("findings = %d", len(fs))
	}
	f := fs[0]
	if f.Title != "silent log streams" || f.Count != 2 || f.Severity != digest.SeverityWarning {
		t.Fatalf("finding = %+v", f)
	}
	want := []digest.SilentStream{
		{Node: "pi", Scope: "cron.service", LastSeen: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC), Expected: 119},
		{Scope: "immich", LastSeen: time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC), Expected: 24},
	}
	for i, w := range want {
		g := f.Silent[i]
		if g.Node != w.Node || g.Scope != w.Scope || !g.LastSeen.Equal(w.LastSeen) || g.Expected != w.Expected {
			t.Errorf("silent[%d] = %+v, want %+v", i, g, w)
		}
	}
	if q := vl.queries[0]; !strings.HasPrefix(q, "_time:[2026-12-03T20:00:00Z, 2026-12-10T21:00:00Z)") {
		t.Errorf("silent query must span lookback + window: %s", q)
	}
}

// One broken query costs its own finding, not its neighbours'.
func TestCollectPartialFailure(t *testing.T) {
	vl := &fakeVL{answer: func(q string) (int, string) {
		if strings.Contains(q, "UFW BLOCK") {
			return 400, `{"error":"cannot parse query"}`
		}
		if strings.HasSuffix(q, "| stats count() c") {
			return 200, `{"c":"4"}` + "\n"
		}
		return 200, ""
	}}
	srv := httptest.NewServer(vl)
	defer srv.Close()
	s := newSource(t, srv.URL, map[string]any{
		"silent":  map[string]any{"enabled": false},
		"queries": []any{map[string]any{"preset": "ufw_blocks"}, map[string]any{"preset": "ssh_auth"}},
	})
	fs, err := s.Collect(context.Background(), testWindow)
	if err == nil || !strings.Contains(err.Error(), "1 of 2 queries failed") || !strings.Contains(err.Error(), "firewall blocked flows") {
		t.Errorf("err = %v, want the ufw query named as the one failure", err)
	}
	if len(fs) != 1 || fs[0].Title != "ssh auth failures" || fs[0].Count != 4 {
		t.Errorf("findings = %+v, want the ssh one", fs)
	}
}

// A row over maxLine is skipped without being buffered, and counted as
// unread; the stream goes on after it.
func TestLongLineSkipped(t *testing.T) {
	huge := `{"_time":"2026-12-10T20:00:00Z","_msg":"ERROR ` + strings.Repeat("x", maxLine+10) + `","source":"pod","namespace":"a"}`
	vl := &fakeVL{answer: func(q string) (int, string) {
		if strings.HasSuffix(q, "| stats count() c") {
			return 200, `{"c":"2"}` + "\n"
		}
		return 200, jsonl(huge, `{"_time":"2026-12-10T20:01:00Z","_msg":"panic: boom","source":"pod","namespace":"b","container":"c"}`)
	}}
	srv := httptest.NewServer(vl)
	defer srv.Close()
	s := newSource(t, srv.URL, map[string]any{
		"silent":  map[string]any{"enabled": false},
		"queries": []any{map[string]any{"preset": "errors"}},
	})
	fs, err := s.Collect(context.Background(), testWindow)
	if err != nil {
		t.Fatal(err)
	}
	if fs[0].Count != 1 || fs[0].Omitted == nil || fs[0].Omitted.Unread != 1 {
		t.Errorf("count = %d, omitted = %+v; want 1 kept and 1 unread", fs[0].Count, fs[0].Omitted)
	}
}

// A stream cut mid-row is a partial answer and must fail the query rather
// than pass for a complete count.
func TestTruncatedStreamFails(t *testing.T) {
	vl := &fakeVL{answer: func(q string) (int, string) {
		if strings.HasSuffix(q, "| stats count() c") {
			return 200, `{"c":"2"}` + "\n"
		}
		return 200, `{"_time":"2026-12-10T20:01:00Z","_msg":"panic: boom"}` + "\n" + `{"_time":"2026-12`
	}}
	srv := httptest.NewServer(vl)
	defer srv.Close()
	s := newSource(t, srv.URL, map[string]any{
		"silent":  map[string]any{"enabled": false},
		"queries": []any{map[string]any{"preset": "errors"}},
	})
	if _, err := s.Collect(context.Background(), testWindow); err == nil {
		t.Error("want an error on a cut stream")
	}
}

func TestContextCancellationStopsStream(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.FormValue("query"), "| stats count() c") {
			_, _ = w.Write([]byte(`{"c":"1000000"}` + "\n"))
			return
		}
		fl := w.(http.Flusher)
		for i := 0; ; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-release:
				return
			default:
			}
			fmt.Fprintf(w, `{"_time":"2026-12-10T20:01:00Z","_msg":"panic: boom %d","source":"pod","namespace":"b"}`+"\n", i)
			fl.Flush()
			time.Sleep(time.Millisecond)
		}
	}))
	defer srv.Close()
	defer close(release)
	s := newSource(t, srv.URL, map[string]any{
		"silent":  map[string]any{"enabled": false},
		"queries": []any{map[string]any{"preset": "errors"}},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := s.Collect(ctx, testWindow)
	if err == nil {
		t.Error("want an error from a cancelled collection")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("collection took %s after its context expired", d)
	}
}

func TestCheck(t *testing.T) {
	vl := &fakeVL{answer: func(q string) (int, string) {
		if q == "_time:5m | stats count() c" {
			return 200, `{"c":"42"}` + "\n"
		}
		return 400, "bad"
	}}
	srv := httptest.NewServer(vl)
	defer srv.Close()
	s := newSource(t, srv.URL, map[string]any{"queries": []any{map[string]any{"preset": "errors"}}})
	if err := s.Check(context.Background()); err != nil {
		t.Errorf("check: %v", err)
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	}))
	defer down.Close()
	s = newSource(t, down.URL, map[string]any{"queries": []any{map[string]any{"preset": "errors"}}})
	if err := s.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("check against a 401 = %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	cases := []struct {
		name     string
		settings map[string]any
		wantErr  string
	}{
		{"no url", map[string]any{"queries": []any{map[string]any{"preset": "errors"}}}, "url is required"},
		{"unknown preset", map[string]any{"url": "http://x", "queries": []any{map[string]any{"preset": "nope"}}}, "unknown preset"},
		{"custom without name", map[string]any{"url": "http://x", "queries": []any{map[string]any{"filter": "foo"}}}, "need a name"},
		{"custom bad kind", map[string]any{"url": "http://x", "queries": []any{map[string]any{"name": "n", "filter": "foo", "kind": "rows"}}}, "want lines or stats"},
		{"bad probe ip", map[string]any{"url": "http://x", "probes": map[string]any{"client_ips": []any{"pod-ip"}}, "queries": []any{map[string]any{"preset": "errors"}}}, "probes.client_ips"},
		{"bad trusted network", map[string]any{"url": "http://x", "trusted_networks": []any{"lan"}, "queries": []any{map[string]any{"preset": "errors"}}}, "trusted_networks"},
		{"zero caps", map[string]any{"url": "http://x", "max_groups": 0, "queries": []any{map[string]any{"preset": "errors"}}}, "must be positive"},
		{"nothing to do", map[string]any{"url": "http://x", "silent": map[string]any{"enabled": false}}, "at least one query"},
		{"silent only is fine", map[string]any{"url": "http://x"}, ""},
		{"custom lines", map[string]any{"url": "http://x", "queries": []any{map[string]any{"name": "oom", "kind": "lines", "filter": "OOMKilled"}}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New("vl", tc.settings)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestCustomStatsQueryAndPresetExtraFilter(t *testing.T) {
	vl := &fakeVL{answer: func(q string) (int, string) {
		if strings.HasSuffix(q, "| stats count() c") {
			return 200, `{"c":"3"}` + "\n"
		}
		if strings.Contains(q, "stats by (namespace)") {
			return 200, jsonl(`{"namespace":"immich","c":"3"}`)
		}
		return 200, ""
	}}
	srv := httptest.NewServer(vl)
	defer srv.Close()
	s := newSource(t, srv.URL, map[string]any{
		"silent": map[string]any{"enabled": false},
		"queries": []any{
			map[string]any{"name": "oom kills", "filter": "OOMKilled", "by": []any{"namespace"}, "severity": map[string]any{"warning": 1, "critical": 3}},
			map[string]any{"preset": "ssh_auth", "filter": "-node:raspberrypi"},
		},
	})
	fs, err := s.Collect(context.Background(), testWindow)
	if err != nil {
		t.Fatal(err)
	}
	if fs[0].Title != "oom kills" || fs[0].Severity != digest.SeverityCritical || fs[0].Details["immich"] != 3 {
		t.Errorf("custom finding = %+v", fs[0])
	}
	if len(vl.sent("(-node:raspberrypi)")) == 0 {
		t.Errorf("the extra filter must be ANDed to the preset: %v", vl.queries)
	}
}
