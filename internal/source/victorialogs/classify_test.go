package victorialogs

import (
	"regexp"
	"testing"

	"github.com/skandertajine/digestron/internal/digest"
)

func pod(msg string) row {
	return row{"source": "pod", "namespace": "ns", "container": "c", "_msg": msg}
}

func journal(priority, msg string) row {
	return row{"source": "journal", "unit": "x.service", "priority": priority, "_msg": msg}
}

// Every line here comes from the homelab's VictoriaLogs or the formats it
// will soon ingest. The negative half matters as much: each one is noise an
// hourly digest must not page on.
var classifyCases = []struct {
	name string
	r    row
	sel  bool
	sev  digest.Severity
}{
	// Selected.
	{"journal err", journal("error", "Failed to start host-sync.service - Sync host config."), true, digest.SeverityWarning},
	{"journal crit", journal("crit", "disk failure"), true, digest.SeverityCritical},
	{"journal emerg", journal("emerg", "system is going down"), true, digest.SeverityCritical},
	{"logfmt level=error", pod(`time="2026-12-10T20:44:12Z" level=error msg="failed to watch oom events" error=nil`), true, digest.SeverityWarning},
	{"logfmt level=fatal", pod(`level=fatal msg="cannot bind :8080"`), true, digest.SeverityCritical},
	{"json level error", pod(`{"level":"error","msg":"upstream timed out"}`), true, digest.SeverityWarning},
	{"unpacked json level field", row{"source": "pod", "namespace": "argocd", "_msg": "missing _msg field; see https://docs", "level": "error", "msg": "finished call", "grpc.error": "EOF"}, true, digest.SeverityWarning},
	{"home assistant ERROR", pod("\x1b[31m2026-12-10 21:43:54.485 ERROR (MainThread) [habluetooth.scanner] hci0: Failed to force stop scanner\x1b[0m"), true, digest.SeverityWarning},
	{"postgres FATAL", pod("2026-12-10 20:22:38.455 UTC [752094] FATAL:  password authentication failed for user \"n8n\""), true, digest.SeverityCritical},
	{"klog E line", pod(`E1210 20:29:01.705045       1 reflector.go:227] "Failed to watch" err="failed to list"`), true, digest.SeverityWarning},
	{"go panic", pod("panic: runtime error: invalid memory address or nil pointer dereference"), true, digest.SeverityCritical},
	{"python traceback", pod("Traceback (most recent call last):"), true, digest.SeverityWarning},
	{"oomkilled at info", pod(`level=info msg="container restarted" reason=OOMKilled`), true, digest.SeverityCritical},
	{"crashloop", pod("Back-off restarting failed container: CrashLoopBackOff"), true, digest.SeverityCritical},
	{"kernel segfault", row{"source": "syslog", "service": "kernel", "_msg": "app[1234]: segfault at 0 ip 00007f sp 00007ffc error 4"}, true, digest.SeverityCritical},
	{"out of memory", row{"source": "file", "file": "/var/log/kern.log", "_msg": "Out of memory: Killed process 1234 (java)"}, true, digest.SeverityCritical},
	{"nginx error log", row{"source": "file", "service": "nginx", "_msg": "2026/12/10 21:00:01 [error] 12#12: *3 connect() failed (111: Connection refused) while connecting to upstream"}, true, digest.SeverityWarning},
	{"nginx crit", row{"source": "file", "service": "nginx", "_msg": "2026/12/10 21:00:01 [crit] 12#12: SSL_do_handshake() failed"}, true, digest.SeverityCritical},
	{"bare ERROR token", pod("upload ERROR: bucket unreachable"), true, digest.SeverityWarning},

	// Not selected.
	{"journal warning (ufw)", journal("warning", "[UFW BLOCK] IN=enp7s0 SRC=192.168.0.27 DST=239.255.255.250"), false, digest.SeverityInfo},
	{"journal info mentioning error", journal("info", "Failed to start foo: error 1"), false, digest.SeverityInfo},
	{"error=nil", pod("request done status=200 error=nil"), false, digest.SeverityInfo},
	{"errors=0", pod("sync finished: ERROR count errors=0"), false, digest.SeverityInfo},
	{"0 errors", pod("compiled 42 files, ERROR summary: 0 errors"), false, digest.SeverityInfo},
	{"json error null", pod(`report ERROR field {"error": null}`), false, digest.SeverityInfo},
	{"camel-case dnsError null", pod(`[WORKER 2026-12-10 20:10:08Z INFO JobExtension]   "dnsError": null`), false, digest.SeverityInfo},
	{"info line quoting ERROR", pod(`level=info msg="retrying after ERROR from upstream"`), false, digest.SeverityInfo},
	{"debug counters with _ERROR names", pod("\x1b[36m2026-12-10 21:31:14.108 DEBUG (MainThread) [bellows] ezsp_counters: [ASH_OVERFLOW_ERROR = 0, ASH_FRAMING_ERROR = 0]\x1b[0m"), false, digest.SeverityInfo},
	{"lowercase error word", pod("retrying after a transient error"), false, digest.SeverityInfo},
	{"JS RangeError", pod("RangeError: offset is out of bounds"), false, digest.SeverityInfo},
	{"klog info line", pod(`I1210 20:30:47.713735    1849 scope.go:122] "RemoveContainer" containerID="ac6f"`), false, digest.SeverityInfo},
	{"unpacked json info", row{"source": "pod", "namespace": "argocd", "_msg": "missing _msg field", "level": "info", "msg": "error count reset"}, false, digest.SeverityInfo},
	{"nginx access 500 is not an error line", row{"source": "file", "service": "nginx", "_msg": `1.2.3.4 - - [10/Dec/2026:20:31:22 +0000] "GET / HTTP/1.1" 500 17 "-" "curl"`}, false, digest.SeverityInfo},
}

func TestClassifyError(t *testing.T) {
	for _, tc := range classifyCases {
		t.Run(tc.name, func(t *testing.T) {
			sev, sel := classifyError(tc.r)
			if sel != tc.sel || sev != tc.sev {
				t.Errorf("classifyError(%q) = %s, %v; want %s, %v", tc.r.message(), sev, sel, tc.sev, tc.sel)
			}
		})
	}
}

// The LogsQL side must be a superset of the Go side: a line Go would keep
// but the server filter drops is never seen. Checked here with Go's RE2,
// which is the engine VictoriaLogs uses for ~"..." filters.
func TestErrorRegexpCoversSelectedLines(t *testing.T) {
	re := regexp.MustCompile(errorRegexp)
	for _, tc := range classifyCases {
		if !tc.sel || tc.r["source"] == "journal" || tc.r["level"] != "" {
			continue // journal goes by priority, unpacked rows by the level field
		}
		if !re.MatchString(tc.r["_msg"]) {
			t.Errorf("%s: selected in Go but not matched by the LogsQL regexp: %q", tc.name, tc.r["_msg"])
		}
	}
}

func TestMessageFromUnpackedJSON(t *testing.T) {
	r := row{"_msg": "missing _msg field; see https://docs.victoriametrics.com/", "msg": "finished call",
		"grpc.error": "failed to list refs: EOF", "level": "error"}
	if got, want := r.message(), "finished call grpc.error=failed to list refs: EOF"; got != want {
		t.Errorf("message() = %q, want %q", got, want)
	}
	raw := row{"_msg": `{"level":"error","message":"db down","err":"dial tcp: refused"}`}
	if got, want := raw.message(), "db down err=dial tcp: refused"; got != want {
		t.Errorf("message() of a JSON _msg = %q, want %q", got, want)
	}
}

func TestScope(t *testing.T) {
	for _, tc := range []struct {
		r    row
		want string
	}{
		{row{"source": "pod", "namespace": "n8n", "container": "postgres"}, "n8n/postgres"},
		{row{"source": "journal", "unit": "k3s.service"}, "k3s.service"},
		{row{"source": "journal"}, "kernel"},
		{row{"source": "file", "service": "nginx", "file": "/var/log/nginx/error.log"}, "nginx"},
		{row{"source": "file", "file": "/var/log/fail2ban.log"}, "/var/log/fail2ban.log"},
	} {
		if got := tc.r.scope(); got != tc.want {
			t.Errorf("scope(%v) = %q, want %q", tc.r, got, tc.want)
		}
	}
}
