package victorialogs

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/skandertajine/digestron/internal/digest"
)

type kind int

const (
	// kindLines reads matching rows, classifies them in Go and compresses
	// them into templates: the groups the LLM summarizes.
	kindLines kind = iota
	// kindStats counts matching rows with LogsQL stats and breaks the count
	// down by fields; no row leaves the server.
	kindStats
)

// breakdown is one `stats by (...)` over the matching rows. Values of the by
// fields are joined with "/" into a detail key, behind prefix. The first
// breakdown of a security preset is by client IP, unprefixed, so the runner
// ranks those IPs as actors.
type breakdown struct {
	by     []string
	prefix string
}

// preset is a ready-made query: a LogsQL filter over the window, pipes that
// extract or unpack fields, and for stats presets the breakdowns. Every
// field is overridable or extendable from the configuration (name,
// severity, an extra filter ANDed in).
type preset struct {
	title      string
	kind       kind
	thresholds digest.Thresholds
	filter     string
	pipes      string // stats: applied before counting (extract, unpack, filter)
	breakdowns []breakdown
	// probes appends the health-probe exclusion (client IPs, user agents)
	// after pipes; the preset's pipes must yield ClientHost and user_agent.
	probes bool
	// scoreTop scores the severity on the largest bucket of the first
	// breakdown instead of the total: a flood from one client, not a busy
	// hour spread over many.
	scoreTop bool
	// classify is the Go half of a lines preset; nil keeps every row.
	classify func(row) (digest.Severity, bool)
}

// msgRegexp matches a regexp against the text of a line wherever it lives:
// _msg, or msg/message for a JSON entry VictoriaLogs unpacked into fields.
func msgRegexp(re string) string {
	q := strconv.Quote(re)
	return "(_msg:~" + q + " OR msg:~" + q + " OR message:~" + q + ")"
}

// errorRegexp is the coarse LogsQL side of classifyError: a superset of what
// Go keeps, so the rows that cross the wire are candidates only.
const errorRegexp = `(?i:level=["']?(err|error|fatal|panic|crit|critical)\b|"(level|severity)"\s*:\s*"(err|error|fatal|panic|crit|critical)")` +
	`|\b(ERROR|FATAL|CRITICAL|PANIC)\b|\[(error|crit|alert|emerg)\]|^[EF]\d{4} \d\d:` +
	`|panic: |Traceback \(most recent|OOMKilled|CrashLoopBackOff|segfault|(?i:out of memory)`

// combinedLog extracts the fields of an nginx/Apache combined access log
// line under the names traefik uses, so the probe filter fits both.
const combinedLog = `| extract "<ClientHost> - <_> [<_>] \"<RequestMethod> <RequestPath> <_>\" <DownstreamStatus> <_> \"<_>\" \"<user_agent>\""`

// traefikJSON unpacks a traefik JSON access log when the ingestion left it
// in _msg (VictoriaLogs' Loki API unpacks it already; then this is a no-op)
// and names the user agent the way the probe filter expects. The agent is
// only there when traefik is told to keep the User-Agent header.
const traefikJSON = `| unpack_json from _msg keep_original_fields | copy "request_User-Agent" as user_agent`

const sshUnits = `(unit:in("ssh.service", "sshd.service") OR service:in(ssh, sshd) OR app:sshd)`

// ipFrom extracts the peer address of an sshd line.
const ipFrom = `| extract_regexp "(from |rhost=)(?P<ip>[0-9A-Fa-f:.]{3,})"`

var presets = map[string]preset{
	// Errors across the platform: journald by priority, everything else by
	// level or content, classified in Go.
	"errors": {
		title:      "platform errors",
		kind:       kindLines,
		thresholds: digest.Thresholds{Warning: 10, Critical: 200},
		filter: `priority:in(emerg, alert, crit, error, err) OR (source:in(pod, file, syslog) (` +
			`level:~"(?i)^(err|error|fatal|panic|crit|critical|emerg|alert)$" OR ` + msgRegexp(errorRegexp) + `))`,
		classify: classifyError,
	},
	"ssh_auth": {
		title:      "ssh auth failures",
		kind:       kindStats,
		thresholds: digest.Thresholds{Warning: 3, Critical: 20},
		filter:     sshUnits + ` ("Failed password" OR "Invalid user" OR "authentication failure" OR "Failed publickey")`,
		pipes:      ipFrom,
		breakdowns: []breakdown{{by: []string{"ip"}}, {by: []string{"node"}, prefix: "node "}},
	},
	// A login accepted from outside the trusted networks; the range filter
	// is appended from the trusted_networks setting.
	"ssh_accepted_external": {
		title:      "ssh logins from outside the trusted networks",
		kind:       kindStats,
		thresholds: digest.Thresholds{Warning: 1, Critical: 1},
		filter:     sshUnits + ` "Accepted"`,
		pipes:      ipFrom + ` | filter ip:* {{trusted}}`,
		breakdowns: []breakdown{{by: []string{"ip"}}, {by: []string{"node"}, prefix: "node "}},
	},
	// Bans only: an Unban is the ban expiring, not a new event.
	"fail2ban": {
		title:      "fail2ban bans",
		kind:       kindStats,
		thresholds: digest.Thresholds{Warning: 1, Critical: 5},
		filter:     `(unit:fail2ban.service OR service:fail2ban OR file:~"fail2ban") Ban`,
		pipes:      `| extract_regexp "\\[(?P<jail>[^\\]]+)\\]\\s+Ban (?P<ip>[0-9A-Fa-f:.]{3,})"`,
		breakdowns: []breakdown{{by: []string{"ip"}}, {by: []string{"jail"}, prefix: "jail "}},
	},
	// Directed firewall blocks: multicast and broadcast destinations (SSDP,
	// mDNS, LAN broadcasts) are excluded, they are noise by construction.
	"ufw_blocks": {
		title:      "firewall blocked flows",
		kind:       kindStats,
		thresholds: digest.Thresholds{Warning: 200, Critical: 2000},
		filter:     `"UFW BLOCK" -_msg:~"DST=(22[4-9]|23[0-9]|255)\\.|DST=[0-9.]+\\.255 |DST=ff0"`,
		pipes:      `| extract "SRC=<src> " | extract "DPT=<dpt> "`,
		breakdowns: []breakdown{{by: []string{"src"}}, {by: []string{"dpt"}, prefix: "dpt "}},
	},
	// The Pi's public nginx, shipped as files (source=file, service or file
	// label naming nginx): access lines answered 4xx/5xx.
	"nginx_public": {
		title:      "public edge http errors",
		kind:       kindStats,
		thresholds: digest.Thresholds{Warning: 20, Critical: 200},
		filter:     `source:in(file, syslog) (service:~"nginx" OR file:~"nginx" OR app:~"nginx")`,
		pipes:      combinedLog + ` | filter DownstreamStatus:>=400`,
		probes:     true,
		breakdowns: []breakdown{{by: []string{"ClientHost"}}, {by: []string{"DownstreamStatus"}, prefix: "http "}},
	},
	// Server-side failures behind the ingress, per backend service: the one
	// request log every app has, even those that log nothing themselves.
	"http_errors": {
		title:      "ingress 5xx/429 by service",
		kind:       kindStats,
		thresholds: digest.Thresholds{Warning: 20, Critical: 200},
		filter:     `namespace:traefik`,
		pipes:      traefikJSON + ` | filter DownstreamStatus:>=500 OR DownstreamStatus:=429`,
		probes:     true,
		breakdowns: []breakdown{
			{by: []string{"KubernetesServiceNamespace", "KubernetesServiceName"}},
			{by: []string{"DownstreamStatus"}, prefix: "http "},
		},
	},
	// 401/403/404 floods: scored on the busiest client, so one scanner
	// hammering paths is a burst and a hundred users each missing a favicon
	// is not.
	"http_client_errors": {
		title:      "ingress 401/403/404 burst by client",
		kind:       kindStats,
		thresholds: digest.Thresholds{Warning: 100, Critical: 500},
		filter:     `namespace:traefik`,
		pipes:      traefikJSON + ` | filter DownstreamStatus:in(401, 403, 404)`,
		probes:     true,
		scoreTop:   true,
		breakdowns: []breakdown{
			{by: []string{"ClientHost"}},
			{by: []string{"RequestHost"}, prefix: "host "},
		},
	},
	// Failed logins as the common apps word them: Home Assistant, Grafana,
	// ArgoCD, Immich, Vaultwarden, Nextcloud, postgres.
	"app_login_failures": {
		title:      "application login failures",
		kind:       kindStats,
		thresholds: digest.Thresholds{Warning: 1, Critical: 10},
		filter: `source:pod ` + msgRegexp(`(?i)login attempt or request with invalid authentication|invalid (username|user name|login|credentials)`+
			`|(username|password) (is )?(incorrect|invalid)|incorrect password|wrong password|failed login|login failed|password authentication failed`),
		pipes:      `| extract_regexp "(?P<ip>\\b[0-9]{1,3}(\\.[0-9]{1,3}){3}\\b)"`,
		breakdowns: []breakdown{{by: []string{"ip"}}, {by: []string{"namespace"}, prefix: "ns "}},
	},
}

func lookupPreset(name string) (preset, error) {
	p, ok := presets[name]
	if !ok {
		return preset{}, fmt.Errorf("unknown preset %q (available: %s)", name, strings.Join(presetNames(), ", "))
	}
	return p, nil
}

func presetNames() []string {
	out := make([]string, 0, len(presets))
	for n := range presets {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
