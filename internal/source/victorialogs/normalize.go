package victorialogs

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

// maxTemplate caps a template, in bytes. Past this a line is a payload dump
// (a counter list, a stack frame), and its head is what identifies it.
const maxTemplate = 240

// masks are applied in order: the most specific shapes first, so a timestamp
// is masked whole before the number rule eats its digits one by one.
var masks = []struct {
	re   *regexp.Regexp
	repl string
}{
	// ANSI colour codes (Home Assistant, Python loggers on a TTY).
	{regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`), ""},
	// Timestamps: ISO 8601 / RFC 3339, nginx access logs, syslog, Go/Python
	// "2006/01/02 15:04:05", klog headers "E1210 20:29:01.705045".
	{regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2}| ?[A-Z]{3,4}\b)?`), "<ts>"},
	{regexp.MustCompile(`\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?`), "<ts>"},
	{regexp.MustCompile(`\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?`), "<ts>"},
	{regexp.MustCompile(`\b[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}\b`), "<ts>"},
	{regexp.MustCompile(`\b([IWEF])\d{4} \d{2}:\d{2}:\d{2}\.\d+`), "${1}<ts>"},
	{regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`), "<ts>"},
	// Single-quoted values are Python reprs of a value ('NoneType').
	{regexp.MustCompile(`'[^'\s][^']{0,80}'`), `'<v>'`},
	{regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`), "<uuid>"},
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`), "<email>"},
	// MAC addresses before IPv6, which they resemble.
	{regexp.MustCompile(`\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5,}\b`), "<mac>"},
	{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`), "<ip>"},
	// Hex identifiers (container ids, hashes, trace ids), with or without 0x.
	{regexp.MustCompile(`\b0x[0-9a-fA-F]+\b`), "<hex>"},
	{regexp.MustCompile(`\b[0-9a-f]{12,}\b`), "<hex>"},
	// Durations: Go-style compounds (1h2m3.5s) and single units.
	{regexp.MustCompile(`\b(?:\d+(?:\.\d+)?(?:h|m|s|ms|us|µs|ns)){2,}\b`), "<dur>"},
	{regexp.MustCompile(`\b\d+(?:\.\d+)?\s?(?:ms|us|µs|ns|s|sec|secs|seconds|minutes|min|h|hours)\b`), "<dur>"},
}

var (
	// podSuffix matches the generated tail of a pod name: a ReplicaSet hash
	// plus a pod id (web-7d4b9c6f5d-x2x9q) or a DaemonSet/Job id alone
	// (alloy-g99vk). Both are lowercase alphanumerics; maskPodSuffix wants a
	// digit somewhere in the tail, which keeps words like kube-proxy intact
	// (and misses the rare all-letter DaemonSet id).
	podSuffix = regexp.MustCompile(`\b([a-z][a-z0-9]*(?:-[a-z0-9]+)*?)((?:-[a-z0-9]{6,10})?-[a-z0-9]{5})\b`)
	// quotedValue is a double-quoted value after a key: key="v", "key":"v",
	// key: "v". A bare quoted phrase is not matched, it is usually the
	// message itself ("Failed to watch").
	quotedValue = regexp.MustCompile(`"?([\w.@-]+)"?([=:] ?)"((?:[^"\\]|\\.)*)"`)
	// textKeys hold the message rather than a value: their text is kept
	// (already masked inside), the rest is replaced by <v>.
	textKeys = regexp.MustCompile(`(?i)^(msg|message|level|severity|lvl|err|error|.*[._]error|reason|cause|exception|detail|description)$`)
	// v6Candidate is anything shaped like an IPv6 address; maskIPv6 keeps
	// only what parses as one, so C++ scopes (std::string) survive.
	v6Candidate = regexp.MustCompile(`(?:^|[^\w:.])[0-9a-fA-F]*(?::[0-9a-fA-F]*){2,8}(?:%[\w.]+)?`)
	number      = regexp.MustCompile(`\b\d+(?:\.\d+)?\b`)
	spaces      = regexp.MustCompile(`\s+`)
)

// Normalize turns a log message into its template: the variable parts are
// masked (timestamps, quoted values, UUIDs, emails, MACs, IPs, hex ids,
// durations, pod hash suffixes, numbers), whitespace is collapsed and the
// result is capped. Two lines that differ only in those parts share a
// template, which is what lets a thousand retries collapse into one group.
func Normalize(msg string) string {
	s := msg
	for _, m := range masks {
		s = m.re.ReplaceAllString(s, m.repl)
	}
	s = v6Candidate.ReplaceAllStringFunc(s, maskIPv6)
	s = quotedValue.ReplaceAllStringFunc(s, maskQuoted)
	s = podSuffix.ReplaceAllStringFunc(s, maskPodSuffix)
	s = number.ReplaceAllString(s, "<n>")
	s = strings.TrimSpace(spaces.ReplaceAllString(s, " "))
	return truncate(s, maxTemplate)
}

func maskIPv6(m string) string {
	lead := ""
	if c := m[0]; c != ':' && !isHex(c) {
		_, n := utf8.DecodeRuneInString(m) // the boundary character the match starts on
		lead, m = m[:n], m[n:]
	}
	if a, err := netip.ParseAddr(m); err == nil && a.Is6() {
		return lead + "<ip>"
	}
	return lead + m
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func maskQuoted(m string) string {
	sub := quotedValue.FindStringSubmatch(m)
	if textKeys.MatchString(sub[1]) {
		return m
	}
	return strings.TrimSuffix(m, `"`+sub[3]+`"`) + `"<v>"`
}

func maskPodSuffix(m string) string {
	sub := podSuffix.FindStringSubmatch(m)
	base, tail := sub[1], sub[2]
	if !strings.ContainsAny(tail, "0123456789") {
		return m
	}
	return base + "-<hash>"
}

// clean prepares a raw line for display: colour codes removed, whitespace
// collapsed, capped. Redaction happens on top of this, in the caller.
func clean(msg string, limit int) string {
	s := masks[0].re.ReplaceAllString(msg, "")
	s = strings.TrimSpace(spaces.ReplaceAllString(s, " "))
	return truncate(s, limit)
}

// truncate cuts s to at most limit bytes, ellipsis included, on a rune
// boundary.
func truncate(s string, limit int) string {
	const ellipsis = "…"
	if len(s) <= limit {
		return s
	}
	cut := limit - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + ellipsis
}
