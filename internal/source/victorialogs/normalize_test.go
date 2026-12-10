package victorialogs

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"ipv4 with port and numbers",
			"Failed password for root from 203.0.113.7 port 52344 ssh2",
			"Failed password for root from <ip> port <n> ssh2"},
		{"ipv6",
			"connect to [2001:db8::42]:443 failed, fallback fe80::1ff:fe23:4567:890a%eth0; std::string kept",
			"connect to [<ip>]:<n> failed, fallback <ip>; std::string kept"},
		{"uuid and hex ids",
			"job 0f8fad5b-d9cb-469f-a165-70867728950e container 3e58d05ea86c95eb85f5 addr 0xdeadbeef",
			"job <uuid> container <hex> addr <hex>"},
		{"timestamps of several shapes",
			"2026-12-10T20:44:12.540473568Z a 10/Dec/2026:20:31:22 +0000 b 2026/12/10 21:00:01 c Dec 10 21:31:14 d 21:31:14.108",
			"<ts> a <ts> b <ts> c <ts> d <ts>"},
		{"klog header keeps its level letter",
			`E1210 20:29:01.705045       1 reflector.go:227] "Failed to watch" err="failed to list x" logger="UnhandledError"`,
			`E<ts> <n> reflector.go:<n>] "Failed to watch" err="failed to list x" logger="<v>"`},
		{"durations",
			"retry in 1h2m3.5s, took 250ms then 3 seconds",
			"retry in <dur>, took <dur> then <dur>"},
		{"quoted values masked, message keys kept",
			`time="2026-12-10T20:44:12Z" level=error msg="failed to watch oom events" user="bob" error="code 503"`,
			`time="<v>" level=error msg="failed to watch oom events" user="<v>" error="code <n>"`},
		{"json keys",
			`{"level":"error","user":"bob","msg":"boom 42"}`,
			`{"level":"error","user":"<v>","msg":"boom <n>"}`},
		{"k8s pod hash suffixes",
			"pod atlas-site-77c7565d77-vmhdv and alloy-g99vk restarted; kube-proxy untouched",
			"pod atlas-site-<hash> and alloy-<hash> restarted; kube-proxy untouched"},
		{"emails and macs",
			"mail to jane@example.com from hci0 (AC:36:1B:F3:2C:39)",
			"mail to <email> from hci0 (<mac>)"},
		{"ansi colours and whitespace",
			"\x1b[31m2026-12-10 21:31:14.108 ERROR   (MainThread)\x1b[0m   boom",
			"<ts> ERROR (MainThread) boom"},
		{"python repr",
			"AttributeError: 'NoneType' object has no attribute 'send'",
			"AttributeError: '<v>' object has no attribute '<v>'"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Normalize(tc.in); got != tc.want {
				t.Errorf("Normalize(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

// The point of a template: lines that differ only in their variable parts
// collapse together, lines that say different things do not.
func TestNormalizeGroupsVariants(t *testing.T) {
	a := Normalize(`2026-12-10 20:22:38.455 UTC [752094] FATAL: terminating connection due to administrator command`)
	b := Normalize(`2026-12-10 21:02:01.001 UTC [11] FATAL: terminating connection due to administrator command`)
	if a != b {
		t.Errorf("same event, two templates:\n%q\n%q", a, b)
	}
	c := Normalize(`2026-12-10 21:02:01.001 UTC [11] FATAL: password authentication failed for user "n8n"`)
	if a == c {
		t.Errorf("different events share a template: %q", a)
	}
}

func TestNormalizeCapsLength(t *testing.T) {
	got := Normalize(strings.Repeat("word ", 200))
	if len(got) > maxTemplate || !strings.HasSuffix(got, "…") {
		t.Errorf("len = %d, want <= %d with an ellipsis", len(got), maxTemplate)
	}
}
