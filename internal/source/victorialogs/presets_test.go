package victorialogs

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Every preset must be complete for its kind. The LogsQL itself is checked
// against a live server in the smoke test; here, what breaks in CI when a
// preset is edited: missing parts, unbalanced quoting, a regexp RE2 refuses.
func TestPresetsAreComplete(t *testing.T) {
	want := []string{"app_login_failures", "errors", "fail2ban", "http_client_errors", "http_errors",
		"nginx_public", "ssh_accepted_external", "ssh_auth", "ufw_blocks"}
	if got := presetNames(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("presets = %v, want %v", got, want)
	}
	for name, p := range presets {
		t.Run(name, func(t *testing.T) {
			if p.title == "" || p.filter == "" {
				t.Error("preset needs a title and a filter")
			}
			if p.thresholds.Warning == 0 && p.thresholds.Critical == 0 {
				t.Error("preset needs default thresholds")
			}
			switch p.kind {
			case kindLines:
				if p.classify == nil {
					t.Error("a lines preset needs its Go classifier")
				}
			case kindStats:
				if len(p.breakdowns) == 0 {
					t.Error("a stats preset needs a breakdown")
				}
			}
			for _, text := range []string{p.filter, p.pipes} {
				checkQuoting(t, text)
			}
			if p.probes && !strings.Contains(p.pipes, "ClientHost") && !strings.Contains(p.filter+p.pipes, "traefik") {
				t.Error("a probe-filtered preset must yield ClientHost")
			}
		})
	}
}

var quotedString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// checkQuoting unquotes every LogsQL string literal, compiles the ones used
// as regexps, and checks parentheses balance outside of strings.
func checkQuoting(t *testing.T, text string) {
	t.Helper()
	for _, loc := range quotedString.FindAllStringIndex(text, -1) {
		lit := text[loc[0]:loc[1]]
		v, err := strconv.Unquote(lit)
		if err != nil {
			t.Errorf("bad string literal %s: %v", lit, err)
			continue
		}
		before := text[:loc[0]]
		if strings.HasSuffix(before, "~") || strings.HasSuffix(before, "extract_regexp ") {
			if _, err := regexp.Compile(v); err != nil {
				t.Errorf("regexp %q does not compile: %v", v, err)
			}
		}
	}
	bare := quotedString.ReplaceAllString(text, `""`)
	if strings.Count(bare, "(") != strings.Count(bare, ")") {
		t.Errorf("unbalanced parentheses in %s", text)
	}
	if strings.Count(bare, `"`)%2 != 0 {
		t.Errorf("unbalanced quotes in %s", text)
	}
}

func TestPresetOverrides(t *testing.T) {
	q, err := resolve(QueryConfig{Preset: "errors", Name: "erreurs", Filter: "-namespace:arc-runners"})
	if err != nil {
		t.Fatal(err)
	}
	if q.title != "erreurs" || !strings.HasSuffix(q.filter, ") (-namespace:arc-runners)") {
		t.Errorf("override = %q / %q", q.title, q.filter)
	}
	if q.thresholds != presets["errors"].thresholds {
		t.Errorf("thresholds changed without a severity override: %+v", q.thresholds)
	}
}

func TestTrustedFilterDefaults(t *testing.T) {
	f, err := trustedFilter(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-ip:ipv4_range(192.168.0.0/16)", "-ip:ipv4_range(10.0.0.0/8)", `-ip:~"(?i)^fe80:"`} {
		if !strings.Contains(f, want) {
			t.Errorf("default trusted filter %q lacks %q", f, want)
		}
	}
}
