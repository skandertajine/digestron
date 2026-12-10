package redact

import "regexp"

// Placeholders for personal data found in log text.
const (
	EmailPlaceholder = "<email>"
	PhonePlaceholder = "<phone>"
)

var (
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)
	// Phone numbers, narrowly: an international number (+ and 8 to 14
	// digits, optionally grouped), a French national number (0[1-9] then
	// four pairs) or a North American (NNN) NNN-NNNN. A looser pattern eats
	// timestamps, ports, IPs and ids, which are the facts a digest is for.
	phoneRe = regexp.MustCompile(`\+\d{1,3}(?:[ .-]?\(?\d\)?){8,13}\b` +
		`|\b0[1-9](?:[ .-]?\d{2}){4}\b` +
		`|\(\d{3}\)[ .-]?\d{3}[ .-]\d{4}\b`)
)

// PII masks email addresses and phone numbers. It runs over raw log lines
// before they reach the LLM or the UI: an application that logs its contact
// form writes a visitor's address to stdout, and from there to every sink.
func PII(s string) string {
	s = emailRe.ReplaceAllString(s, EmailPlaceholder)
	return phoneRe.ReplaceAllString(s, PhonePlaceholder)
}
