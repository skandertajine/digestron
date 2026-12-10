package redact

import "testing"

func TestPII(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"contact form", `contact form: name="Jane Doe" email=jane.doe+site@example.co.uk phone=+33 6 12 34 56 78`,
			`contact form: name="Jane Doe" email=<email> phone=<phone>`},
		{"json email", `{"email":"bob@mail.example.com","msg":"sent"}`, `{"email":"<email>","msg":"sent"}`},
		{"french national", "rappeler le 06 12 34 56 78 ou 0612345678", "rappeler le <phone> ou <phone>"},
		{"international compact", "sms to +14155552671 failed", "sms to <phone> failed"},
		{"north american", "call (415) 555-2671 now", "call <phone> now"},
		// What must survive: the facts a digest is made of.
		{"ipv4 and port", "Failed password for root from 203.0.113.7 port 52344 ssh2", "Failed password for root from 203.0.113.7 port 52344 ssh2"},
		{"timestamp", "2026-12-10 21:31:14.108 ERROR (MainThread) boom", "2026-12-10 21:31:14.108 ERROR (MainThread) boom"},
		{"klog", "E1210 20:29:01.705045       1 reflector.go:227] failed", "E1210 20:29:01.705045       1 reflector.go:227] failed"},
		{"counters", "RequestCount=579314 Duration=2609640 id=1234567890", "RequestCount=579314 Duration=2609640 id=1234567890"},
		{"user at host without tld", "skander@raspberrypi: ok", "skander@raspberrypi: ok"},
		{"uuid", "job 0f8fad5b-d9cb-469f-a165-70867728950e done", "job 0f8fad5b-d9cb-469f-a165-70867728950e done"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PII(tc.in); got != tc.want {
				t.Errorf("PII(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}
