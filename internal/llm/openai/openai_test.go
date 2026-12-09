package openai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/skandertajine/digestron/internal/digest"
	"github.com/skandertajine/digestron/internal/llm"
)

func TestCompleteRequestShape(t *testing.T) {
	var got map[string]any
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"quiet night"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":200,"completion_tokens":40}}`))
	}))
	defer srv.Close()

	c, err := New(map[string]any{
		"url":              srv.URL,
		"api_key":          "sk-test",
		"model":            "gpt-4o-mini",
		"max_tokens":       800,
		"max_tokens_field": "max_completion_tokens",
		"extra":            map[string]any{"top_p": 0.9},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Complete(context.Background(), digest.Request{System: "sys", User: "data"})
	if err != nil {
		t.Fatal(err)
	}

	if gotPath != "/v1/chat/completions" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "Bearer sk-test" {
		t.Errorf("auth header = %q", gotAuth)
	}
	if got["max_completion_tokens"] != float64(800) {
		t.Errorf("configurable max tokens field missing: %v", got)
	}
	if _, present := got["max_tokens"]; present {
		t.Error("default field name must not leak when overridden")
	}
	if _, present := got["temperature"]; present {
		t.Error("temperature must be omitted when unset (some models reject it)")
	}
	if got["top_p"] != 0.9 {
		t.Errorf("extra body not merged: %v", got)
	}
	if resp.Text != "quiet night" || resp.PromptTokens != 200 || resp.CompletionTokens != 40 {
		t.Errorf("resp = %+v", resp)
	}
}

func TestURLNormalization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %q, double /v1 in URL", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"x"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()

	for _, base := range []string{srv.URL, srv.URL + "/", srv.URL + "/v1", srv.URL + "/v1/"} {
		c, err := New(map[string]any{"url": base, "model": "m"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Complete(context.Background(), digest.Request{}); err != nil {
			t.Errorf("base %q: %v", base, err)
		}
	}
}

func TestCompleteErrorMapping(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		wantErr error
	}{
		{"rate limited", 429, `{}`, llm.ErrRateLimited},
		{"auth", 401, `{}`, llm.ErrAuth},
		{"unavailable", 503, `{}`, llm.ErrUnavailable},
		{"no choices", 200, `{"choices":[]}`, llm.ErrEmpty},
		{"reasoning ate the budget", 200, `{"choices":[{"message":{"content":""},"finish_reason":"length"}]}`, llm.ErrTruncated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			c, err := New(map[string]any{"url": srv.URL, "model": "m"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Complete(context.Background(), digest.Request{}); !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(map[string]any{"model": "m"}); err == nil {
		t.Error("url is required")
	}
	if _, err := New(map[string]any{"url": "http://x"}); err == nil {
		t.Error("model is required")
	}
}

func TestCompleteSendsSchema(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"ip":{"type":"string"}}}`)
	for _, tc := range []struct {
		name     string
		settings map[string]any
		want     bool
	}{
		{"default", map[string]any{}, true},
		{"disabled", map[string]any{"json_schema": false}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(body, &got)
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}]}`))
			}))
			defer srv.Close()

			settings := map[string]any{"url": srv.URL, "model": "qwen-mini"}
			for k, v := range tc.settings {
				settings[k] = v
			}
			c, err := New(settings)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Complete(context.Background(), digest.Request{System: "s", User: "u", Schema: schema}); err != nil {
				t.Fatal(err)
			}
			rf, present := got["response_format"].(map[string]any)
			if present != tc.want {
				t.Fatalf("response_format present = %v, want %v (%v)", present, tc.want, got)
			}
			if !tc.want {
				return
			}
			js, _ := rf["json_schema"].(map[string]any)
			if rf["type"] != "json_schema" || js["name"] == "" {
				t.Errorf("response_format = %v", rf)
			}
			if s, _ := js["schema"].(map[string]any); s["type"] != "object" {
				t.Errorf("schema not forwarded as JSON: %v", js["schema"])
			}
		})
	}

	// No schema in the request: nothing to constrain.
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"x"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()
	c, _ := New(map[string]any{"url": srv.URL, "model": "m"})
	if _, err := c.Complete(context.Background(), digest.Request{System: "s", User: "u"}); err != nil {
		t.Fatal(err)
	}
	if _, present := got["response_format"]; present {
		t.Errorf("response_format sent without a schema: %v", got)
	}
}
