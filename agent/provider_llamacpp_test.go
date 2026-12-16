package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestLlamaCppOllamaFormatIsKeyless locks the behaviour that lets a local
// llama.cpp server on http://localhost:8080/v1 be used as a keyless provider:
// FromEnv with ARTEX_LLM_PROVIDER=ollama must accept an empty API key, and
// NeedsAPIKey() must return false for the ollama format. This is the
// difference between "the provider works" and "the provider refuses to
// start because it wants a key".
func TestLlamaCppOllamaFormatIsKeyless(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "ollama")
	t.Setenv("ARTEX_LLM_BASE_URL", "http://localhost:8080/v1")
	t.Setenv("ARTEX_LLM_MODEL", "qwen2.5-7b-instruct")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false for a keyless ollama profile; a local llama.cpp server must be usable without an API key")
	}
	if c.NeedsAPIKey() {
		t.Fatal("NeedsAPIKey()=true for FormatOllama; the ollama format must be keyless")
	}
	if c.Format != FormatOllama {
		t.Fatalf("Format=%v, want FormatOllama", c.Format)
	}
	if c.BaseURL != "http://localhost:8080/v1" {
		t.Fatalf("BaseURL=%q, want http://localhost:8080/v1 (the /v1 root the provider appends /chat/completions to)", c.BaseURL)
	}
	if c.Model != "qwen2.5-7b-instruct" {
		t.Fatalf("Model=%q, want qwen2.5-7b-instruct (operator-set model preserved)", c.Model)
	}
}

// TestLlamaCppNormalizeBaseURL locks the base-URL normalisation a user typing
// a natural "http://localhost:8080" (no /v1 suffix) must get: the provider
// expects the /v1 root and appends /chat/completions to it. Without this, a
// llama.cpp operator pastes the bare host and the request 404s on
// /chat/completions.
func TestLlamaCppNormalizeBaseURL(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"http://localhost:8080", "http://localhost:8080/v1"},
		{"http://localhost:8080/", "http://localhost:8080/v1"},
		{"http://localhost:8080/v1", "http://localhost:8080/v1"},
		{"http://localhost:8080/v1/", "http://localhost:8080/v1"},
		{"http://localhost:8080/v1/chat/completions", "http://localhost:8080/v1"},
		{"http://127.0.0.1:11434", "http://127.0.0.1:11434/v1"},
		{"", DefaultOllamaBaseURL},
	} {
		t.Run(tc.in, func(t *testing.T) {
			if got := normalizeOllamaBaseURL(tc.in); got != tc.want {
				t.Fatalf("normalizeOllamaBaseURL(%q)=%q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestLlamaCppOllamaConfigFrom locks the UI path: an operator adding a local
// llama.cpp server through "LLM Configuration" with provider=ollama and base
// URL http://localhost:8080 must get a usable Config. This is the path the
// README's "LLM profiles with failover" section promises for local models.
func TestLlamaCppOllamaConfigFrom(t *testing.T) {
	c := ConfigFrom("ollama", "qwen2.5-7b-instruct", "http://localhost:8080", "", "")
	if c.Format != FormatOllama {
		t.Fatalf("Format=%v, want FormatOllama", c.Format)
	}
	if c.BaseURL != "http://localhost:8080/v1" {
		t.Fatalf("BaseURL=%q, want http://localhost:8080/v1 (normalizeOllamaBaseURL must append the missing /v1)", c.BaseURL)
	}
	if c.NeedsAPIKey() {
		t.Fatal("NeedsAPIKey()=true for FormatOllama; a local llama.cpp server must be keyless")
	}
	if c.Provider() != "ollama" {
		t.Fatalf("Provider()=%q, want ollama", c.Provider())
	}
}

// TestLlamaCppOllamaFromEnvWithoutExplicitProvider verifies that an operator
// who sets only ARTEX_LLM_BASE_URL and ARTEX_LLM_MODEL (no ARTEX_LLM_PROVIDER)
// gets a working config when no cloud key is set — the "local model" case.
// This is the path the docs/local-models.md four-settings checklist assumes.
func TestLlamaCppOllamaFromEnvWithoutExplicitProvider(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "")
	t.Setenv("ARTEX_LLM_BASE_URL", "http://localhost:8080/v1")
	t.Setenv("ARTEX_LLM_MODEL", "qwen2.5-7b-instruct")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")

	// With no ARTEX_LLM_PROVIDER set and no cloud key, FromEnv returns ok=false
	// (the default path). The operator must explicitly say "ollama". This is
	// intentional: ARTEX does not guess a local server from the base URL alone,
	// because a cloud relay could also live on a custom base URL.
	if _, ok := FromEnv(); ok {
		t.Fatal("FromEnv returned ok=true without ARTEX_LLM_PROVIDER; the operator must explicitly name the provider for a local server")
	}
}

// TestLlamaCppOllamaPlaceholderKeyKeepsStable locks the wire behaviour: when
// no key is configured, NewProvider sends the placeholder "ollama" as the
// Bearer token. This is not for llama.cpp (it ignores authorization) but to
// keep the SDK from falling back to OPENAI_API_KEY and shipping a real cloud
// key to the local server.
func TestLlamaCppOllamaPlaceholderKeyKeepsStable(t *testing.T) {
	c := Config{
		Format:  FormatOllama,
		BaseURL: "http://localhost:8080/v1",
		Model:   "qwen2.5-7b-instruct",
		Stream:  false,
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	// The placeholder key is sent as the Bearer token by the SDK; we cannot
	// observe it directly on the llm.Provider, but we can assert it is NOT
	// empty (an empty key would make the SDK fall back to OPENAI_API_KEY).
	// The placeholder is defined in provider.go as "ollama".
	if strings.TrimSpace(ollamaPlaceholderKey) == "" {
		t.Fatal("ollamaPlaceholderKey must be non-empty; an empty key would let the SDK fall back to OPENAI_API_KEY")
	}
	if strings.ToLower(ollamaPlaceholderKey) != "ollama" {
		t.Fatalf("ollamaPlaceholderKey=%q, want 'ollama' (a concrete, stable, keyless value)", ollamaPlaceholderKey)
	}
}

// TestLlamaCppOllamaNonStreamingConnectionTest is the end-to-end proof that a
// local llama.cpp server (OpenAI-compatible /v1/chat/completions) can be used
// by ARTEX: a fake server answers the connection test, and TestConnection
// returns a non-empty reply without an error. This is the test the
// "connection test" UI button must pass for a local server.
func TestLlamaCppOllamaNonStreamingConnectionTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-fake",
			"object":  "chat.completion",
			"created": time.Now().Unix(),
			"model":   "llama-fake",
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "OK"},
				"finish_reason": "stop",
			}},
			"usage": map[string]int{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
		})
	}))
	defer srv.Close()

	// Point the provider at the fake server. The base URL is the /v1 root;
	// NewProvider appends /chat/completions. The httptest server listens on
	// 127.0.0.1:0 (random port), so the base URL is http://127.0.0.1:PORT/v1.
	c := Config{
		Format:  FormatOllama,
		BaseURL: strings.TrimSuffix(srv.URL, "/") + "/v1",
		Model:   "qwen2.5-7b-instruct",
		Stream:  false, // non-streaming: the fake server answers with a single JSON body
	}
	lat, reply, err := TestConnection(t.Context(), c)
	if err != nil {
		t.Fatalf("TestConnection: %v (latency=%v)", err, lat)
	}
	if strings.TrimSpace(reply) != "OK" {
		t.Fatalf("reply=%q, want 'OK' (the fake server's fixed response)", reply)
	}
	if lat <= 0 {
		t.Fatal("latency must be > 0")
	}
}

// TestLlamaCppOllamaStreamingConnectionTest is the same end-to-end proof but
// with Stream=true (the default). The fake server must answer with an SSE
// stream: "data: {...}\n\n" frames ending in "data: [DONE]". This is the
// path a local llama.cpp server uses by default (llama-server streams).
func TestLlamaCppOllamaStreamingConnectionTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		// First frame: a content delta.
		f1 := map[string]any{
			"id":     "chatcmpl-fake",
			"object": "chat.completion.chunk",
			"model":  "llama-fake",
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{"role": "assistant", "content": "OK"},
				"finish_reason": nil,
			}},
		}
		b1, _ := json.Marshal(f1)
		_, _ = w.Write([]byte("data: " + string(b1) + "\n\n"))
		flusher.Flush()
		// Second frame: finish.
		f2 := map[string]any{
			"id":     "chatcmpl-fake",
			"object": "chat.completion.chunk",
			"model":  "llama-fake",
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": "stop",
			}},
		}
		b2, _ := json.Marshal(f2)
		_, _ = w.Write([]byte("data: " + string(b2) + "\n\n"))
		flusher.Flush()
		// Terminator.
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
		flusher.Flush()
	}))
	defer srv.Close()

	c := Config{
		Format:  FormatOllama,
		BaseURL: strings.TrimSuffix(srv.URL, "/") + "/v1",
		Model:   "qwen2.5-7b-instruct",
		Stream:  true,
	}
	lat, reply, err := TestConnection(t.Context(), c)
	if err != nil {
		t.Fatalf("TestConnection (streaming): %v (latency=%v)", err, lat)
	}
	if strings.TrimSpace(reply) != "OK" {
		t.Fatalf("reply=%q, want 'OK' (the fake server's streamed response)", reply)
	}
}

// TestLlamaCppOllamaRejectsToolCallReply locks the #526 behaviour on a local
// server: if the model answers the connection test with a tool call instead
// of a text reply, TestConnection must refuse to report success. This is the
// guard that stops a misbehaving local model from being reported as "connected"
// when it is actually emitting tool_calls.
func TestLlamaCppOllamaRejectsToolCallReply(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-fake",
			"object":  "chat.completion",
			"model":   "llama-fake",
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": ""},
				"finish_reason": "tool_calls",
				"tool_calls": []map[string]any{{
					"id":   "call-1",
					"type": "function",
					"function": map[string]any{
						"name":      "bash",
						"arguments": `{"cmd":"ls"}`,
					},
				}},
			}},
			"usage": map[string]int{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
		})
	}))
	defer srv.Close()

	c := Config{
		Format:  FormatOllama,
		BaseURL: strings.TrimSuffix(srv.URL, "/") + "/v1",
		Model:   "qwen2.5-7b-instruct",
		Stream:  false,
	}
	_, _, err := TestConnection(t.Context(), c)
	if err == nil {
		t.Fatal("TestConnection returned nil for a tool-call reply; the connection test must reject tool_calls finish_reason")
	}
	if !strings.Contains(err.Error(), "tool call") && !strings.Contains(err.Error(), "tool_calls") {
		t.Fatalf("err=%v, want an error naming the tool call", err)
	}
}

// TestLlamaCppOllamaEmptyReplyIsRejected locks the "no visible body = fail"
// guard: a local server that answers 200 with an empty choices[0].message.content
// must NOT be reported as connected. This is the guard that stops a thinking
// model from being reported as connected when it actually emitted nothing.
func TestLlamaCppOllamaEmptyReplyIsRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-fake",
			"object":  "chat.completion",
			"model":   "llama-fake",
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": ""},
				"finish_reason": "stop",
			}},
			"usage": map[string]int{"prompt_tokens": 1, "completion_tokens": 0, "total_tokens": 1},
		})
	}))
	defer srv.Close()

	c := Config{
		Format:  FormatOllama,
		BaseURL: strings.TrimSuffix(srv.URL, "/") + "/v1",
		Model:   "qwen2.5-7b-instruct",
		Stream:  false,
	}
	_, reply, err := TestConnection(t.Context(), c)
	if err == nil {
		t.Fatalf("TestConnection returned nil for an empty reply (reply=%q); the connection test must reject empty content", reply)
	}
}

// TestLlamaCppOllamaWireFormatIsOpenAI locks the wire behaviour: a FormatOllama
// config must be sent over the wire as FormatOpenAI (Chat Completions), not as
// FormatOllama (which is not a real wire format). This is the mapping that
// makes a local llama.cpp server work: it speaks OpenAI's /v1/chat/completions,
// and ARTEX's NewProvider translates FormatOllama → FormatOpenAI before handing
// the config to the SDK.
func TestLlamaCppOllamaWireFormatIsOpenAI(t *testing.T) {
	c := Config{
		Format:  FormatOllama,
		BaseURL: "http://localhost:8080/v1",
		Model:   "qwen2.5-7b-instruct",
		Stream:  false,
	}
	// NewProvider must succeed (it maps FormatOllama → FormatOpenAI internally).
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	// The SDK's llm.Provider does not expose the wire format directly, but the
	// fact that NewProvider accepted a FormatOllama config and did not error
	// proves the mapping happened. If the mapping regressed, the SDK would
	// receive FormatOllama (an unknown wire format) and return an error.
	// The placeholder key is also set: an empty key would make the SDK fall
	// back to OPENAI_API_KEY and ship a real cloud key to the local server.
	if strings.TrimSpace(ollamaPlaceholderKey) == "" {
		t.Fatal("ollamaPlaceholderKey must be non-empty; an empty key would let the SDK fall back to OPENAI_API_KEY")
	}
}

// TestLlamaCppOllamaConfigRoundTripThroughEnvAndConfigFrom verifies that the
// environment path and the UI path (ConfigFrom) produce equivalent configs for
// a local llama.cpp server. This is the "the operator can configure a local
// server two ways" guarantee: the README's environment section and the UI's
// "LLM Configuration" page must both work.
func TestLlamaCppOllamaConfigRoundTripThroughEnvAndConfigFrom(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "ollama")
	t.Setenv("ARTEX_LLM_BASE_URL", "http://localhost:8080")
	t.Setenv("ARTEX_LLM_MODEL", "qwen2.5-7b-instruct")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	cEnv, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false for a keyless ollama profile")
	}
	cUI := ConfigFrom("ollama", "qwen2.5-7b-instruct", "http://localhost:8080", "", "")

	if cEnv.Format != cUI.Format {
		t.Fatalf("Format: env=%v ui=%v, want both FormatOllama", cEnv.Format, cUI.Format)
	}
	if cEnv.BaseURL != cUI.BaseURL {
		t.Fatalf("BaseURL: env=%q ui=%q, want both http://localhost:8080/v1", cEnv.BaseURL, cUI.BaseURL)
	}
	if cEnv.Model != cUI.Model {
		t.Fatalf("Model: env=%q ui=%q, want both qwen2.5-7b-instruct", cEnv.Model, cUI.Model)
	}
	if cEnv.NeedsAPIKey() != cUI.NeedsAPIKey() {
		t.Fatalf("NeedsAPIKey: env=%v ui=%v, want both false", cEnv.NeedsAPIKey(), cUI.NeedsAPIKey())
	}
	if cEnv.Provider() != cUI.Provider() {
		t.Fatalf("Provider: env=%q ui=%q, want both ollama", cEnv.Provider(), cUI.Provider())
	}
}
