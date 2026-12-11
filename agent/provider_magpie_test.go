package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// ConfigFrom must resolve the Magpie format onto the local gateway's
// OpenAI-compatible /v1 base, and treat it as a keyless local server.
func TestConfigFromMagpie(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", DefaultMagpieBaseURL},
		{"http://127.0.0.1:3425", "http://127.0.0.1:3425/v1"},
		{"http://127.0.0.1:3425/", "http://127.0.0.1:3425/v1"},
		{"http://127.0.0.1:3425/v1/", "http://127.0.0.1:3425/v1"},
		{"http://127.0.0.1:3425/v1/chat/completions", "http://127.0.0.1:3425/v1"},
		{"http://magpie.example:3425/proxy", "http://magpie.example:3425/proxy/v1"},
	} {
		c := ConfigFrom("magpie", "auto/deepseek-v4.1-flash", tc.in, "", "")
		if c.Format != FormatMagpie {
			t.Errorf("base %q: format = %v, want %v", tc.in, c.Format, FormatMagpie)
		}
		if c.Provider() != "magpie" {
			t.Errorf("base %q: provider = %q, want magpie", tc.in, c.Provider())
		}
		if c.NeedsAPIKey() {
			t.Errorf("base %q: magpie must be keyless", tc.in)
		}
		if c.BaseURL != tc.want {
			t.Errorf("base %q: resolved to %q, want %q", tc.in, c.BaseURL, tc.want)
		}
	}
}

// A keyless Magpie profile is wired as OpenAI Chat Completions and sends the
// code-owned placeholder token, never a cloud provider key.
func TestMagpieProviderUsesLocalOpenAICompletions(t *testing.T) {
	var gotPath, gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","object":"chat.completion","model":"auto/deepseek-v4.1-flash","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	defer server.Close()

	t.Setenv("OPENAI_API_KEY", "sk-cloud-must-not-leak")
	cfg := ConfigFrom("magpie", "auto/deepseek-v4.1-flash", server.URL+"/v1", "", "")
	cfg.Stream = false
	if _, reply, err := TestConnection(context.Background(), cfg); err != nil || reply != "OK" {
		t.Fatalf("TestConnection = %q, %v; want OK", reply, err)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("request path = %q, want /v1/chat/completions", gotPath)
	}
	if gotAuth != "Bearer "+magpiePlaceholderKey {
		t.Fatalf("Authorization = %q, want the keyless placeholder token", gotAuth)
	}
}

func TestFromEnvMagpie(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "sk-cloud-must-not-leak")
	t.Setenv("ARTEX_LLM_PROVIDER", "magpie")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("ARTEX_LLM_API_KEY", "")

	// Magpie has no universal default model: fail closed instead of sending one
	// the gateway does not know.
	if _, ok := FromEnv(); ok {
		t.Fatal("FromEnv accepted magpie without ARTEX_LLM_MODEL")
	}

	t.Setenv("ARTEX_LLM_MODEL", "auto/deepseek-v4.1-flash")
	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false for a complete magpie environment")
	}
	if c.Format != FormatMagpie || c.Provider() != "magpie" {
		t.Fatalf("format = %v provider = %q, want magpie", c.Format, c.Provider())
	}
	if c.BaseURL != DefaultMagpieBaseURL {
		t.Fatalf("base URL = %q, want %q", c.BaseURL, DefaultMagpieBaseURL)
	}
	if c.APIKey != "" {
		t.Fatalf("API key = %q: a local Magpie must not inherit a cloud key", c.APIKey)
	}

	// A shared/authenticated Magpie uses the explicit gateway key.
	t.Setenv("ARTEX_LLM_API_KEY", "sk-magpie-gateway")
	if c, ok = FromEnv(); !ok || c.APIKey != "sk-magpie-gateway" {
		t.Fatalf("explicit ARTEX_LLM_API_KEY was not used: ok=%v key=%q", ok, c.APIKey)
	}

	t.Setenv("ARTEX_LLM_BASE_URL", "http://127.0.0.1:3425")
	if c, ok = FromEnv(); !ok || c.BaseURL != DefaultMagpieBaseURL {
		t.Fatalf("ARTEX_LLM_BASE_URL was not normalized: ok=%v base=%q", ok, c.BaseURL)
	}
}

func TestLocalGatewayDefaults(t *testing.T) {
	base, key, ok := localGatewayDefaults(FormatMagpie)
	if !ok || base != DefaultMagpieBaseURL || key != magpiePlaceholderKey {
		t.Fatalf("magpie defaults = %q, %q, %v", base, key, ok)
	}
	base, key, ok = localGatewayDefaults(FormatOllama)
	if !ok || base != DefaultOllamaBaseURL || key != ollamaPlaceholderKey {
		t.Fatalf("ollama defaults = %q, %q, %v", base, key, ok)
	}
	if _, _, ok := localGatewayDefaults(llm.FormatOpenAI); ok {
		t.Fatal("a cloud format must not resolve local gateway defaults")
	}
}
