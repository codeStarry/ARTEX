package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// A Magpie profile whose base URL is left empty resolves to the code-owned
// local default, which the save-time route check allows; a different loopback
// address is still refused.
func TestCheckModelRouteAllowsDefaultMagpie(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	s := &Server{}
	ctx := context.Background()

	if err := s.checkModelRoute(ctx, agent.ConfigFrom("magpie", "auto/deepseek-v4.1-flash", "", "", "")); err != nil {
		t.Fatalf("default Magpie base URL refused: %v", err)
	}
	if err := s.checkModelRoute(ctx, agent.ConfigFrom("magpie", "auto/deepseek-v4.1-flash", agent.DefaultMagpieBaseURL, "", "")); err != nil {
		t.Fatalf("explicitly entered code-owned Magpie default refused: %v", err)
	}
	if err := s.checkModelRoute(ctx, agent.ConfigFrom("magpie", "auto/deepseek-v4.1-flash", "http://127.0.0.1:9999/v1", "", "")); err == nil {
		t.Fatal("an arbitrary loopback base URL was allowed")
	}
}

// The model list for a keyless local Magpie profile is fetched from the
// code-owned default address without an API key and without relaxing any
// caller-supplied URL.
func TestLLMModelsDefaultMagpieKeyless(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	var hits atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v1/models" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if auth := r.Header.Get("Authorization"); auth != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"auto/deepseek-v4.1-flash"},{"id":"opendesign/deepseek-v4.1-flash"}]}`))
	}))
	t.Cleanup(fake.Close)

	s := &Server{}
	s.modelDialContext = dialTestServerForHosts(
		map[string]string{"127.0.0.1:3425": fake.Listener.Addr().String()},
		(&net.Dialer{Control: newModelURLGuard(s).blockDial}).DialContext,
	)
	// An empty base URL and the same URL typed out by hand (with or without the
	// /v1 suffix) are the code-owned default and must all reach it; the profile
	// form shows the default in the field, so typing it must not fail.
	for _, base := range []string{"", agent.DefaultMagpieBaseURL, "http://127.0.0.1:3425"} {
		before := hits.Load()
		resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
			"provider": "magpie",
			"base_url": base,
			"api_key":  "",
		})
		if resp["ok"] != true {
			t.Fatalf("base_url %q: expected ok=true for the default Magpie gateway, got %v", base, resp)
		}
		if got := hits.Load() - before; got != 1 {
			t.Fatalf("base_url %q: default Magpie endpoint hit %d times, want 1", base, got)
		}
		models, _ := resp["models"].([]any)
		if len(models) != 2 || models[0] != "auto/deepseek-v4.1-flash" {
			t.Fatalf("base_url %q: unexpected models: %v", base, models)
		}
	}
}
