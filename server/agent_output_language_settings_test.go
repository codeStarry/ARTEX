package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// The global agent output language is stored, validated, applied to the running
// agents and re-applied at startup.
func TestAgentOutputLanguageSettingHTTP(t *testing.T) {
	skipWithoutDSN(t)
	t.Cleanup(func() { agent.SetOutputLanguage(agent.OutputLanguageOff) })

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	clear := func() {
		if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingAgentOutputLanguage); err != nil {
			t.Error(err)
		}
	}
	clear()
	defer clear() // before m.Close

	// Unset -> off, and the prompt carries no directive.
	if got := startupAgentOutputLanguage(m.pg); got != agent.OutputLanguageOff {
		t.Fatalf("unset setting resolved to %q, want off", got)
	}
	// A stored value is applied by a fresh manager.
	if err := m.pg.SetSetting(settingAgentOutputLanguage, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	m2.Close()
	if got := agent.OutputLanguage(); got != agent.OutputLanguageSimplifiedChinese {
		t.Fatalf("NewManager did not apply the stored setting: %q", got)
	}
	// A junk stored value falls back to off instead of breaking rendering.
	if err := m.pg.SetSetting(settingAgentOutputLanguage, "klingon"); err != nil {
		t.Fatal(err)
	}
	if got := startupAgentOutputLanguage(m.pg); got != agent.OutputLanguageOff {
		t.Fatalf("invalid stored setting resolved to %q, want off", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	agent.SetOutputLanguage(agent.OutputLanguageOff)
	if code, out := do(http.MethodGet, "/api/settings", ""); code != 200 || out["agent_output_language"] != agent.OutputLanguageOff {
		t.Fatalf("GET settings: %d agent_output_language=%v", code, out["agent_output_language"])
	}
	if code, out := do(http.MethodPut, "/api/settings", `{"agent_output_language":"zh"} `); code != 200 || out["agent_output_language"] != agent.OutputLanguageSimplifiedChinese {
		t.Fatalf("PUT zh: %d agent_output_language=%v", code, out["agent_output_language"])
	}
	if v, _, _ := m.pg.GetSetting(settingAgentOutputLanguage); v != agent.OutputLanguageSimplifiedChinese || agent.OutputLanguage() != agent.OutputLanguageSimplifiedChinese {
		t.Fatalf("after PUT: stored %q, current %q", v, agent.OutputLanguage())
	}
	if code, out := do(http.MethodPut, "/api/settings", `{"agent_output_language":"English"}`); code != 200 || out["agent_output_language"] != agent.OutputLanguageEnglish {
		t.Fatalf("PUT English: %d agent_output_language=%v", code, out["agent_output_language"])
	}
	for _, bad := range []string{`{"agent_output_language":"zh-TW"}`, `{"agent_output_language":"klingon"}`, `{"agent_output_language":1}`} {
		if code, _ := do(http.MethodPut, "/api/settings", bad); code != 400 {
			t.Errorf("PUT %s: %d, want 400", bad, code)
		}
	}
	// A rejected value changes nothing.
	if agent.OutputLanguage() != agent.OutputLanguageEnglish {
		t.Fatalf("a rejected value changed the setting: %q", agent.OutputLanguage())
	}
	if code, out := do(http.MethodPut, "/api/settings", `{"agent_output_language":null}`); code != 200 || out["agent_output_language"] != agent.OutputLanguageEnglish {
		t.Fatalf("PUT null: %d agent_output_language=%v, want unchanged", code, out["agent_output_language"])
	}
	if code, out := do(http.MethodPut, "/api/settings", `{"agent_output_language":"off"}`); code != 200 || out["agent_output_language"] != agent.OutputLanguageOff {
		t.Fatalf("PUT off: %d agent_output_language=%v", code, out["agent_output_language"])
	}
}
