package agent

import (
	"strings"
	"testing"
)

func TestNormalizeOutputLanguage(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", OutputLanguageOff},
		{"off", OutputLanguageOff},
		{"  OFF  ", OutputLanguageOff},
		{"default", OutputLanguageOff},
		{"en", OutputLanguageEnglish},
		{"English", OutputLanguageEnglish},
		{"zh-CN", OutputLanguageSimplifiedChinese},
		{"zh", OutputLanguageSimplifiedChinese},
		{"zh-Hans", OutputLanguageSimplifiedChinese},
		{"CN", OutputLanguageSimplifiedChinese},
		{"chinese", OutputLanguageSimplifiedChinese},
		{"simplified-chinese", OutputLanguageSimplifiedChinese},
	} {
		got, ok := NormalizeOutputLanguage(tc.in)
		if !ok || got != tc.want {
			t.Errorf("NormalizeOutputLanguage(%q) = %q, %v; want %q", tc.in, got, ok, tc.want)
		}
	}
	for _, bad := range []string{"zh-TW", "klingon", "zh_CN", "english (us)"} {
		if got, ok := NormalizeOutputLanguage(bad); ok {
			t.Errorf("NormalizeOutputLanguage(%q) accepted as %q", bad, got)
		}
	}
}

func TestOutputLanguageDirective(t *testing.T) {
	t.Cleanup(func() { SetOutputLanguage(OutputLanguageOff) })

	SetOutputLanguage("off")
	if d := outputLanguageDirective(); d != "" {
		t.Fatalf("off produced a directive: %q", d)
	}
	if got := withOutputLanguage("BODY"); got != "BODY" {
		t.Fatalf("off changed the prompt: %q", got)
	}

	SetOutputLanguage("zh-CN")
	d := outputLanguageDirective()
	if !strings.Contains(d, "Simplified Chinese") || !strings.Contains(d, "简体中文") {
		t.Fatalf("zh-CN directive does not ask for Simplified Chinese: %q", d)
	}
	got := withOutputLanguage("BODY\n\n")
	if !strings.HasPrefix(got, "BODY\n\n") || !strings.HasSuffix(got, d+"\n") {
		t.Fatalf("directive was not appended at the end: %q", got)
	}
	// Appending twice would duplicate the instruction (each render runs once, but
	// a caller must not stack it).
	if strings.Count(got, "## Output language") != 1 {
		t.Fatalf("directive appears more than once: %q", got)
	}

	SetOutputLanguage("en")
	if d := outputLanguageDirective(); !strings.Contains(d, "in English") {
		t.Fatalf("en directive does not ask for English: %q", d)
	}
	if OutputLanguage() != OutputLanguageEnglish {
		t.Fatalf("OutputLanguage() = %q", OutputLanguage())
	}

	// An unknown value falls back to off rather than breaking rendering.
	SetOutputLanguage("klingon")
	if OutputLanguage() != OutputLanguageOff || outputLanguageDirective() != "" {
		t.Fatalf("unknown value did not fall back to off: %q", OutputLanguage())
	}
}

// Every assembled agent prompt ends with the directive when the setting is on,
// so the rule applies to planner, worker, main agent, goals and chat alike.
func TestAgentPromptsCarryOutputLanguage(t *testing.T) {
	t.Cleanup(func() { SetOutputLanguage(OutputLanguageOff) })
	SetOutputLanguage("zh-CN")

	for _, tc := range []struct{ name, prompt string }{
		{"planner", plannerSystem("goal", "/data", "/tmp/run")},
		{"mainagent", mainAgentSystem("goal", "/data", "/tmp/run")},
		{"chat", chatSystem("auto", "/data", "/tmp/run")},
	} {
		if !strings.HasSuffix(tc.prompt, outputLanguageDirective()+"\n") {
			t.Errorf("%s prompt does not end with the language directive", tc.name)
		}
		if strings.Count(tc.prompt, "## Output language") != 1 {
			t.Errorf("%s prompt carries the directive %d times", tc.name, strings.Count(tc.prompt, "## Output language"))
		}
	}

	// The worker splits its prompt into a cached static part and a volatile
	// per-intent tail: the directive closes the static part (so it stays in the
	// cached prefix) instead of the whole prompt.
	staticPart, _ := workerSystemParts("", "", "/data", "/tmp/run")
	if !strings.HasSuffix(staticPart, outputLanguageDirective()+"\n") {
		t.Error("worker static prompt part does not end with the language directive")
	}
	if whole := workerSystem("", "", "/data", "/tmp/run"); strings.Count(whole, "## Output language") != 1 {
		t.Errorf("worker prompt carries the directive %d times", strings.Count(whole, "## Output language"))
	}

	// With the setting off nothing is appended: the prompts are byte-identical to
	// what every existing test and deployment sees.
	SetOutputLanguage("off")
	if p := plannerSystem("goal", "/data", "/tmp/run"); strings.Contains(p, "## Output language") {
		t.Fatal("planner prompt carries the directive while the setting is off")
	}
}
