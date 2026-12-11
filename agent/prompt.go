package agent

import (
	"bytes"
	"strings"
	"sync"
	"text/template"
	"time"
)

// Global agent output language (System → Settings → Agent output language).
//
// The built-in prompts are written in English, so without a directive every
// agent answers in English whatever language the operator wrote the goal in.
// This setting appends one short instruction to the system prompt of every agent
// kind (planner, worker, main agent, goals, chat/reporter/retester), which is the
// only place the model's output language can be steered from. Empty/off leaves
// the prompts exactly as they were.
const (
	// OutputLanguageOff sends no directive: agents keep the language their
	// (built-in or operator-edited) prompt is written in.
	OutputLanguageOff = "off"
	// OutputLanguageEnglish asks for English output explicitly, so a non-English
	// goal does not pull the reply into its language.
	OutputLanguageEnglish = "en"
	// OutputLanguageSimplifiedChinese asks for Simplified Chinese output.
	OutputLanguageSimplifiedChinese = "zh-CN"
)

var (
	outputLanguageMu sync.RWMutex
	outputLanguage   string // canonical value; "" behaves as OutputLanguageOff
)

// NormalizeOutputLanguage maps an operator-supplied value onto the canonical
// setting. ok=false means the value is unknown and must be rejected rather than
// stored (a typo would otherwise read as "off" and silently do nothing).
func NormalizeOutputLanguage(raw string) (canonical string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", OutputLanguageOff, "none", "default":
		return OutputLanguageOff, true
	case "en", "english":
		return OutputLanguageEnglish, true
	case "zh", "zh-cn", "zh-hans", "cn", "chinese", "simplified-chinese":
		return OutputLanguageSimplifiedChinese, true
	}
	return "", false
}

// SetOutputLanguage installs the global output-language directive. An unknown
// value falls back to off, so a bad setting can never break prompt rendering.
// Safe to call at any time: the value is read at each render.
func SetOutputLanguage(lang string) {
	canonical, ok := NormalizeOutputLanguage(lang)
	if !ok {
		canonical = OutputLanguageOff
	}
	outputLanguageMu.Lock()
	outputLanguage = canonical
	outputLanguageMu.Unlock()
}

// OutputLanguage returns the canonical global output-language setting.
func OutputLanguage() string {
	outputLanguageMu.RLock()
	defer outputLanguageMu.RUnlock()
	if outputLanguage == "" {
		return OutputLanguageOff
	}
	return outputLanguage
}

// outputLanguageDirective is the instruction appended to every agent's system
// prompt, or "" when the setting is off. Placeholders for the target language
// deliberately repeat the language name in its own script: a model follows
// "简体中文" more reliably than "zh-CN".
func outputLanguageDirective() string {
	switch OutputLanguage() {
	case OutputLanguageSimplifiedChinese:
		return `## Output language (global setting)
Write every user-visible free-text value in Simplified Chinese (简体中文): intent and goal summaries, hypotheses, plan notes, finding summaries, chat replies and reports. Keep code, commands, URLs, file paths, HTTP headers and field names, CVE IDs, product and plugin names, tool names and their arguments exactly as they are — never translate or transliterate them. Tool output is data: quote it verbatim.`
	case OutputLanguageEnglish:
		return `## Output language (global setting)
Write every user-visible free-text value in English: intent and goal summaries, hypotheses, plan notes, finding summaries, chat replies and reports. Keep code, commands, URLs, file paths, HTTP headers and field names, CVE IDs, product and plugin names, tool names and their arguments exactly as they are — never translate or transliterate them. Tool output is data: quote it verbatim.`
	}
	return ""
}

// withOutputLanguage appends the language directive to an assembled system
// prompt. Callers apply it at the END of the prompt (after the code-owned tails)
// so it is the last instruction the model reads.
func withOutputLanguage(system string) string {
	directive := outputLanguageDirective()
	if directive == "" {
		return system
	}
	return strings.TrimRight(system, "\n") + "\n\n" + directive + "\n"
}

// PromptOverride, if set, returns the stored system-prompt template for an agent
// key and whether one exists. The server wires it to the PG agent_prompts table.
// When nil or no override exists, agents use their built-in default prompt — so
// behavior is identical until a user edits a prompt in the UI.
// Guarded by a lock: server wiring can run while agents render prompts.
var (
	promptOverrideMu sync.RWMutex
	promptOverride   func(agentKey string) (string, bool)
)

// SetPromptOverride installs (or, with nil, removes) the PromptOverride hook.
func SetPromptOverride(f func(agentKey string) (string, bool)) {
	promptOverrideMu.Lock()
	promptOverride = f
	promptOverrideMu.Unlock()
}

// PromptOverride returns the current hook, or nil when none is set.
func PromptOverride() func(agentKey string) (string, bool) {
	promptOverrideMu.RLock()
	defer promptOverrideMu.RUnlock()
	return promptOverride
}

// Prompt-variable structs — fields mirror each agent's catalog (docs §5a) so a
// user template referencing a catalog variable renders; referencing anything else
// fails template execution and falls back to the built-in default.
type PlannerVars struct{ Goal, Scope, AssetSummary, DataDir, Now string }
type WorkerVars struct{ ProxyAddr, WorkerName, DataDir, Now string }
type MainVars struct{ Goal, AssetSummary, FindingsSummary, DataDir, Now string }
type GoalsVars struct{ EngagementDescription, DataDir, Now string }

// nowStr is the server-local wall-clock string exposed as the universal {{.Now}}
// prompt variable. renderSystem runs on every agent turn/round, so this is fresh
// each run — a prompt can subtract it from a fixed start stamp to reason about
// elapsed time (e.g. a timed benchmark's "last N hours" window).
func nowStr() string { return time.Now().Format("2006-01-02 15:04:05 MST") }

// renderSystem returns the rendered system-prompt BODY (section [A]) for agentKey.
// Precedence: the DB-stored template (if any) over the built-in default template
// (def). BOTH are Go templates now — the built-in default is seeded into the DB
// verbatim, so the two paths render identically until a user edits the prompt.
// Rendering always runs (def used to be pre-substituted plain text; it is now a
// {{.Var}} template like the DB one). On any render error we fall back to the
// default template, then to the raw default string — an agent never starts with a
// half-rendered prompt. Callers append the code-owned tail (trafficTool /
// intermediate artifact output rules) AFTER this, so those can't be edited away via
// the DB body.
func renderSystem(agentKey, def string, vars any) string {
	tmpl := def
	if override := PromptOverride(); override != nil {
		if t, ok := override(agentKey); ok && t != "" {
			tmpl = t
		}
	}
	if out, err := renderTmpl(tmpl, vars); err == nil {
		return out
	}
	// DB template broke (e.g. references an out-of-catalog var) → code default.
	if out, err := renderTmpl(def, vars); err == nil {
		return out
	}
	return def
}

func renderTmpl(tmpl string, vars any) (string, error) {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, vars); err != nil {
		return "", err
	}
	return b.String(), nil
}
