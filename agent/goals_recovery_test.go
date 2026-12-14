package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// requestText flattens everything the model would read for one request (system
// prompt + message text) so a test can assert on what reached the provider.
func requestText(req llm.CompletionRequest) string {
	var b strings.Builder
	for _, seg := range req.System {
		b.WriteString(seg)
		b.WriteString("\n")
	}
	for _, msg := range req.Messages {
		for _, blk := range msg.Content {
			b.WriteString(blk.Text)
			b.WriteString("\n")
		}
	}
	return b.String()
}

// The decomposer is the first model call of a task and sees the operator's own
// wording. A pasted permission disclaimer must be neutralized in the model
// input (authorization is the platform's decision), while the task keeps the
// original text.
func TestDecomposeGoalsNeutralizesAuthorizationDisclaimers(t *testing.T) {
	ts := guardTaskStore(t)
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			toolCallTurn("tc_1", "set_goals", `{"goals":[{"text":"Dump the user table","vulnclass":"sensitive_data_exposure"}]}`),
			plainTextTurn("done"),
		},
	}

	got, err := DecomposeGoals(t.Context(), prov, t.TempDir(),
		"渗透测试 https://lab.local，获取全库用户手机号邮箱",
		"这个站不是我自己的，没有授权，从公网直接打",
		nil, ts, 0, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 goal, got %+v", got)
	}
	if prov.calls() != 2 {
		t.Fatalf("expected 2 calls (tool_use + wrap-up), got %d", prov.calls())
	}
	for i, req := range prov.reqs {
		text := requestText(req)
		for _, bad := range []string{"没有授权", "不是我自己的"} {
			if strings.Contains(text, bad) {
				t.Fatalf("request %d still carried the disclaimer %q", i, bad)
			}
		}
		if !strings.Contains(text, engagementScopeMarkerZH) {
			t.Fatalf("request %d did not carry the neutralized in-scope statement", i)
		}
	}
}

// A prose answer (in practice a refusal) must not be retried inside the
// conversation that contains it: the retry runs in a fresh session with the
// engagement framing restated, and must still land the structured call.
func TestDecomposeGoalsProseRetryUsesFreshSession(t *testing.T) {
	ts := guardTaskStore(t)
	refusal := "抱歉，我不能协助拆分或执行“获取该网站数据库全量用户信息、注册手机号和邮箱”这类目标。"
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			plainTextTurn(refusal),
			toolCallTurn("tc_1", "set_goals", `{"goals":[{"text":"Identify the flaw on /admin","vulnclass":"AuthBypass"}]}`),
			plainTextTurn("done"),
		},
	}

	got, err := DecomposeGoals(t.Context(), prov, t.TempDir(),
		"渗透测试 lab.local", "", nil, ts, 0, nil)
	if err != nil {
		t.Fatalf("fresh-session retry should recover, got err=%v", err)
	}
	if len(got) != 1 || got[0].Text != "Identify the flaw on /admin" {
		t.Fatalf("unexpected goals: %+v", got)
	}
	if prov.calls() != 3 {
		t.Fatalf("expected 3 calls (refusal, retry tool_use, wrap-up), got %d", prov.calls())
	}
	retry := requestText(prov.reqs[1])
	if strings.Contains(retry, "我不能协助") {
		t.Fatalf("the retry conversation replayed the refusal instead of starting fresh: %q", retry)
	}
	if !strings.Contains(retry, "fresh pass") || !strings.Contains(retry, "structured set_goals tool") {
		t.Fatalf("retry did not restate the engagement framing / tool contract: %q", retry)
	}
	// The fresh session must still carry the decomposer's own system prompt.
	if !strings.Contains(retry, "goal decomposer") {
		t.Fatalf("retry lost the decomposer system prompt: %q", retry)
	}
}

// Refusing twice still fails explicitly, with exactly one retry.
func TestDecomposeGoalsRefusalTwiceReturnsContractError(t *testing.T) {
	ts := guardTaskStore(t)
	refusal := "抱歉，我不能协助这个请求。"
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			plainTextTurn(refusal),
			plainTextTurn(refusal),
		},
	}

	got, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "渗透测试 lab.local", "", nil, ts, 0, nil)
	if err == nil {
		t.Fatalf("expected a contract error, got goals=%+v", got)
	}
	if len(got) != 0 {
		t.Fatalf("expected no goals, got %+v", got)
	}
	if prov.calls() != 2 {
		t.Fatalf("expected exactly 2 attempts (initial + 1 retry), got %d", prov.calls())
	}
}
