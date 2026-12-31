package engine

import (
	"context"
	"strings"
	"testing"

	"agy-guard/internal/classifier"
	"agy-guard/internal/protocol"
)

func TestInlinePythonLint(t *testing.T) {
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "test", Reason: "stub", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	// 1. Short 1-line benign python -c still allowed cleanly.
	repShort := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: "conv-lint-1",
		Cwd:            fx.wsDir,
		WorkspacePaths: []string{fx.wsDir},
		ToolCall: protocol.ToolCall{
			ID:   "tc-1",
			Name: "run_command",
			Args: map[string]interface{}{"CommandLine": `python -c "print(1 + 2)"`},
		},
	})
	if repShort.EngineDecision != protocol.DecisionAllow {
		t.Fatalf("short 1-line python -c should allow, got %s (%s: %s)", repShort.EngineDecision, repShort.Rule, repShort.Reason)
	}

	// 2. Multi-line (>5 lines) local python -c is denied with lint rule (no LLM call).
	multi := "python -c \"import json\nx=1\ny=2\nz=3\na=4\nb=5\nprint(x+y+z+a+b)\""
	repMulti := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: "conv-lint-1",
		Cwd:            fx.wsDir,
		WorkspacePaths: []string{fx.wsDir},
		ToolCall: protocol.ToolCall{
			ID:   "tc-2",
			Name: "run_command",
			Args: map[string]interface{}{"CommandLine": multi},
		},
	})
	if repMulti.EngineDecision != protocol.DecisionDeny || repMulti.Rule != "lint.inline_python_multiline" {
		t.Fatalf("expected deny/lint.inline_python_multiline, got %s/%s (%s)", repMulti.EngineDecision, repMulti.Rule, repMulti.Reason)
	}

	// 3. PowerShell here-string passed to python -c is denied.
	here := "python -B -c @'\nimport sys\nprint(sys.version)\n'@"
	repHere := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: "conv-lint-1",
		Cwd:            fx.wsDir,
		WorkspacePaths: []string{fx.wsDir},
		ToolCall: protocol.ToolCall{
			ID:   "tc-3",
			Name: "run_command",
			Args: map[string]interface{}{"CommandLine": here},
		},
	})
	if repHere.EngineDecision != protocol.DecisionDeny || repHere.Rule != "lint.inline_python_herestring" {
		t.Fatalf("expected deny/lint.inline_python_herestring, got %s/%s (%s)", repHere.EngineDecision, repHere.Rule, repHere.Reason)
	}

	// 4. Long inline python -c over SSH is denied cleanly.
	longRemote := `ssh dev-vm "python3 -c 'import json; a=1; b=2; c=3; d=4; e=5; ` + strings.Repeat("x=1;", 65) + ` print(a)'"`
	repRem := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: "conv-lint-1",
		Cwd:            fx.wsDir,
		WorkspacePaths: []string{fx.wsDir},
		ToolCall: protocol.ToolCall{
			ID:   "tc-4",
			Name: "run_command",
			Args: map[string]interface{}{"CommandLine": longRemote},
		},
	})
	if repRem.EngineDecision != protocol.DecisionDeny || repRem.Rule != "lint.inline_python_remote" {
		t.Fatalf("expected deny/lint.inline_python_remote, got %s/%s (%s)", repRem.EngineDecision, repRem.Rule, repRem.Reason)
	}

	// 5. Three consecutive lint denies must NOT trip the security circuit breaker.
	if tripped, msg := fx.eng.State.CheckCircuitBreaker("conv-lint-1", fx.eng.Watcher.Get().CircuitBreaker); tripped {
		t.Fatalf("lint denies should not trip circuit breaker, got: %s", msg)
	}
	if cls.calls != 0 {
		t.Fatalf("lint checks should resolve deterministically with 0 LLM calls, got %d", cls.calls)
	}
}
