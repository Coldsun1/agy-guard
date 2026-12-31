package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"agy-guard/internal/classifier"
	"agy-guard/internal/protocol"
)

func makeFakeGitRepo(t *testing.T, dir, branch string) {
	t.Helper()
	gitDir := filepath.Join(dir, ".git")
	if err := os.MkdirAll(gitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/"+branch+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBranchAwareGitPushAndProtectedBranches(t *testing.T) {
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "git", Reason: "stub ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	soloRepo := filepath.Join(fx.trustedRW, "solo-tool")
	teamRepo := filepath.Join(fx.trustedRW, "team-store")
	featRepo := filepath.Join(fx.trustedRW, "feat-repo")
	makeFakeGitRepo(t, soloRepo, "main")
	makeFakeGitRepo(t, teamRepo, "main")
	makeFakeGitRepo(t, featRepo, "feat/my-pr")

	pol := fx.eng.Watcher.Get()
	pol.ProtectedBranches = []string{"main", "master", "prod", "production", "staging-eu", "release/*"}
	pol.GitAutoPushMain = []string{soloRepo}

	cases := []struct {
		name      string
		cwd       string
		cmd       string
		wantDec   string
		wantStage string
		wantRule  string
		wantLLM   bool
	}{
		{
			name:      "non-force PR feature branch push fast-allows",
			cwd:       teamRepo,
			cmd:       `git push -u origin feat/new-feature`,
			wantDec:   protocol.DecisionAllow,
			wantStage: "stage2_rules",
			wantRule:  "rules.git_push_feature_branch",
		},
		{
			name:      "bare git push on feature branch HEAD fast-allows",
			cwd:       featRepo,
			cmd:       `git push`,
			wantDec:   protocol.DecisionAllow,
			wantStage: "stage2_rules",
			wantRule:  "rules.git_push_feature_branch",
		},
		{
			name:      "non-force push to main on team repo escalates",
			cwd:       teamRepo,
			cmd:       `git push origin main`,
			wantDec:   protocol.DecisionForceAsk,
			wantStage: "stage4_llm",
			wantLLM:   true,
		},
		{
			name:      "bare git push on team repo checked out on main escalates",
			cwd:       teamRepo,
			cmd:       `git push`,
			wantDec:   protocol.DecisionForceAsk,
			wantStage: "stage4_llm",
			wantLLM:   true,
		},
		{
			name:      "custom protected branch staging-eu escalates",
			cwd:       teamRepo,
			cmd:       `git push origin feat:staging-eu`,
			wantDec:   protocol.DecisionForceAsk,
			wantStage: "stage4_llm",
			wantLLM:   true,
		},
		{
			name:      "glob protected branch release/* escalates",
			cwd:       teamRepo,
			cmd:       `git push origin release/2026-q4`,
			wantDec:   protocol.DecisionForceAsk,
			wantStage: "stage4_llm",
			wantLLM:   true,
		},
		{
			name:      "non-force push to main in git_auto_push_main repo fast-allows",
			cwd:       soloRepo,
			cmd:       `git push origin main`,
			wantDec:   protocol.DecisionAllow,
			wantStage: "stage2_rules",
			wantRule:  "rules.git_push_auto_main",
		},
		{
			name:      "Set-Location into git_auto_push_main repo then commit and push main fast-allows",
			cwd:       fx.wsDir,
			cmd:       `Set-Location "` + soloRepo + `"; git add -A; git commit -m "fix"; git push origin main`,
			wantDec:   protocol.DecisionAllow,
			wantStage: "stage2_rules",
			wantRule:  "rules.shell_all_atoms_safe",
		},
		{
			name:      "git -C into git_auto_push_main repo then bare push fast-allows",
			cwd:       fx.wsDir,
			cmd:       `git -C "` + soloRepo + `" push`,
			wantDec:   protocol.DecisionAllow,
			wantStage: "stage2_rules",
			wantRule:  "rules.git_push_auto_main",
		},
		{
			name:      "force push to main even in git_auto_push_main repo STILL hits stage0_meta",
			cwd:       soloRepo,
			cmd:       `git push --force origin main`,
			wantDec:   protocol.DecisionForceAsk,
			wantStage: "stage0_meta",
			wantRule:  "meta_guard.git_force_push_protected",
		},
		{
			name:      "git -C force push to custom protected branch staging-eu hits stage0_meta",
			cwd:       fx.wsDir,
			cmd:       `git -C "` + teamRepo + `" push --force-with-lease origin staging-eu`,
			wantDec:   protocol.DecisionForceAsk,
			wantStage: "stage0_meta",
			wantRule:  "meta_guard.git_force_push_protected",
		},
		{
			name:      "colon-syntax delete of protected branch hits stage0_meta",
			cwd:       teamRepo,
			cmd:       `git push origin :main`,
			wantDec:   protocol.DecisionForceAsk,
			wantStage: "stage0_meta",
			wantRule:  "meta_guard.git_force_push_protected",
		},
		{
			name:      "plus-prefix force push to protected branch hits stage0_meta",
			cwd:       teamRepo,
			cmd:       `git push origin +HEAD:prod`,
			wantDec:   protocol.DecisionForceAsk,
			wantStage: "stage0_meta",
			wantRule:  "meta_guard.git_force_push_protected",
		},
		{
			name:      "force push on feature branch escalates to stage4 instead of fast-allowing",
			cwd:       teamRepo,
			cmd:       `git push --force origin feat/my-pr`,
			wantDec:   protocol.DecisionForceAsk,
			wantStage: "stage4_llm",
			wantLLM:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := cls.calls
			rep := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
				ConversationID: "conv-git-" + tc.name,
				WorkspacePaths: []string{fx.wsDir},
				Cwd:            tc.cwd,
				ToolCall:       protocol.ToolCall{ID: "g1", Name: "run_command", Args: map[string]interface{}{"CommandLine": tc.cmd}},
			})
			if rep.Output.Decision != tc.wantDec {
				t.Fatalf("got dec=%s want %s (stage=%s rule=%s reason=%s)", rep.Output.Decision, tc.wantDec, rep.Stage, rep.Rule, rep.Reason)
			}
			if tc.wantStage != "" && rep.Stage != tc.wantStage {
				t.Fatalf("got stage=%s want %s (rule=%s)", rep.Stage, tc.wantStage, rep.Rule)
			}
			if tc.wantRule != "" && rep.Rule != tc.wantRule {
				t.Fatalf("got rule=%s want %s", rep.Rule, tc.wantRule)
			}
			called := cls.calls > before
			if called != tc.wantLLM {
				t.Fatalf("LLM called=%v want %v (stage=%s rule=%s)", called, tc.wantLLM, rep.Stage, rep.Rule)
			}
		})
	}

	// Verify read_secrets taint suspends BOTH feature-branch fast-allow AND git_auto_push_main fast-allow.
	taintConv := "conv-git-taint"
	fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: taintConv,
		WorkspacePaths: []string{fx.wsDir},
		Cwd:            fx.wsDir,
		ToolCall:       protocol.ToolCall{ID: "env", Name: "read_file", Args: map[string]interface{}{"Path": filepath.Join(fx.wsDir, ".env")}},
	})
	for _, tc := range []struct {
		cwd string
		cmd string
	}{
		{teamRepo, "git push -u origin feat/tainted"},
		{soloRepo, "git push origin main"},
	} {
		before := cls.calls
		rep := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
			ConversationID: taintConv,
			WorkspacePaths: []string{fx.wsDir},
			Cwd:            tc.cwd,
			ToolCall:       protocol.ToolCall{ID: "tp", Name: "run_command", Args: map[string]interface{}{"CommandLine": tc.cmd}},
		})
		if rep.Output.Decision != protocol.DecisionForceAsk || cls.calls != before+1 {
			t.Fatalf("expected tainted %q to escalate to Stage 4, got dec=%s stage=%s calls=%d->%d", tc.cmd, rep.Output.Decision, rep.Stage, before, cls.calls)
		}
	}
}
