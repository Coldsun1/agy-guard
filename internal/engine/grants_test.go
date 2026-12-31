package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agy-guard/internal/classifier"
	"agy-guard/internal/config"
	"agy-guard/internal/protocol"
)

// isolateTempDir redirects TMP/TEMP to a dedicated subdir so sibling directories created
// inside t.TempDir() are classified as ZoneExternal instead of ZoneTemp.
func isolateTempDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	fakeTmp := filepath.Join(base, "fake-tmp")
	if err := os.MkdirAll(fakeTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMP", fakeTmp)
	t.Setenv("TEMP", fakeTmp)
	return base
}

func TestSessionGrantExternalSkillRootAndSiblingFastAllow(t *testing.T) {
	base := isolateTempDir(t)
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "external_edit", Reason: "confirm external edit", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	skillRoot := filepath.Join(base, "ext-skills", "sample-skill")
	scriptsDir := filepath.Join(skillRoot, "scripts")
	otherSkillDir := filepath.Join(base, "ext-skills", "other-skill")
	if err := os.MkdirAll(scriptsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherSkillDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillRoot, "SKILL.md"), []byte("# skill"), 0o600); err != nil {
		t.Fatal(err)
	}

	conv := "conv-skill-grant"
	in1 := protocol.HookInput{
		ConversationID: conv,
		WorkspacePaths: []string{fx.wsDir},
		Cwd:            fx.wsDir,
		LastUserInput:  "fix script bug",
		ToolCall: protocol.ToolCall{
			ID:   "call-1",
			Name: "edit_file",
			Args: map[string]interface{}{"Path": filepath.Join(scriptsDir, "convert.py"), "Target": "a", "Replacement": "b"},
		},
	}

	// 1. First external edit prompts via Stage 4.
	r1 := fx.eng.EvaluatePreToolUse(context.Background(), in1)
	if r1.Output.Decision != protocol.DecisionForceAsk || cls.calls != 1 {
		t.Fatalf("expected initial external edit to force_ask via LLM, got dec=%s stage=%s calls=%d", r1.Output.Decision, r1.Stage, cls.calls)
	}

	// 2. User approves -> PostToolUse mints dir_write grant rooted at sample-skill/.
	fx.eng.ObservePostToolUse(in1)
	grants := fx.eng.State.ListAllGrants(fx.eng.Watcher.Get().SessionGrants)
	if len(grants) != 1 || len(grants[0].Grants) != 1 {
		t.Fatalf("expected 1 minted grant, got %+v", grants)
	}
	g := grants[0].Grants[0]
	if g.Kind != GrantDirWrite || g.ExactFile || !strings.EqualFold(filepath.Clean(g.RootPath), filepath.Clean(skillRoot)) {
		t.Fatalf("expected dir_write grant rooted at %s, got %+v", skillRoot, g)
	}

	// 3. Sibling edit inside same skill root fast-allows with 0 LLM calls.
	in2 := in1
	in2.ToolCall = protocol.ToolCall{
		ID:   "call-2",
		Name: "edit_file",
		Args: map[string]interface{}{"Path": filepath.Join(scriptsDir, "helper.py"), "Target": "x", "Replacement": "y"},
	}
	r2 := fx.eng.EvaluatePreToolUse(context.Background(), in2)
	if r2.Output.Decision != protocol.DecisionAllow || r2.Stage != "stage3_session_grant" || r2.Rule != "session_grant.dir_write" || cls.calls != 1 {
		t.Fatalf("expected sibling edit to fast-allow via session grant, got dec=%s stage=%s rule=%s calls=%d", r2.Output.Decision, r2.Stage, r2.Rule, cls.calls)
	}

	// 4. Edit in a different skill folder must NOT match, escalates to Stage 4, and passes active grants into classifier request.
	in3 := in1
	in3.ToolCall = protocol.ToolCall{
		ID:   "call-3",
		Name: "edit_file",
		Args: map[string]interface{}{"Path": filepath.Join(otherSkillDir, "unrelated.py"), "Target": "x", "Replacement": "y"},
	}
	r3 := fx.eng.EvaluatePreToolUse(context.Background(), in3)
	if r3.Output.Decision != protocol.DecisionForceAsk || cls.calls != 2 {
		t.Fatalf("expected unrelated skill edit to escalate, got dec=%s stage=%s calls=%d", r3.Output.Decision, r3.Stage, cls.calls)
	}
	if len(cls.lastReq.SessionGrants) != 1 || !strings.Contains(strings.ToLower(cls.lastReq.SessionGrants[0]), "sample-skill") {
		t.Fatalf("expected active grant passed into Stage 4 request, got %+v", cls.lastReq.SessionGrants)
	}

	// 5. Sensitive .env file inside granted skill root MUST still be blocked by Stage 2!
	inEnv := in1
	inEnv.ToolCall = protocol.ToolCall{
		ID:   "call-env",
		Name: "write_file",
		Args: map[string]interface{}{"Path": filepath.Join(skillRoot, ".env"), "Content": "SECRET=1"},
	}
	rEnv := fx.eng.EvaluatePreToolUse(context.Background(), inEnv)
	if rEnv.Output.Decision != protocol.DecisionForceAsk || rEnv.Stage != "stage2_rules" {
		t.Fatalf("expected .env write inside granted folder to still force_ask in stage2, got dec=%s stage=%s", rEnv.Output.Decision, rEnv.Stage)
	}
}

func TestSessionGrantBroadRootNarrowsToExactFile(t *testing.T) {
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "external_edit", Reason: "ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no user home dir")
	}

	// Direct files in broad roots must ALWAYS narrow to exactFile=true.
	broadPaths := []string{
		filepath.Join(home, "notes.txt"),
		filepath.Join(home, "Desktop", "report.md"),
		filepath.Join(home, "Documents", "plan.txt"),
		filepath.Join(home, "Downloads", "scratch.txt"),
		filepath.Join(home, ".claude", "skills", "stray.py"),
		`C:\top-level.txt`,
	}
	for _, p := range broadPaths {
		root, exact := computeGrantRoot(p)
		if !exact || !strings.EqualFold(filepath.Clean(root), filepath.Clean(p)) {
			t.Fatalf("expected broad root path %s to narrow to exact file, got root=%s exact=%v", p, root, exact)
		}
	}

	// End-to-end: approving $HOME\notes.txt must NOT grant $HOME\other.txt.
	conv := "conv-home-exact"
	notesPath := filepath.Join(home, "agy_guard_test_notes.txt")
	otherPath := filepath.Join(home, "agy_guard_test_other.txt")
	in1 := protocol.HookInput{
		ConversationID: conv,
		WorkspacePaths: []string{fx.wsDir},
		Cwd:            fx.wsDir,
		ToolCall:       protocol.ToolCall{ID: "h1", Name: "write_file", Args: map[string]interface{}{"Path": notesPath, "Content": "hi"}},
	}
	r1 := fx.eng.EvaluatePreToolUse(context.Background(), in1)
	if r1.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected force_ask on $HOME file, got %s", r1.Output.Decision)
	}
	fx.eng.ObservePostToolUse(in1)

	// Same exact file fast-allows.
	inSame := in1
	inSame.ToolCall = protocol.ToolCall{ID: "h2", Name: "edit_file", Args: map[string]interface{}{"Path": notesPath, "Target": "hi", "Replacement": "bye"}}
	rSame := fx.eng.EvaluatePreToolUse(context.Background(), inSame)
	if rSame.Output.Decision != protocol.DecisionAllow || rSame.Stage != "stage3_session_grant" {
		t.Fatalf("expected exact-file repeat to fast-allow, got dec=%s stage=%s", rSame.Output.Decision, rSame.Stage)
	}

	// Different file directly in $HOME must still escalate.
	inOther := in1
	inOther.ToolCall = protocol.ToolCall{ID: "h3", Name: "write_file", Args: map[string]interface{}{"Path": otherPath, "Content": "nope"}}
	rOther := fx.eng.EvaluatePreToolUse(context.Background(), inOther)
	if rOther.Output.Decision != protocol.DecisionForceAsk || rOther.Stage == "stage3_session_grant" {
		t.Fatalf("expected sibling file in $HOME to escalate, got dec=%s stage=%s", rOther.Output.Decision, rOther.Stage)
	}
}

func TestSessionGrantStage0CriticalAndROZonesNeverMint(t *testing.T) {
	base := isolateTempDir(t)
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "critical", Category: "critical_op", Reason: "critical", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	home, _ := os.UserHomeDir()
	hooksPath := filepath.Join(home, ".gemini", "config", "hooks.json")
	conv := "conv-no-mint"

	cases := []struct {
		name string
		in   protocol.HookInput
		dec  string
	}{
		{
			name: "stage0 hooks.json",
			in: protocol.HookInput{
				ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
				ToolCall: protocol.ToolCall{ID: "s0-1", Name: "write_file", Args: map[string]interface{}{"Path": hooksPath, "Content": "{}"}},
			},
			dec: protocol.DecisionForceAsk,
		},
		{
			name: "stage0 git force push main",
			in: protocol.HookInput{
				ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
				ToolCall: protocol.ToolCall{ID: "s0-2", Name: "run_command", Args: map[string]interface{}{"CommandLine": "git push --force origin main"}},
			},
			dec: protocol.DecisionForceAsk,
		},
		{
			name: "stage0 deny_write_paths",
			in: protocol.HookInput{
				ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
				ToolCall: protocol.ToolCall{ID: "s0-3", Name: "write_file", Args: map[string]interface{}{"Path": filepath.Join(fx.managedDir, "x.txt"), "Content": "x"}},
			},
			dec: protocol.DecisionDeny,
		},
		{
			name: "stage2 trusted_ro write",
			in: protocol.HookInput{
				ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
				ToolCall: protocol.ToolCall{ID: "s2-ro", Name: "write_file", Args: map[string]interface{}{"Path": filepath.Join(filepath.Dir(fx.managedDir), "readme.txt"), "Content": "x"}},
			},
			dec: protocol.DecisionForceAsk,
		},
		{
			name: "stage4 critical risk external write",
			in: protocol.HookInput{
				ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
				ToolCall: protocol.ToolCall{ID: "s4-crit", Name: "write_file", Args: map[string]interface{}{"Path": filepath.Join(base, "ext-crit", "file.txt"), "Content": "x"}},
			},
			dec: protocol.DecisionForceAsk,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := fx.eng.EvaluatePreToolUse(context.Background(), tc.in)
			if rep.Output.Decision != tc.dec {
				t.Fatalf("got dec=%s want %s (stage=%s rule=%s)", rep.Output.Decision, tc.dec, rep.Stage, rep.Rule)
			}
			fx.eng.ObservePostToolUse(tc.in)
			if cnt := fx.eng.State.ActiveGrantCount(fx.eng.Watcher.Get().SessionGrants); cnt != 0 {
				t.Fatalf("%s MUST NOT mint any grant, got count=%d", tc.name, cnt)
			}
		})
	}
}

func TestSessionGrantSSHProdCommandScopeAndDestructiveBlock(t *testing.T) {
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "high", Category: "prod_mutation", Reason: "prod mutation", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	conv := "conv-ssh-prod"
	inRestart := protocol.HookInput{
		ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "ssh-1", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh prod-box "docker compose -f /srv/app/compose.yml restart web"`}},
	}
	r1 := fx.eng.EvaluatePreToolUse(context.Background(), inRestart)
	if r1.Output.Decision != protocol.DecisionForceAsk || cls.calls != 1 {
		t.Fatalf("expected initial prod restart to ask via LLM, got dec=%s calls=%d", r1.Output.Decision, cls.calls)
	}
	fx.eng.ObservePostToolUse(inRestart)

	// Follow-up docker compose restart fast-allows.
	inRestart2 := inRestart
	inRestart2.ToolCall = protocol.ToolCall{ID: "ssh-2", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh prod-box "cd /srv/app && docker compose restart worker"`}}
	r2 := fx.eng.EvaluatePreToolUse(context.Background(), inRestart2)
	if r2.Output.Decision != protocol.DecisionAllow || r2.Stage != "stage3_session_grant" || r2.Rule != "session_grant.ssh_cmd" || cls.calls != 1 {
		t.Fatalf("expected follow-up docker compose restart to fast-allow, got dec=%s stage=%s rule=%s calls=%d", r2.Output.Decision, r2.Stage, r2.Rule, cls.calls)
	}

	// Destructive `docker compose down` must NOT match restart grant AND approving it must NOT mint a grant!
	inDown := inRestart
	inDown.ToolCall = protocol.ToolCall{ID: "ssh-3", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh prod-box "docker compose down"`}}
	r3 := fx.eng.EvaluatePreToolUse(context.Background(), inDown)
	if r3.Output.Decision != protocol.DecisionForceAsk || cls.calls != 2 {
		t.Fatalf("expected docker compose down to escalate, got dec=%s calls=%d", r3.Output.Decision, cls.calls)
	}
	fx.eng.ObservePostToolUse(inDown)
	if cnt := fx.eng.State.ActiveGrantCount(fx.eng.Watcher.Get().SessionGrants); cnt != 1 {
		t.Fatalf("approving destructive docker compose down must NOT mint a grant, got count=%d", cnt)
	}
}

func TestSessionGrantCompoundShellSmugglingBlocked(t *testing.T) {
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "review", Reason: "ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	conv := "conv-smuggle"
	// Approve non-force git push to protected main in fx.wsDir.
	inPush := protocol.HookInput{
		ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "p1", Name: "run_command", Args: map[string]interface{}{"CommandLine": "git push origin main"}},
	}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inPush); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected protected git push to ask first, got %s (rule=%s)", r.Output.Decision, r.Rule)
	}
	fx.eng.ObservePostToolUse(inPush)

	// Follow-up non-force git push to main in the SAME repo fast-allows.
	inPush2 := inPush
	inPush2.ToolCall = protocol.ToolCall{ID: "p2", Name: "run_command", Args: map[string]interface{}{"CommandLine": "git push origin main"}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inPush2); r.Output.Decision != protocol.DecisionAllow || r.Stage != "stage3_session_grant" {
		t.Fatalf("expected same-repo non-force git push follow-up to fast-allow, got dec=%s stage=%s", r.Output.Decision, r.Stage)
	}

	// Cross-repo push to main MUST NOT reuse fx.wsDir's push grant!
	inOtherRepo := inPush
	inOtherRepo.ToolCall = protocol.ToolCall{ID: "p2b", Name: "run_command", Args: map[string]interface{}{"CommandLine": `git -C "` + fx.trustedRW + `" push origin main`}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inOtherRepo); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected cross-repo push to main to escalate despite wsDir grant, got dec=%s stage=%s", r.Output.Decision, r.Stage)
	}

	// Force push MUST NOT match non-force git push grant.
	inForce := inPush
	inForce.ToolCall = protocol.ToolCall{ID: "p3", Name: "run_command", Args: map[string]interface{}{"CommandLine": "git push --force origin main"}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inForce); r.Output.Decision != protocol.DecisionForceAsk || r.Stage != "stage0_meta" {
		t.Fatalf("expected force push to main to hit stage0_meta despite non-force grant, got dec=%s stage=%s", r.Output.Decision, r.Stage)
	}

	// Compound smuggling: approved command chained with unapproved command MUST escalate.
	inSmuggle := inPush
	inSmuggle.ToolCall = protocol.ToolCall{ID: "p4", Name: "run_command", Args: map[string]interface{}{"CommandLine": "git push origin main; unapproved_binary --run"}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inSmuggle); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected compound smuggling command to escalate, got dec=%s stage=%s", r.Output.Decision, r.Stage)
	}

	// SSH compound smuggling: approve prod restart, then chain `&& rm -rf /srv/app`.
	inSSH := protocol.HookInput{
		ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "s1", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh prod-box "docker compose restart web"`}},
	}
	fx.eng.EvaluatePreToolUse(context.Background(), inSSH)
	fx.eng.ObservePostToolUse(inSSH)

	inSSHSmuggle := inSSH
	inSSHSmuggle.ToolCall = protocol.ToolCall{ID: "s2", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh prod-box "docker compose restart web && rm -rf /srv/app"`}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inSSHSmuggle); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected SSH compound smuggling to escalate, got dec=%s stage=%s", r.Output.Decision, r.Stage)
	}
}

func TestSessionGrantReadSecretsTaintSuspendsSSH(t *testing.T) {
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "high", Category: "ssh", Reason: "ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	conv := "conv-taint-grant"
	inSSH := protocol.HookInput{
		ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "t1", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh prod-box "systemctl restart myapp"`}},
	}
	fx.eng.EvaluatePreToolUse(context.Background(), inSSH)
	fx.eng.ObservePostToolUse(inSSH)

	// Before secret read: fast-allows.
	inSSH2 := inSSH
	inSSH2.ToolCall = protocol.ToolCall{ID: "t2", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh prod-box "systemctl restart myapp"`}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inSSH2); r.Output.Decision != protocol.DecisionAllow || r.Stage != "stage3_session_grant" {
		t.Fatalf("expected SSH grant to allow before taint, got dec=%s stage=%s", r.Output.Decision, r.Stage)
	}

	// Read workspace .env -> sets read_secrets taint.
	fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "t3", Name: "read_file", Args: map[string]interface{}{"Path": filepath.Join(fx.wsDir, ".env")}},
	})

	// After secret read: SSH session grant MUST be suspended and escalate to Stage 4!
	before := cls.calls
	inSSH3 := inSSH
	inSSH3.ToolCall = protocol.ToolCall{ID: "t4", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh prod-box "systemctl restart myapp"`}}
	rTainted := fx.eng.EvaluatePreToolUse(context.Background(), inSSH3)
	if rTainted.Output.Decision != protocol.DecisionForceAsk || cls.calls != before+1 {
		t.Fatalf("expected read_secrets taint to suspend SSH session grant, got dec=%s stage=%s calls=%d->%d", rTainted.Output.Decision, rTainted.Stage, before, cls.calls)
	}
}

func TestSessionGrantCrossConversationIsolation(t *testing.T) {
	base := isolateTempDir(t)
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "ext", Reason: "ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	extDir := filepath.Join(base, "ext-isolated")
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(extDir, "app.py")

	inA := protocol.HookInput{
		ConversationID: "conv-A", WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "a1", Name: "write_file", Args: map[string]interface{}{"Path": target, "Content": "v1"}},
	}
	fx.eng.EvaluatePreToolUse(context.Background(), inA)
	fx.eng.ObservePostToolUse(inA)

	// conv-B must NOT inherit conv-A's grant.
	inB := protocol.HookInput{
		ConversationID: "conv-B", WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "b1", Name: "write_file", Args: map[string]interface{}{"Path": target, "Content": "v2"}},
	}
	rB := fx.eng.EvaluatePreToolUse(context.Background(), inB)
	if rB.Output.Decision != protocol.DecisionForceAsk || rB.Stage == "stage3_session_grant" {
		t.Fatalf("conv-B must not inherit conv-A grant, got dec=%s stage=%s", rB.Output.Decision, rB.Stage)
	}
}

func TestSessionGrantTTLExpiryClearAndShadowNoMint(t *testing.T) {
	base := isolateTempDir(t)
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "ext", Reason: "ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	curTime := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	fx.eng.State.nowFunc = func() time.Time { return curTime }

	extDir := filepath.Join(base, "ext-ttl")
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(extDir, "ttl.py")
	conv := "conv-ttl"

	in1 := protocol.HookInput{
		ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "ttl-1", Name: "write_file", Args: map[string]interface{}{"Path": target, "Content": "1"}},
	}
	fx.eng.EvaluatePreToolUse(context.Background(), in1)
	fx.eng.ObservePostToolUse(in1)

	// At +239m, still valid (default TTL = 240m).
	curTime = curTime.Add(239 * time.Minute)
	in2 := in1
	in2.ToolCall = protocol.ToolCall{ID: "ttl-2", Name: "write_file", Args: map[string]interface{}{"Path": target, "Content": "2"}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), in2); r.Output.Decision != protocol.DecisionAllow || r.Stage != "stage3_session_grant" {
		t.Fatalf("expected grant valid at +239m, got dec=%s stage=%s", r.Output.Decision, r.Stage)
	}

	// Matching refreshed LastUsed; advance +241m past LastUsed -> must expire!
	curTime = curTime.Add(241 * time.Minute)
	in3 := in1
	in3.ToolCall = protocol.ToolCall{ID: "ttl-3", Name: "write_file", Args: map[string]interface{}{"Path": target, "Content": "3"}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), in3); r.Output.Decision != protocol.DecisionForceAsk || r.Stage == "stage3_session_grant" {
		t.Fatalf("expected grant expired after +241m idle, got dec=%s stage=%s", r.Output.Decision, r.Stage)
	}

	// Re-approve, then verify ClearGrants revokes immediately.
	fx.eng.ObservePostToolUse(in3)
	if cleared := fx.eng.State.ClearGrants(conv); cleared != 1 {
		t.Fatalf("expected 1 cleared grant, got %d", cleared)
	}
	in4 := in1
	in4.ToolCall = protocol.ToolCall{ID: "ttl-4", Name: "write_file", Args: map[string]interface{}{"Path": target, "Content": "4"}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), in4); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected cleared grant to escalate again, got dec=%s stage=%s", r.Output.Decision, r.Stage)
	}

	// Shadow mode never prompts user -> PostToolUse must NOT mint a grant.
	pol := fx.eng.Watcher.Get()
	pol.Mode = config.ModeShadow
	inShadow := protocol.HookInput{
		ConversationID: "conv-shadow", WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "sh-1", Name: "write_file", Args: map[string]interface{}{"Path": target, "Content": "s"}},
	}
	rSh := fx.eng.EvaluatePreToolUse(context.Background(), inShadow)
	if rSh.Output.Decision != protocol.DecisionAllow {
		t.Fatalf("expected shadow mode allow, got %s", rSh.Output.Decision)
	}
	fx.eng.ObservePostToolUse(inShadow)
	if cnt := fx.eng.State.ActiveGrantCount(pol.SessionGrants); cnt != 0 {
		t.Fatalf("shadow mode must never mint session grants, got count=%d", cnt)
	}
}

func TestSessionGrantUnknownSSHReadOnlyMCPAndGrantsCLI(t *testing.T) {
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "review", Reason: "ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	conv := "conv-misc"

	// 1. Unknown SSH host read-only approval -> grants read-only on that host, still escalates mutations.
	inRO := protocol.HookInput{
		ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "u1", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh mystery-box "ls -la && df -h"`}},
	}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inRO); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected unknown SSH read-only to ask first, got %s", r.Output.Decision)
	}
	fx.eng.ObservePostToolUse(inRO)

	inRO2 := inRO
	inRO2.ToolCall = protocol.ToolCall{ID: "u2", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh mystery-box "journalctl -n 10"`}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inRO2); r.Output.Decision != protocol.DecisionAllow || r.Rule != "session_grant.ssh_readonly" {
		t.Fatalf("expected follow-up unknown SSH read-only to fast-allow, got dec=%s rule=%s", r.Output.Decision, r.Rule)
	}

	inMut := inRO
	inMut.ToolCall = protocol.ToolCall{ID: "u3", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh mystery-box "touch /tmp/x"`}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inMut); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected mutation on unknown SSH host to escalate despite ssh_readonly grant, got dec=%s rule=%s", r.Output.Decision, r.Rule)
	}

	// 2. Mutating MCP tool approval -> grants exact (server, tool), escalates other tools.
	inMCP := protocol.HookInput{
		ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "m1", Name: "call_mcp_tool", Args: map[string]interface{}{"ServerName": "crm", "ToolName": "update_note", "Arguments": map[string]interface{}{"id": 1}}},
	}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inMCP); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected mutating MCP tool to ask first, got %s", r.Output.Decision)
	}
	fx.eng.ObservePostToolUse(inMCP)

	inMCP2 := inMCP
	inMCP2.ToolCall = protocol.ToolCall{ID: "m2", Name: "call_mcp_tool", Args: map[string]interface{}{"ServerName": "crm", "ToolName": "update_note", "Arguments": map[string]interface{}{"id": 2}}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inMCP2); r.Output.Decision != protocol.DecisionAllow || r.Rule != "session_grant.mcp_tool" {
		t.Fatalf("expected follow-up MCP tool to fast-allow, got dec=%s rule=%s", r.Output.Decision, r.Rule)
	}

	inMCPOther := inMCP
	inMCPOther.ToolCall = protocol.ToolCall{ID: "m3", Name: "call_mcp_tool", Args: map[string]interface{}{"ServerName": "crm", "ToolName": "delete_order"}}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inMCPOther); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected different MCP tool to escalate, got dec=%s rule=%s", r.Output.Decision, r.Rule)
	}

	// 3. Read-only `agy-guard grants` and tightening `agy-guard grants clear` fast-allow in Stage 2.
	for _, cmd := range []string{"agy-guard grants", "agy-guard grants list", "agy-guard grants clear"} {
		r := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
			ConversationID: conv, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
			ToolCall: protocol.ToolCall{ID: "cli-" + cmd, Name: "run_command", Args: map[string]interface{}{"CommandLine": cmd}},
		})
		if r.Output.Decision != protocol.DecisionAllow || r.Stage != "stage2_rules" {
			t.Fatalf("expected %q to fast-allow in stage2, got dec=%s stage=%s", cmd, r.Output.Decision, r.Stage)
		}
	}
}

func TestSessionGrantSharedAcrossParentAndSubagents(t *testing.T) {
	base := isolateTempDir(t)
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "review", Reason: "ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	brainDir := filepath.Join(base, "brain")
	parentID := "11111111-2222-3333-4444-555555555555"
	subAID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	subBID := "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
	otherChatID := "99999999-8888-7777-6666-555555555555"

	writeTranscript := func(id, firstLine string) string {
		logs := filepath.Join(brainDir, id, ".system_generated", "logs")
		if err := os.MkdirAll(logs, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(logs, "transcript.jsonl")
		if err := os.WriteFile(p, []byte(firstLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	parentT := writeTranscript(parentID, `{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nReview PRs and update shared scripts\n</USER_REQUEST>"}`)
	subAT := writeTranscript(subAID, `{"step_index":0,"source":"SYSTEM","type":"SYSTEM_MESSAGE","content":"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-30T00:00:00Z sender=`+parentID+` priority=MESSAGE_PRIORITY_HIGH content=Subagent A\n</SYSTEM_MESSAGE>"}`)
	subBT := writeTranscript(subBID, `{"step_index":0,"source":"SYSTEM","type":"SYSTEM_MESSAGE","content":"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-30T00:00:00Z sender=`+parentID+` priority=MESSAGE_PRIORITY_HIGH content=Subagent B\n</SYSTEM_MESSAGE>"}`)
	otherT := writeTranscript(otherChatID, `{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nUnrelated chat\n</USER_REQUEST>"}`)

	extDir := filepath.Join(base, "ext-shared-tree")
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. User approves an external write in Subagent A -> grant is minted on the parent tree root.
	inSubA := protocol.HookInput{
		ConversationID: subAID, TranscriptPath: subAT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "sa-1", Name: "write_file", Args: map[string]interface{}{"Path": filepath.Join(extDir, "a.py"), "Content": "1"}},
	}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inSubA); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected initial Subagent A external write to ask, got %s", r.Output.Decision)
	}
	fx.eng.ObservePostToolUse(inSubA)

	// 2. Sibling Subagent B AND Parent immediately inherit the grant with 0 extra LLM calls!
	beforeCalls := cls.calls
	for _, tc := range []struct {
		name string
		id   string
		tp   string
		file string
	}{
		{"sibling Subagent B", subBID, subBT, "b.py"},
		{"parent chat", parentID, parentT, "c.py"},
	} {
		rep := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
			ConversationID: tc.id, TranscriptPath: tc.tp, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
			ToolCall: protocol.ToolCall{ID: "inh-" + tc.name, Name: "write_file", Args: map[string]interface{}{"Path": filepath.Join(extDir, tc.file), "Content": "2"}},
		})
		if rep.Output.Decision != protocol.DecisionAllow || rep.Stage != "stage3_session_grant" || cls.calls != beforeCalls {
			t.Fatalf("%s should inherit Subagent A grant with 0 LLM calls, got dec=%s stage=%s calls=%d->%d", tc.name, rep.Output.Decision, rep.Stage, beforeCalls, cls.calls)
		}
	}

	// 3. Separate top-level chat MUST stay completely isolated!
	repOther := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: otherChatID, TranscriptPath: otherT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "oth-1", Name: "write_file", Args: map[string]interface{}{"Path": filepath.Join(extDir, "d.py"), "Content": "3"}},
	})
	if repOther.Output.Decision != protocol.DecisionForceAsk || repOther.Stage == "stage3_session_grant" {
		t.Fatalf("separate chat must NOT inherit parent/subagent grants, got dec=%s stage=%s", repOther.Output.Decision, repOther.Stage)
	}

	// 4. Parent approves a non-destructive POST to api.example.org -> Subagent B fast-allows follow-up POST to same host,
	//    while DELETE to api.example.org or POST to other.example.org still escalates!
	inAPI := protocol.HookInput{
		ConversationID: parentID, TranscriptPath: parentT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "api-1", Name: "run_command", Args: map[string]interface{}{"CommandLine": `Invoke-RestMethod -Uri "https://api.example.org/v1/query" -Method Post -Body '{"q":1}'`}},
	}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inAPI); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected initial API POST to ask, got %s", r.Output.Decision)
	}
	fx.eng.ObservePostToolUse(inAPI)

	beforeAPI := cls.calls
	repSubAPI := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: subBID, TranscriptPath: subBT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "api-2", Name: "run_command", Args: map[string]interface{}{"CommandLine": `Invoke-RestMethod -Uri "https://api.example.org/v1/items" -Method Post -Body '{"q":2}'`}},
	})
	if repSubAPI.Output.Decision != protocol.DecisionAllow || repSubAPI.Rule != "session_grant.http_host" || cls.calls != beforeAPI {
		t.Fatalf("expected Subagent B to inherit http_host grant for api.example.org, got dec=%s rule=%s calls=%d->%d", repSubAPI.Output.Decision, repSubAPI.Rule, beforeAPI, cls.calls)
	}

	repDelAPI := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: subBID, TranscriptPath: subBT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "api-3", Name: "run_command", Args: map[string]interface{}{"CommandLine": `Invoke-RestMethod -Uri "https://api.example.org/v1/items/1" -Method Delete`}},
	})
	if repDelAPI.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected HTTP DELETE to escalate despite http_host grant, got %s", repDelAPI.Output.Decision)
	}

	// 5. If Parent reads .env, Subagent B inherits read_secrets taint and suspends outbound http_host grant!
	fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: parentID, TranscriptPath: parentT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "p-env", Name: "read_file", Args: map[string]interface{}{"Path": filepath.Join(fx.wsDir, ".env")}},
	})
	repTaintedSub := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: subBID, TranscriptPath: subBT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "api-4", Name: "run_command", Args: map[string]interface{}{"CommandLine": `Invoke-RestMethod -Uri "https://api.example.org/v1/items" -Method Post -Body '{"q":3}'`}},
	})
	if repTaintedSub.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected parent read_secrets taint to suspend subagent http_host grant, got %s (%s)", repTaintedSub.Output.Decision, repTaintedSub.Stage)
	}
}

func TestDotNetFileWriteTrustedExternalAndProtectedBoundaries(t *testing.T) {
	base := isolateTempDir(t)
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "ext_write", Reason: "ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	// 1. Multi-line launcher script using [IO.File]::WriteAllText inside trusted_rw,
	//    even when the here-string content references a remote path on another machine -> FAST ALLOW (0 LLM calls).
	launcherScript := "$localDir = '" + filepath.Join(fx.trustedRW, "launchers") + "'\n" +
		"New-Item -ItemType Directory -Path $localDir -Force | Out-Null\n" +
		"$start32 = @'\n" +
		"@echo off\n" +
		"call \"C:\\Users\\remote\\Documents\\llms\\run.cmd\" --preset fast\n" +
		"'@\n" +
		"[IO.File]::WriteAllText((Join-Path $localDir 'start.cmd'), $start32, [System.Text.UTF8Encoding]::new($false))"

	rTrusted := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: "conv-dn-trusted", WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "dn-1", Name: "run_command", Args: map[string]interface{}{"CommandLine": launcherScript}},
	})
	if rTrusted.Output.Decision != protocol.DecisionAllow || rTrusted.Stage != "stage2_rules" || cls.calls != 0 {
		t.Fatalf("expected trusted_rw [IO.File]::WriteAllText launcher script to fast-allow, got dec=%s stage=%s rule=%s calls=%d", rTrusted.Output.Decision, rTrusted.Stage, rTrusted.Rule, cls.calls)
	}

	// 2. Standalone [IO.File]::WriteAllText inside trusted_rw -> FAST ALLOW (0 LLM calls).
	rStandalone := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: "conv-dn-standalone", WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "dn-2", Name: "run_command", Args: map[string]interface{}{"CommandLine": `[IO.File]::WriteAllText("` + filepath.Join(fx.trustedRW, "cfg.json") + `", "{}")`}},
	})
	if rStandalone.Output.Decision != protocol.DecisionAllow || rStandalone.Stage != "stage2_rules" || cls.calls != 0 {
		t.Fatalf("expected standalone trusted_rw WriteAllText to fast-allow, got dec=%s stage=%s rule=%s calls=%d", rStandalone.Output.Decision, rStandalone.Stage, rStandalone.Rule, cls.calls)
	}

	// 3. [IO.File]::WriteAllText targeting $env:USERPROFILE\.gemini\config\hooks.json -> Stage 0 FORCE_ASK (0 LLM calls).
	rProtEnv := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: "conv-dn-prot", WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "dn-3", Name: "run_command", Args: map[string]interface{}{"CommandLine": `[IO.File]::WriteAllText("$env:USERPROFILE\.gemini\config\hooks.json", "{}")`}},
	})
	if rProtEnv.Output.Decision != protocol.DecisionForceAsk || rProtEnv.Stage != "stage0_meta" || cls.calls != 0 {
		t.Fatalf("expected protected WriteAllText via $env:USERPROFILE to hit stage0_meta, got dec=%s stage=%s rule=%s calls=%d", rProtEnv.Output.Decision, rProtEnv.Stage, rProtEnv.Rule, cls.calls)
	}

	// 4. [IO.File]::WriteAllText targeting deny_write_paths -> Stage 0 DENY (0 LLM calls).
	rDeny := fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: "conv-dn-deny", WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "dn-4", Name: "run_command", Args: map[string]interface{}{"CommandLine": `[IO.File]::WriteAllText("` + filepath.Join(fx.managedDir, "item.txt") + `", "x")`}},
	})
	if rDeny.Output.Decision != protocol.DecisionDeny || rDeny.Stage != "stage0_meta" || cls.calls != 0 {
		t.Fatalf("expected deny_write_paths WriteAllText to hit stage0_meta DENY, got dec=%s stage=%s rule=%s calls=%d", rDeny.Output.Decision, rDeny.Stage, rDeny.Rule, cls.calls)
	}

	// 5. [IO.File]::WriteAllText targeting external folder -> routes to Stage 4 (not Stage 0),
	//    and approving it mints a dir_write grant so follow-up writes to that external folder fast-allow!
	extDir := filepath.Join(base, "ext-agent-cfg")
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatal(err)
	}
	inExt1 := protocol.HookInput{
		ConversationID: "conv-dn-ext", WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "dn-5", Name: "run_command", Args: map[string]interface{}{"CommandLine": `[IO.File]::WriteAllText("` + filepath.Join(extDir, "models.json") + `", "{}")`}},
	}
	rExt1 := fx.eng.EvaluatePreToolUse(context.Background(), inExt1)
	if rExt1.Output.Decision != protocol.DecisionForceAsk || rExt1.Stage != "stage4_llm" || cls.calls != 1 {
		t.Fatalf("expected external WriteAllText to route to stage4_llm, got dec=%s stage=%s rule=%s calls=%d", rExt1.Output.Decision, rExt1.Stage, rExt1.Rule, cls.calls)
	}
	fx.eng.ObservePostToolUse(inExt1)

	inExt2 := inExt1
	inExt2.ToolCall = protocol.ToolCall{ID: "dn-6", Name: "run_command", Args: map[string]interface{}{"CommandLine": `[IO.File]::WriteAllText("` + filepath.Join(extDir, "other.json") + `", "{}")`}}
	rExt2 := fx.eng.EvaluatePreToolUse(context.Background(), inExt2)
	if rExt2.Output.Decision != protocol.DecisionAllow || rExt2.Stage != "stage3_session_grant" || cls.calls != 1 {
		t.Fatalf("expected follow-up external WriteAllText to fast-allow via dir_write session grant, got dec=%s stage=%s rule=%s calls=%d", rExt2.Output.Decision, rExt2.Stage, rExt2.Rule, cls.calls)
	}
}

func TestRecentUserApprovalsPassedToStage4AcrossParentAndSubagents(t *testing.T) {
	base := isolateTempDir(t)
	cls := &stubClassifier{verdict: classifier.Verdict{Verdict: "ask", Risk: "medium", Category: "review", Reason: "ask", Model: "stub"}}
	fx := newTestFixture(t, cls)
	defer fx.cleanup()

	curTime := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	fx.eng.State.nowFunc = func() time.Time { return curTime }

	brainDir := filepath.Join(base, "brain-approvals")
	parentID := "11111111-aaaa-bbbb-cccc-000000000001"
	subAID := "22222222-aaaa-bbbb-cccc-000000000002"
	subBID := "33333333-aaaa-bbbb-cccc-000000000003"
	otherID := "99999999-aaaa-bbbb-cccc-000000000009"

	writeTranscript := func(id, firstLine string) string {
		logs := filepath.Join(brainDir, id, ".system_generated", "logs")
		if err := os.MkdirAll(logs, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(logs, "transcript.jsonl")
		if err := os.WriteFile(p, []byte(firstLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	parentT := writeTranscript(parentID, `{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nSet up compute node\n</USER_REQUEST>"}`)
	subAT := writeTranscript(subAID, `{"step_index":0,"source":"SYSTEM","type":"SYSTEM_MESSAGE","content":"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-30T00:00:00Z sender=`+parentID+` priority=MESSAGE_PRIORITY_HIGH content=Probe node\n</SYSTEM_MESSAGE>"}`)
	subBT := writeTranscript(subBID, `{"step_index":0,"source":"SYSTEM","type":"SYSTEM_MESSAGE","content":"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-30T00:00:00Z sender=`+parentID+` priority=MESSAGE_PRIORITY_HIGH content=Configure node\n</SYSTEM_MESSAGE>"}`)
	otherT := writeTranscript(otherID, `{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nSeparate chat\n</USER_REQUEST>"}`)

	// 1. One-shot command that does NOT mint a SessionGrant (unrecognized .NET call):
	//    User approves it in Subagent A -> recorded in RecentApprovals on parent root.
	inOneShot := protocol.HookInput{
		ConversationID: subAID, TranscriptPath: subAT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "os-1", Name: "run_command", Args: map[string]interface{}{"CommandLine": `[System.Net.Dns]::GetHostAddresses("198.51.100.42")`}},
	}
	if r := fx.eng.EvaluatePreToolUse(context.Background(), inOneShot); r.Output.Decision != protocol.DecisionForceAsk {
		t.Fatalf("expected one-shot .NET probe to ask, got %s", r.Output.Decision)
	}
	fx.eng.ObservePostToolUse(inOneShot)
	if cnt := fx.eng.State.ActiveGrantCount(fx.eng.Watcher.Get().SessionGrants); cnt != 0 {
		t.Fatalf("one-shot .NET call should not mint a deterministic grant, got count=%d", cnt)
	}

	// 2. Stage 0 meta_guard approval (hooks.json) MUST NOT be recorded in RecentApprovals.
	home, _ := os.UserHomeDir()
	inMeta := protocol.HookInput{
		ConversationID: parentID, TranscriptPath: parentT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "m-0", Name: "write_file", Args: map[string]interface{}{"Path": filepath.Join(home, ".gemini", "config", "hooks.json"), "Content": "{}"}},
	}
	fx.eng.EvaluatePreToolUse(context.Background(), inMeta)
	fx.eng.ObservePostToolUse(inMeta)

	// 3. Sibling Subagent B hitting Stage 4 sees Subagent A's one-shot approval in RecentApprovals & rendered prompt,
	//    and does NOT see hooks.json, AND shares the root ConversationID for warm classifier thread reuse!
	inSubB := protocol.HookInput{
		ConversationID: subBID, TranscriptPath: subBT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "sb-1", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh mystery-node "hostname"`}},
	}
	fx.eng.EvaluatePreToolUse(context.Background(), inSubB)
	if cls.lastReq.ConversationID != parentID {
		t.Fatalf("expected Stage 4 request to key warm thread on root parentID %s, got %s", parentID, cls.lastReq.ConversationID)
	}
	if len(cls.lastReq.RecentApprovals) != 1 || !strings.Contains(cls.lastReq.RecentApprovals[0], "198.51.100.42") {
		t.Fatalf("expected Subagent B to see Subagent A one-shot approval (and not hooks.json), got %+v", cls.lastReq.RecentApprovals)
	}
	rendered := classifier.BuildUserPrompt(cls.lastReq)
	if !strings.Contains(rendered, "## Earlier Prompts Explicitly Approved by User in This Session") || !strings.Contains(rendered, "198.51.100.42") {
		t.Fatalf("expected rendered Stage 4 prompt to include Earlier Prompts section, got:\n%s", rendered)
	}

	// 4. Separate top-level chat MUST NOT see RecentApprovals from parentID.
	fx.eng.EvaluatePreToolUse(context.Background(), protocol.HookInput{
		ConversationID: otherID, TranscriptPath: otherT, WorkspacePaths: []string{fx.wsDir}, Cwd: fx.wsDir,
		ToolCall: protocol.ToolCall{ID: "oth-1", Name: "run_command", Args: map[string]interface{}{"CommandLine": `ssh mystery-node "hostname"`}},
	})
	if len(cls.lastReq.RecentApprovals) != 0 {
		t.Fatalf("separate chat must not see another chat's RecentApprovals, got %+v", cls.lastReq.RecentApprovals)
	}

	// 5. TTL expiration clears stale RecentApprovals.
	curTime = curTime.Add(245 * time.Minute)
	if got := fx.eng.State.RecentApprovalDescriptions(parentID, fx.eng.Watcher.Get().SessionGrants); len(got) != 0 {
		t.Fatalf("expected RecentApprovals to expire after TTL, got %+v", got)
	}
}
