package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"agy-guard/internal/ast"
	"agy-guard/internal/audit"
	"agy-guard/internal/classifier"
	"agy-guard/internal/config"
	"agy-guard/internal/protocol"
	"agy-guard/internal/transcript"
)

// EvalReport bundles the Antigravity protojson output with rich trace details for `agy-guard test` and audit logs.
type EvalReport struct {
	Output         protocol.PreToolUseOutput `json:"output"`
	EngineDecision string                    `json:"engine_decision"`
	Stage          string                    `json:"stage"`
	Rule           string                    `json:"rule"`
	Risk           string                    `json:"risk"`
	Reason         string                    `json:"reason"`
	HostContext    string                    `json:"host_context,omitempty"`
	PathZone       string                    `json:"path_zone,omitempty"`
	Taints         []string                  `json:"taints,omitempty"`
	SessionGrant   string                    `json:"session_grant,omitempty"`
	Model          string                    `json:"model,omitempty"`
	LatencyMS      int64                     `json:"latency_ms"`
	Parsed         *ast.ParseResult          `json:"parsed,omitempty"`
}

// Engine orchestrates Stages 0 -> 1 -> 2 -> 3 -> 4 cleanly and fail-closed.
type Engine struct {
	Watcher    *config.Watcher
	Analyzer   *ast.Analyzer
	State      *StateStore
	Classifier classifier.Classifier
	Audit      *audit.Logger
}

func New(watcher *config.Watcher, analyzer *ast.Analyzer, cls classifier.Classifier, logger *audit.Logger) *Engine {
	return &Engine{
		Watcher:    watcher,
		Analyzer:   analyzer,
		State:      NewStateStore(),
		Classifier: cls,
		Audit:      logger,
	}
}

// EvaluatePreToolUse executes the full 5-stage pipeline for one PreToolUse hook call.
func (e *Engine) EvaluatePreToolUse(ctx context.Context, in protocol.HookInput) (rep EvalReport) {
	start := time.Now()
	pol := e.Watcher.Get()
	kind := protocol.ClassifyTool(in.ToolCall.Name)
	summary := summarizeToolCall(in.ToolCall, kind)
	grantScopeID := e.State.ResolveGrantScope(in.ConversationID, in.TranscriptPath)
	var parsed *ast.ParseResult
	var r2 ruleEval
	var postTaints []string

	// Panic safety: NEVER panic out into Antigravity's fail-open hook runner.
	defer func() {
		if r := recover(); r != nil {
			rep = EvalReport{
				Output: protocol.PreToolUseOutput{
					Decision: protocol.DecisionForceAsk,
					Reason:   fmt.Sprintf("agy-guard internal fail-closed recovery: %v", r),
				},
				EngineDecision: protocol.DecisionForceAsk,
				Stage:          "fail_closed_panic",
				Rule:           "internal.panic_recovery",
				Risk:           "high",
				Reason:         fmt.Sprintf("recovered panic: %v", r),
				LatencyMS:      time.Since(start).Milliseconds(),
			}
		}
		rep.LatencyMS = time.Since(start).Milliseconds()

		// Shadow mode returns allow to Antigravity while logging the exact decision it WOULD enforce.
		effective := rep.EngineDecision
		if pol != nil && pol.Mode == config.ModeShadow {
			effective = protocol.DecisionAllow
			rep.Output = protocol.PreToolUseOutput{Decision: protocol.DecisionAllow}
		} else {
			rep.Output = protocol.PreToolUseOutput{
				Decision: effective,
			}
			if effective != protocol.DecisionAllow {
				rep.Output.Reason = rep.Reason
			}
		}

		var grantCandidate *SessionGrant
		if effective == protocol.DecisionForceAsk || effective == protocol.DecisionAsk {
			grantCandidate = buildGrantCandidate(in, kind, parsed, r2, rep.Stage, rep.Risk, postTaints, pol)
		}

		approvalSummary := summarizeForApprovalMemory(in.ToolCall, kind, summary)
		e.State.RecordPreDecision(in.ConversationID, grantScopeID, in.ToolCall.ID, in.ToolCall.Name, summary, approvalSummary, rep.Rule, rep.EngineDecision, effective, grantCandidate)
		e.Audit.Log(audit.Entry{
			Event:          "pre_tool_use",
			Mode:           string(modeOf(pol)),
			ConversationID: in.ConversationID,
			ToolCallID:     in.ToolCall.ID,
			ToolName:       in.ToolCall.Name,
			ToolKind:       string(kind),
			Summary:        summary,
			EffectiveDec:   effective,
			EngineDec:      rep.EngineDecision,
			Stage:          rep.Stage,
			Rule:           rep.Rule,
			Risk:           rep.Risk,
			Reason:         rep.Reason,
			HostContext:    rep.HostContext,
			PathZone:       rep.PathZone,
			Taints:         rep.Taints,
			SessionGrant:   rep.SessionGrant,
			Model:          rep.Model,
			LatencyMS:      rep.LatencyMS,
			RawArgKeys:     sortedKeys(in.ToolCall.Args),
		})
	}()

	// Stage 1: Dual-Shell AST Decomposition (for shell calls).
	if kind == protocol.ToolShellExec {
		cmdLine := in.ToolCall.CommandLine()
		res := e.Analyzer.Analyze(cmdLine, ast.DialectPowerShell, pol)
		parsed = &res
		rep.Parsed = parsed
	}

	// Stage 0: Unconditional Meta-Guard & Catastrophic Hard Denies.
	if s0 := checkStage0MetaGuard(in, kind, parsed, pol); s0.decided {
		rep.EngineDecision = s0.verdict
		rep.Stage = "stage0_meta"
		rep.Rule = s0.rule
		rep.Risk = s0.risk
		rep.Reason = s0.reason
		return rep
	}

	// Update & fetch session taints (Stage 3; inherits parent read_secrets taint for subagents).
	taints := e.State.ActiveTaintsForTree(in.ConversationID, grantScopeID)
	rep.Taints = taints
	e.State.ObserveTaint(in, kind, pol)
	postTaints = e.State.ActiveTaintsForTree(in.ConversationID, grantScopeID)

	// Stage 2: Fast Deterministic Policy Engine (<1-5ms).
	r2 = evaluateStage2Rules(in, kind, parsed, pol, taints)
	rep.HostContext = r2.hostContext
	rep.PathZone = r2.pathZone
	switch r2.outcome {
	case "allow":
		rep.EngineDecision = protocol.DecisionAllow
		rep.Stage = "stage2_rules"
		rep.Rule = r2.rule
		rep.Risk = r2.risk
		rep.Reason = r2.reason
		return rep
	case "deny":
		rep.EngineDecision = protocol.DecisionDeny
		rep.Stage = "stage2_rules"
		rep.Rule = r2.rule
		rep.Risk = r2.risk
		rep.Reason = r2.reason
		return rep
	case "force_ask":
		rep.EngineDecision = protocol.DecisionForceAsk
		rep.Stage = "stage2_rules"
		rep.Rule = r2.rule
		rep.Risk = r2.risk
		rep.Reason = r2.reason
		return rep
	}

	// Stage 3a: Session-Scoped Permission Grants (shared across parent + subagent conversation tree;
	// ONLY checked after Stage 0 and Stage 2 ambiguous).
	if pol != nil && pol.SessionGrants.Enabled {
		if matched, ok := e.State.MatchGrant(grantScopeID, pol.SessionGrants, func(grants []SessionGrant) ([]int, bool) {
			return matchSessionGrants(in, kind, parsed, grants, postTaints, pol)
		}); ok && matched != nil {
			rep.EngineDecision = protocol.DecisionAllow
			rep.Stage = "stage3_session_grant"
			rep.Rule = "session_grant." + string(matched.Kind)
			rep.Risk = "low"
			rep.SessionGrant = matched.Description
			rep.Reason = "Matched session grant: " + matched.Description
			return rep
		}
	}

	// Stage 3b: Circuit Breaker before spending LLM calls on a wedged/looping agent.
	if pol != nil {
		if tripped, msg := e.State.CheckCircuitBreaker(in.ConversationID, pol.CircuitBreaker); tripped {
			rep.EngineDecision = protocol.DecisionForceAsk
			rep.Stage = "stage3_breaker"
			rep.Rule = "circuit_breaker.tripped"
			rep.Risk = "high"
			rep.Reason = msg
			return rep
		}
	}

	// Stage 4: Reasoning-Blind LLM Classifier (Codex app-server / Ollama).
	if pol == nil || !pol.Classifier.Enabled || e.Classifier == nil {
		rep.EngineDecision = protocol.DecisionForceAsk
		rep.Stage = "stage4_disabled"
		rep.Rule = r2.rule
		rep.Risk = r2.risk
		rep.Reason = fmt.Sprintf("Ambiguous action (%s) and Stage 4 classifier disabled -> asking user.", r2.reason)
		return rep
	}

	cleanCtx := transcript.Extract(
		in.TranscriptPath,
		in.LastUserInput,
		pol.Classifier.MaxUserTurns,
		pol.Classifier.MaxPriorToolCalls,
	)

	timeout := time.Duration(pol.Classifier.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > 16*time.Second {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req := classifier.Request{
		ConversationID:  grantScopeID,
		ToolName:        in.ToolCall.Name,
		ToolKind:        string(kind),
		Summary:         summary,
		Cwd:             in.Cwd,
		WorkspacePaths:  in.WorkspacePaths,
		HostContext:     r2.hostContext,
		HostTier:        hostTierOf(pol, r2.hostContext),
		PathZone:        r2.pathZone,
		Taints:          taints,
		SessionGrants:   e.State.ActiveGrantDescriptions(grantScopeID, pol.SessionGrants),
		RecentApprovals: e.State.RecentApprovalDescriptions(grantScopeID, pol.SessionGrants),
		RuleHint:        r2.rule + ": " + r2.reason,
		CommandPreview:  extractCommandPreview(in.ToolCall, kind),
		EditPreview:     extractEditPreview(in.ToolCall, kind),
		ToolArgsPreview: extractToolArgsPreview(in.ToolCall, kind),
		Parsed:          parsed,
		Transcript:      cleanCtx,
		Policy:          pol,
	}

	verdict, err := e.Classifier.Classify(cctx, req)
	if err != nil {
		// Strict fail-closed on classifier timeout / error!
		rep.EngineDecision = protocol.DecisionForceAsk
		rep.Stage = "stage4_fail_closed"
		rep.Rule = "classifier.error_fail_closed"
		rep.Risk = "high"
		rep.Reason = fmt.Sprintf("agy-guard classifier unavailable (%v) — failing closed to ask approval for: %s", err, summary)
		return rep
	}

	rep.Stage = "stage4_llm"
	rep.Rule = "classifier." + verdict.Category
	rep.Risk = verdict.Risk
	rep.Model = verdict.Model
	rep.Reason = fmt.Sprintf("[%s/%s] %s", verdict.Model, verdict.Risk, verdict.Reason)
	switch verdict.Verdict {
	case "allow":
		// Extra safety: never let classifier auto-allow a critical risk.
		if verdict.Risk == "critical" {
			rep.EngineDecision = protocol.DecisionForceAsk
		} else {
			rep.EngineDecision = protocol.DecisionAllow
		}
	case "deny":
		rep.EngineDecision = protocol.DecisionDeny
	default:
		rep.EngineDecision = protocol.DecisionForceAsk
	}
	return rep
}

// ObservePostToolUse correlates user approvals after a force_ask, mints eligible
// conversation-scoped session grants, and logs the observation.
func (e *Engine) ObservePostToolUse(in protocol.HookInput) {
	pol := e.Watcher.Get()
	var grantCfg config.SessionGrantsConfig
	if pol != nil {
		grantCfg = pol.SessionGrants
	}
	pending, approved, minted := e.State.ObservePostTool(in.ConversationID, in.ToolCall.ID, grantCfg)
	if !approved {
		return
	}
	mintedDesc := ""
	if minted != nil {
		mintedDesc = minted.Description
	}
	e.Audit.Log(audit.Entry{
		Event:          "post_tool_use",
		Mode:           string(modeOf(pol)),
		ConversationID: in.ConversationID,
		ToolCallID:     in.ToolCall.ID,
		ToolName:       pending.ToolName,
		ToolKind:       string(protocol.ClassifyTool(pending.ToolName)),
		Summary:        pending.Summary,
		EffectiveDec:   "approved_by_user",
		EngineDec:      protocol.DecisionForceAsk,
		Stage:          "post_observed",
		Rule:           pending.Rule,
		SessionGrant:   mintedDesc,
		UserApproved:   true,
	})
}

func summarizeToolCall(tc protocol.ToolCall, kind protocol.ToolKind) string {
	switch kind {
	case protocol.ToolShellExec:
		s := tc.CommandLine()
		if len(s) > 220 {
			return s[:220] + "..."
		}
		return s
	case protocol.ToolFileRead, protocol.ToolFileWrite, protocol.ToolFileEdit:
		return fmt.Sprintf("%s(%s)", tc.Name, tc.TargetPath())
	case protocol.ToolShellInput:
		act := tc.ArgString("Action", "action")
		tid := tc.ArgString("TaskId", "taskId", "CommandId", "commandId")
		inp := tc.ArgString("Input", "input")
		if len(inp) > 140 {
			inp = inp[:140] + "..."
		}
		if act != "" {
			if inp != "" {
				return fmt.Sprintf("%s(action=%s, task=%s, input=%q)", tc.Name, act, tid, inp)
			}
			return fmt.Sprintf("%s(action=%s, task=%s)", tc.Name, act, tid)
		}
		return fmt.Sprintf("%s(task=%s, input=%q)", tc.Name, tid, inp)
	case protocol.ToolMCP:
		srv := tc.ArgString("ServerName", "serverName")
		tool := tc.ArgString("ToolName", "toolName")
		var argPayload interface{}
		if v, ok := tc.Args["Arguments"]; ok && v != nil {
			argPayload = v
		} else if len(tc.Args) > 0 {
			argPayload = tc.Args
		}
		argStr := "{}"
		if argPayload != nil {
			if b, err := json.Marshal(argPayload); err == nil {
				argStr = string(b)
			}
		}
		if len(argStr) > 180 {
			argStr = argStr[:180] + "..."
		}
		if srv != "" || tool != "" {
			return fmt.Sprintf("%s(%s.%s %s)", tc.Name, srv, tool, argStr)
		}
		return fmt.Sprintf("%s(%s)", tc.Name, argStr)
	default:
		if len(tc.Args) == 0 {
			return tc.Name
		}
		b, _ := json.Marshal(tc.Args)
		s := string(b)
		if len(s) > 200 {
			s = s[:200] + "..."
		}
		return fmt.Sprintf("%s(%s)", tc.Name, s)
	}
}

func summarizeForApprovalMemory(tc protocol.ToolCall, kind protocol.ToolKind, fallback string) string {
	const maxApprovalLen = 450
	switch kind {
	case protocol.ToolShellExec:
		s := tc.CommandLine()
		if len(s) > maxApprovalLen {
			return s[:maxApprovalLen] + "..."
		}
		return s
	case protocol.ToolMCP:
		srv := tc.ArgString("ServerName", "serverName")
		tool := tc.ArgString("ToolName", "toolName")
		var argPayload interface{}
		if v, ok := tc.Args["Arguments"]; ok && v != nil {
			argPayload = v
		} else if len(tc.Args) > 0 {
			argPayload = tc.Args
		}
		argStr := "{}"
		if argPayload != nil {
			if b, err := json.Marshal(argPayload); err == nil {
				argStr = string(b)
			}
		}
		if len(argStr) > maxApprovalLen {
			argStr = argStr[:maxApprovalLen] + "..."
		}
		if srv != "" || tool != "" {
			return fmt.Sprintf("%s(%s.%s %s)", tc.Name, srv, tool, argStr)
		}
		return fmt.Sprintf("%s(%s)", tc.Name, argStr)
	default:
		return fallback
	}
}

func clipHeadTail(s string, head, tail int) string {
	if len(s) <= head+tail {
		return s
	}
	omitted := len(s) - head - tail
	return fmt.Sprintf("%s\n...<omitted %d chars>...\n%s", s[:head], omitted, s[len(s)-tail:])
}

func extractCommandPreview(tc protocol.ToolCall, kind protocol.ToolKind) string {
	if kind != protocol.ToolShellExec {
		return ""
	}
	cmd := tc.CommandLine()
	if cmd == "" {
		return ""
	}
	// Pass the complete command up to 32 KB so Stage 4 never has to guess what an inline script does;
	// for giant pastes >32 KB, preserve both head (24 KB) and tail (8 KB).
	return clipHeadTail(cmd, 24000, 8000)
}

func extractEditPreview(tc protocol.ToolCall, kind protocol.ToolKind) string {
	if kind != protocol.ToolFileEdit && kind != protocol.ToolFileWrite {
		return ""
	}
	if kind == protocol.ToolFileWrite {
		if c := tc.ArgString("Content", "content", "CodeContent", "codeContent"); c != "" {
			return "Content:\n" + clipHeadTail(c, 18000, 6000)
		}
		return ""
	}
	// edit_file / replace_file_content / multi_replace_file_content
	tgt := tc.ArgString("Target", "target", "TargetContent", "targetContent")
	rep := tc.ArgString("Replacement", "replacement", "ReplacementContent", "replacementContent")
	if tgt != "" || rep != "" {
		return fmt.Sprintf("--- Target ---\n%s\n+++ Replacement +++\n%s", clipHeadTail(tgt, 9000, 3000), clipHeadTail(rep, 9000, 3000))
	}
	if edits, ok := tc.Args["Edits"]; ok && edits != nil {
		b, _ := json.Marshal(edits)
		return "Edits:\n" + clipHeadTail(string(b), 18000, 6000)
	}
	if chunks, ok := tc.Args["ReplacementChunks"]; ok && chunks != nil {
		b, _ := json.Marshal(chunks)
		return "ReplacementChunks:\n" + clipHeadTail(string(b), 18000, 6000)
	}
	return ""
}

func extractToolArgsPreview(tc protocol.ToolCall, kind protocol.ToolKind) string {
	if kind == protocol.ToolShellExec || kind == protocol.ToolFileEdit || kind == protocol.ToolFileWrite || len(tc.Args) == 0 {
		return ""
	}
	b, err := json.Marshal(tc.Args)
	if err != nil {
		return ""
	}
	return clipHeadTail(string(b), 12000, 4000)
}

func hostTierOf(pol *config.Policy, host string) string {
	if pol == nil || host == "" || host == "local" {
		return "local"
	}
	_, hp, _ := pol.LookupSSHHost(host)
	return string(hp.Tier)
}

func modeOf(pol *config.Policy) config.Mode {
	if pol == nil {
		return config.ModeEnforce
	}
	return pol.Mode
}

func sortedKeys(m map[string]interface{}) []string {
	if len(m) == 0 {
		return nil
	}
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
