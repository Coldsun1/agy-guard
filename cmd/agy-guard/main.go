package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"agy-guard/internal/ast"
	"agy-guard/internal/audit"
	"agy-guard/internal/classifier"
	"agy-guard/internal/config"
	"agy-guard/internal/engine"
	"agy-guard/internal/ipc"
	"agy-guard/internal/protocol"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "hook":
		runHook(os.Args[2:])
	case "daemon":
		runDaemon(os.Args[2:])
	case "test":
		runTest(os.Args[2:])
	case "tail":
		runTail(os.Args[2:])
	case "review":
		runReview(os.Args[2:])
	case "grants":
		runGrants(os.Args[2:])
	case "ssh":
		runSSH(os.Args[2:])
	case "dir":
		runDir(os.Args[2:])
	case "mode":
		runMode(os.Args[2:])
	case "status":
		runStatus()
	case "stop":
		runStop()
	case "init":
		runInit(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`agy-guard — Dual-shell AST + reasoning-blind LLM permission guard for Antigravity

Commands:
  hook pre|post           Antigravity PreToolUse / PostToolUse hook entrypoint (fail-closed)
  daemon [--policy PATH]  Run warm background daemon (PowerShell AST + Codex app-server)
  test "<cmd>" [flags]    Dry-run a command/tool call and inspect AST, rule, and verdict
  tail [-n 25] [-f]       Stream recent decisions from audit.jsonl
  review                  Show recent user-approved force_ask prompts & rule suggestions
  grants [clear [convId]] List or revoke active conversation-scoped session grants
  ssh list|add|remove|sync  Manage SSH host tiers (compute|dev|prod) and shell dialects
  dir list|add|remove     Manage trusted out-of-workspace directories (rw|ro)
  mode [shadow|enforce]   Show or switch enforcement mode
  status                  Check daemon, classifier, and policy health
  stop                    Stop the running background daemon
  init [--sync-ssh]       Create default policy.yaml and import hosts from ~/.ssh/config`)
}

// runHook MUST ALWAYS exit 0 and emit valid protojson — never crash out into Antigravity's fail-open fallback.
func runHook(args []string) {
	defer func() {
		if r := recover(); r != nil {
			out := protocol.PreToolUseOutput{
				Decision: protocol.DecisionForceAsk,
				Reason:   fmt.Sprintf("agy-guard shim fail-closed panic: %v", r),
			}
			_, _ = os.Stdout.Write(append(out.MarshalStrict(), '\n'))
			os.Exit(0)
		}
	}()

	if len(args) == 0 {
		out := protocol.PreToolUseOutput{Decision: protocol.DecisionForceAsk, Reason: "agy-guard missing hook subcommand"}
		_, _ = os.Stdout.Write(append(out.MarshalStrict(), '\n'))
		os.Exit(0)
	}

	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		if args[0] == "post" {
			fmt.Println("{}")
			os.Exit(0)
		}
		out := protocol.PreToolUseOutput{Decision: protocol.DecisionForceAsk, Reason: "agy-guard fail-closed: stdin read error"}
		_, _ = os.Stdout.Write(append(out.MarshalStrict(), '\n'))
		os.Exit(0)
	}
	var in protocol.HookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		if args[0] == "post" {
			fmt.Println("{}")
			os.Exit(0)
		}
		out := protocol.PreToolUseOutput{Decision: protocol.DecisionForceAsk, Reason: "agy-guard fail-closed: invalid hook JSON"}
		_, _ = os.Stdout.Write(append(out.MarshalStrict(), '\n'))
		os.Exit(0)
	}

	policyPath := config.DefaultPolicyPath()

	if args[0] == "post" {
		if info, err := ipc.LoadDaemonInfo(); err == nil {
			_, _ = ipc.Call(info, ipc.RPCRequest{Action: "post", HookInput: &in}, 1500*time.Millisecond)
		}
		fmt.Println("{}")
		os.Exit(0)
	}

	// PreToolUse: prefer warm daemon (5ms fast path + warm Codex app-server + session taint state).
	if info, err := ipc.EnsureDaemon(policyPath); err == nil {
		callStart := time.Now()
		resp, err := ipc.Call(info, ipc.RPCRequest{Action: "pre", HookInput: &in}, 15*time.Second)
		if err == nil && resp.OK && resp.Report != nil {
			_, _ = os.Stdout.Write(append(resp.Report.Output.MarshalStrict(), '\n'))
			os.Exit(0)
		}
		// If the daemon exited right as we dialed (<500ms), reconnect once; if the RPC timed out,
		// fail closed directly instead of spawning an in-process codex/powershell fallback storm.
		if time.Since(callStart) < 500*time.Millisecond {
			if info2, err2 := ipc.EnsureDaemon(policyPath); err2 == nil {
				if resp2, err3 := ipc.Call(info2, ipc.RPCRequest{Action: "pre", HookInput: &in}, 14*time.Second); err3 == nil && resp2.OK && resp2.Report != nil {
					_, _ = os.Stdout.Write(append(resp2.Report.Output.MarshalStrict(), '\n'))
					os.Exit(0)
				}
			}
		}
		out := protocol.PreToolUseOutput{
			Decision: protocol.DecisionForceAsk,
			Reason:   fmt.Sprintf("agy-guard daemon RPC failed (%v) — failing closed to ask approval", err),
		}
		_, _ = os.Stdout.Write(append(out.MarshalStrict(), '\n'))
		os.Exit(0)
	}

	// In-process fallback ONLY if daemon could not start at all — strictly bounded and fail-closed.
	eng, cleanup := buildEngine(policyPath)
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rep := eng.EvaluatePreToolUse(ctx, in)
	_, _ = os.Stdout.Write(append(rep.Output.MarshalStrict(), '\n'))
	os.Exit(0)
}

func buildEngine(policyPath string) (*engine.Engine, func()) {
	watcher, err := config.NewWatcher(policyPath)
	if err != nil {
		// Still construct with defaults on bad YAML so we never crash; force_ask if needed.
		watcher, _ = config.NewWatcher("")
	}
	pol := watcher.Get()
	analyzer := ast.NewAnalyzer()
	var cls classifier.Classifier
	switch strings.ToLower(pol.Classifier.Provider) {
	case "codex":
		cls = classifier.NewCodexClassifier(pol.Classifier.CodexPath)
	case "ollama":
		cls = classifier.NewOllamaClassifier(pol.Classifier.OllamaURL, pol.Classifier.OllamaModel)
	default:
		cls = nil
	}
	logger := audit.NewLogger(config.DefaultAuditPath())
	eng := engine.New(watcher, analyzer, cls, logger)
	return eng, func() {
		analyzer.Close()
		if cls != nil {
			cls.Close()
		}
	}
}

func runDaemon(args []string) {
	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	policyPath := fs.String("policy", config.DefaultPolicyPath(), "path to policy.yaml")
	_ = fs.Parse(args)

	releaseSingleton, acquired := ipc.AcquireDaemonSingleton()
	if !acquired {
		// Another agy-guard daemon already owns this install directory; exit cleanly without
		// spawning codex.exe/powershell.exe or overwriting daemon.json.
		return
	}
	defer releaseSingleton()

	eng, cleanup := buildEngine(*policyPath)
	defer cleanup()

	// Pre-warm both the PowerShell 5.1 AST worker and Codex app-server asynchronously so first tool calls stay fast.
	go func() {
		_ = eng.Analyzer.Analyze("Write-Output warmup", ast.DialectPowerShell, eng.Watcher.Get())
	}()
	if cc, ok := eng.Classifier.(*classifier.CodexClassifier); ok {
		cc.WarmUp()
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "daemon listen error: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()

	token := ipc.GenerateToken()
	started := time.Now()
	info := ipc.DaemonInfo{
		Addr:      ln.Addr().String(),
		Token:     token,
		PID:       os.Getpid(),
		StartedAt: started.UTC().Format(time.RFC3339),
	}
	if err := ipc.SaveDaemonInfo(info); err != nil {
		fmt.Fprintf(os.Stderr, "save daemon info error: %v\n", err)
		os.Exit(1)
	}
	defer os.Remove(ipc.DaemonInfoPath())

	quit := make(chan struct{})
	go func() {
		<-quit
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-quit:
				return
			default:
				continue
			}
		}
		go handleConn(conn, token, info, started, *policyPath, eng, quit)
	}
}

func handleConn(conn net.Conn, token string, info ipc.DaemonInfo, started time.Time, policyPath string, eng *engine.Engine, quit chan struct{}) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	rd := bufio.NewReaderSize(conn, 256*1024)
	line, err := rd.ReadBytes('\n')
	if err != nil {
		return
	}
	var req ipc.RPCRequest
	if err := json.Unmarshal(line, &req); err != nil || req.Token != token {
		writeRPC(conn, ipc.RPCResponse{OK: false, Error: "unauthorized or invalid request"})
		return
	}

	switch req.Action {
	case "ping":
		writeRPC(conn, ipc.RPCResponse{OK: true})
	case "status":
		pol := eng.Watcher.Get()
		clsState := "disabled"
		if eng.Classifier != nil {
			clsState = eng.Classifier.Health()
		}
		writeRPC(conn, ipc.RPCResponse{
			OK: true,
			Status: &ipc.DaemonStatus{
				PID:             info.PID,
				Addr:            info.Addr,
				UptimeSec:       int64(time.Since(started).Seconds()),
				Mode:            string(pol.Mode),
				PolicyPath:      policyPath,
				ClassifierState: clsState,
				FastModel:       pol.Classifier.FastModel,
				SSHHostCount:    len(pol.SSHHosts),
				TrustedDirCount: len(pol.TrustedDirs),
				ActiveGrants:    eng.State.ActiveGrantCount(pol.SessionGrants),
			},
		})
	case "grants":
		pol := eng.Watcher.Get()
		writeRPC(conn, ipc.RPCResponse{
			OK:     true,
			Grants: eng.State.ListAllGrants(pol.SessionGrants),
		})
	case "grants_clear":
		cleared := eng.State.ClearGrants(req.ConversationID)
		writeRPC(conn, ipc.RPCResponse{
			OK:      true,
			Cleared: cleared,
		})
	case "shutdown":
		writeRPC(conn, ipc.RPCResponse{OK: true})
		close(quit)
	case "post":
		if req.HookInput != nil {
			eng.ObservePostToolUse(*req.HookInput)
		}
		writeRPC(conn, ipc.RPCResponse{OK: true})
	case "pre":
		if req.HookInput == nil {
			writeRPC(conn, ipc.RPCResponse{OK: false, Error: "missing hook_input"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		rep := eng.EvaluatePreToolUse(ctx, *req.HookInput)
		writeRPC(conn, ipc.RPCResponse{OK: true, Report: &rep})
	default:
		writeRPC(conn, ipc.RPCResponse{OK: false, Error: "unknown action"})
	}
}

func writeRPC(conn net.Conn, resp ipc.RPCResponse) {
	b, _ := json.Marshal(resp)
	_, _ = conn.Write(append(b, '\n'))
}

func runTest(args []string) {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	toolName := fs.String("tool", "run_command", "tool name (run_command, read_file, write_file, edit_file, call_mcp_tool)")
	cwd := fs.String("cwd", "", "working directory")
	ws := fs.String("ws", "", "active workspace path")
	userMsg := fs.String("user", "", "simulated explicit user prompt")
	policyPath := fs.String("policy", config.DefaultPolicyPath(), "path to policy.yaml")
	noLLM := fs.Bool("no-llm", false, "skip Stage 4 LLM classifier")
	asJSON := fs.Bool("json", false, "output full report JSON")
	_ = fs.Parse(args)

	if fs.NArg() == 0 {
		fmt.Println("Usage: agy-guard test [flags] \"<command or path>\"")
		os.Exit(1)
	}
	target := strings.Join(fs.Args(), " ")
	if *cwd == "" {
		*cwd, _ = os.Getwd()
	}
	var workspaces []string
	if *ws != "" {
		workspaces = append(workspaces, *ws)
	} else if *cwd != "" {
		workspaces = append(workspaces, *cwd)
	}

	toolArgs := map[string]interface{}{}
	switch protocol.ClassifyTool(*toolName) {
	case protocol.ToolShellExec:
		toolArgs["CommandLine"] = target
	case protocol.ToolFileRead, protocol.ToolFileWrite, protocol.ToolFileEdit:
		toolArgs["Path"] = target
	case protocol.ToolMCP:
		toolArgs["ToolName"] = target
	default:
		toolArgs["CommandLine"] = target
	}

	in := protocol.HookInput{
		ConversationID: "cli-test",
		WorkspacePaths: workspaces,
		Cwd:            *cwd,
		LastUserInput:  *userMsg,
		HookEventName:  "PreToolUse",
		ToolCall: protocol.ToolCall{
			ID:   "test-1",
			Name: *toolName,
			Args: toolArgs,
		},
	}

	eng, cleanup := buildEngine(*policyPath)
	defer cleanup()

	// Pre-warm both the PowerShell 5.1 AST worker and Codex app-server asynchronously so first tool calls stay fast.
	go func() {
		_ = eng.Analyzer.Analyze("Write-Output warmup", ast.DialectPowerShell, eng.Watcher.Get())
	}()
	if cc, ok := eng.Classifier.(*classifier.CodexClassifier); ok {
		cc.WarmUp()
	}
	if *noLLM {
		eng.Classifier = nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep := eng.EvaluatePreToolUse(ctx, in)

	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("Engine Decision : %s (effective in %s mode: %s)\n", strings.ToUpper(rep.EngineDecision), eng.Watcher.Get().Mode, strings.ToUpper(rep.Output.Decision))
	fmt.Printf("Stage / Rule    : %s / %s\n", rep.Stage, rep.Rule)
	fmt.Printf("Risk / Latency  : %s / %dms\n", rep.Risk, rep.LatencyMS)
	if rep.HostContext != "" {
		fmt.Printf("Host Context    : %s\n", rep.HostContext)
	}
	if rep.PathZone != "" {
		fmt.Printf("Path Zone       : %s\n", rep.PathZone)
	}
	if rep.SessionGrant != "" {
		fmt.Printf("Session Grant   : %s\n", rep.SessionGrant)
	}
	if rep.Model != "" {
		fmt.Printf("Classifier Model: %s\n", rep.Model)
	}
	if rep.Reason != "" {
		fmt.Printf("Reason          : %s\n", rep.Reason)
	}
	if rep.Parsed != nil {
		fmt.Printf("AST (%s, atoms=%d, subshell=%v, obfuscation=%v, pipeToShell=%v):\n",
			rep.Parsed.Dialect, len(rep.Parsed.Atoms), rep.Parsed.HasSubshell, rep.Parsed.HasObfuscation, rep.Parsed.HasPipeToShell)
		for i, a := range rep.Parsed.Atoms {
			fmt.Printf("  [%d] host=%s dialect=%s depth=%d bin=%s orig=%s args=%q\n",
				i, a.HostContext, a.Dialect, a.Depth, a.Binary, a.OrigBinary, a.Args)
		}
	}
}

func runTail(args []string) {
	fs := flag.NewFlagSet("tail", flag.ExitOnError)
	n := fs.Int("n", 25, "number of entries")
	follow := fs.Bool("f", false, "follow audit log")
	_ = fs.Parse(args)

	p := config.DefaultAuditPath()
	entries, err := audit.ReadTail(p, *n)
	if err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "error reading %s: %v\n", p, err)
		os.Exit(1)
	}
	for _, e := range entries {
		printAuditEntry(e)
	}
	if !*follow {
		return
	}
	var lastSize int64
	if st, err := os.Stat(p); err == nil {
		lastSize = st.Size()
	}
	for {
		time.Sleep(400 * time.Millisecond)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if st.Size() < lastSize {
			// audit.jsonl rotated to audit.jsonl.1; resume from start of new file.
			lastSize = 0
		}
		if st.Size() <= lastSize {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		_, _ = f.Seek(lastSize, io.SeekStart)
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var e audit.Entry
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				printAuditEntry(e)
			}
		}
		lastSize = st.Size()
		_ = f.Close()
	}
}

func printAuditEntry(e audit.Entry) {
	ts := e.Timestamp
	if len(ts) >= 19 {
		ts = ts[11:19]
	}
	tag := e.EngineDec
	if e.Mode == "shadow" && e.EngineDec != e.EffectiveDec {
		tag = fmt.Sprintf("SHADOW(%s->allow)", e.EngineDec)
	}
	if e.UserApproved {
		tag = "USER_APPROVED"
	}
	grantNote := ""
	if e.SessionGrant != "" {
		grantNote = fmt.Sprintf(" [grant: %s]", e.SessionGrant)
	}
	fmt.Printf("[%s] %-18s %-14s %4dms | %-24s | %s%s\n", ts, tag, e.Stage, e.LatencyMS, e.Rule, e.Summary, grantNote)
}

func runReview(args []string) {
	entries, err := audit.ReadTail(config.DefaultAuditPath(), 500)
	if err != nil {
		fmt.Printf("No audit log yet at %s\n", config.DefaultAuditPath())
		return
	}
	var escalated []audit.Entry
	for _, e := range entries {
		if e.UserApproved || e.EngineDec == protocol.DecisionForceAsk || e.EngineDec == protocol.DecisionDeny {
			escalated = append(escalated, e)
		}
	}
	if len(escalated) == 0 {
		fmt.Println("No escalated or user-approved prompts recorded yet.")
		return
	}
	fmt.Printf("Recent escalated / approved events (%d):\n", len(escalated))
	for _, e := range escalated {
		printAuditEntry(e)
		if strings.Contains(e.Rule, "ssh_unknown_host") && e.HostContext != "" {
			fmt.Printf("   -> Suggestion: agy-guard ssh add %s --tier dev --shell bash\n", e.HostContext)
		} else if strings.Contains(e.Rule, "outside_trusted") || strings.Contains(e.Rule, "file_external_write") {
			fmt.Printf("   -> Suggestion: agy-guard dir add <folder> --access rw\n")
		}
	}
}

func runSSH(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: agy-guard ssh list | add <host> --tier compute|dev|prod [--shell bash|powershell] [--notes ...] | remove <host> | sync [--default-tier dev]")
		os.Exit(1)
	}
	pPath := config.DefaultPolicyPath()
	pol := loadOrDefaultPolicy(pPath)

	switch args[0] {
	case "list":
		keys := make([]string, 0, len(pol.SSHHosts))
		for k := range pol.SSHHosts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Printf("SSH Host Tiers (default for unknown: %s):\n", pol.DefaultSSHTier)
		for _, k := range keys {
			h := pol.SSHHosts[k]
			fmt.Printf("  %-18s tier=%-8s shell=%-10s host=%-18s %s\n", k, h.Tier, h.Shell, h.HostName, h.Notes)
		}
	case "add":
		fs := flag.NewFlagSet("ssh add", flag.ExitOnError)
		tier := fs.String("tier", "dev", "compute | dev | prod")
		shell := fs.String("shell", "bash", "bash | powershell")
		hostname := fs.String("hostname", "", "optional IP/FQDN")
		user := fs.String("user", "", "optional SSH user")
		notes := fs.String("notes", "", "optional notes")
		if len(args) < 2 {
			fmt.Println("Usage: agy-guard ssh add <host-or-glob> --tier compute|dev|prod --shell bash|powershell")
			os.Exit(1)
		}
		alias := args[1]
		_ = fs.Parse(args[2:])
		t := config.SSHTier(strings.ToLower(*tier))
		if t != config.SSHTierCompute && t != config.SSHTierDev && t != config.SSHTierProd {
			fmt.Fprintf(os.Stderr, "invalid tier %q (use compute, dev, or prod)\n", *tier)
			os.Exit(1)
		}
		sh := config.RemoteShell(strings.ToLower(*shell))
		if sh != config.ShellBash && sh != config.ShellPowerShell {
			fmt.Fprintf(os.Stderr, "invalid shell %q (use bash or powershell)\n", *shell)
			os.Exit(1)
		}
		if pol.SSHHosts == nil {
			pol.SSHHosts = map[string]config.SSHHostPolicy{}
		}
		pol.SSHHosts[alias] = config.SSHHostPolicy{
			Tier: t, Shell: sh, HostName: *hostname, User: *user, Notes: *notes,
		}
		mustSave(pPath, pol)
		fmt.Printf("Added SSH host %q (tier=%s, shell=%s) -> %s\n", alias, t, sh, pPath)
	case "remove", "rm":
		if len(args) < 2 {
			fmt.Println("Usage: agy-guard ssh remove <host>")
			os.Exit(1)
		}
		delete(pol.SSHHosts, args[1])
		mustSave(pPath, pol)
		fmt.Printf("Removed SSH host %q from %s\n", args[1], pPath)
	case "sync":
		fs := flag.NewFlagSet("ssh sync", flag.ExitOnError)
		defTier := fs.String("default-tier", "dev", "default tier for newly discovered ~/.ssh/config hosts")
		_ = fs.Parse(args[1:])
		added, err := pol.SyncSSHHosts("", config.SSHTier(*defTier))
		if err != nil {
			fmt.Fprintf(os.Stderr, "ssh sync failed: %v\n", err)
			os.Exit(1)
		}
		mustSave(pPath, pol)
		if len(added) == 0 {
			fmt.Println("~/.ssh/config synced: no new hosts found (all existing hosts already configured).")
		} else {
			fmt.Printf("Imported %d new SSH host(s) with tier=%s: %s\n", len(added), *defTier, strings.Join(added, ", "))
		}
	default:
		fmt.Printf("Unknown ssh subcommand %q\n", args[0])
		os.Exit(1)
	}
}

func runDir(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: agy-guard dir list | add <path> [--access rw|ro] [--notes ...] | remove <path>")
		os.Exit(1)
	}
	pPath := config.DefaultPolicyPath()
	pol := loadOrDefaultPolicy(pPath)
	switch args[0] {
	case "list":
		fmt.Println("Trusted Out-of-Workspace Directories:")
		for _, td := range pol.TrustedDirs {
			fmt.Printf("  [%s] %-45s %s\n", strings.ToUpper(td.Access), td.Path, td.Notes)
		}
	case "add":
		if len(args) < 2 {
			fmt.Println("Usage: agy-guard dir add <path> [--access rw|ro]")
			os.Exit(1)
		}
		dirPath := filepath.Clean(args[1])
		fs := flag.NewFlagSet("dir add", flag.ExitOnError)
		access := fs.String("access", "rw", "rw or ro")
		notes := fs.String("notes", "", "optional notes")
		_ = fs.Parse(args[2:])
		found := false
		for i := range pol.TrustedDirs {
			if strings.EqualFold(filepath.Clean(pol.TrustedDirs[i].Path), dirPath) {
				pol.TrustedDirs[i].Access = strings.ToLower(*access)
				if *notes != "" {
					pol.TrustedDirs[i].Notes = *notes
				}
				found = true
				break
			}
		}
		if !found {
			pol.TrustedDirs = append(pol.TrustedDirs, config.TrustedDir{Path: dirPath, Access: strings.ToLower(*access), Notes: *notes})
		}
		mustSave(pPath, pol)
		fmt.Printf("Saved trusted dir %s [%s] -> %s\n", dirPath, *access, pPath)
	case "remove", "rm":
		if len(args) < 2 {
			fmt.Println("Usage: agy-guard dir remove <path>")
			os.Exit(1)
		}
		target := filepath.Clean(args[1])
		var kept []config.TrustedDir
		for _, td := range pol.TrustedDirs {
			if !strings.EqualFold(filepath.Clean(td.Path), target) {
				kept = append(kept, td)
			}
		}
		pol.TrustedDirs = kept
		mustSave(pPath, pol)
		fmt.Printf("Removed trusted dir %s\n", target)
	default:
		fmt.Printf("Unknown dir subcommand %q\n", args[0])
		os.Exit(1)
	}
}

func runMode(args []string) {
	pPath := config.DefaultPolicyPath()
	pol := loadOrDefaultPolicy(pPath)
	if len(args) == 0 {
		fmt.Printf("Current mode: %s (%s)\n", pol.Mode, pPath)
		return
	}
	m := config.Mode(strings.ToLower(args[0]))
	if m != config.ModeShadow && m != config.ModeEnforce {
		fmt.Fprintf(os.Stderr, "invalid mode %q (use shadow or enforce)\n", args[0])
		os.Exit(1)
	}
	pol.Mode = m
	mustSave(pPath, pol)
	fmt.Printf("Switched agy-guard mode to: %s (hot-reloaded automatically)\n", m)
}

func runStatus() {
	info, err := ipc.LoadDaemonInfo()
	if err != nil {
		fmt.Println("Daemon: NOT RUNNING (will auto-start on first hook call)")
		pol := loadOrDefaultPolicy(config.DefaultPolicyPath())
		fmt.Printf("Policy: %s (mode=%s, ssh_hosts=%d, trusted_dirs=%d, fast_model=%s)\n",
			config.DefaultPolicyPath(), pol.Mode, len(pol.SSHHosts), len(pol.TrustedDirs), pol.Classifier.FastModel)
		return
	}
	resp, err := ipc.Call(info, ipc.RPCRequest{Action: "status"}, 1*time.Second)
	if err != nil || !resp.OK || resp.Status == nil {
		fmt.Printf("Daemon: STALE/UNREACHABLE (%v)\n", err)
		return
	}
	st := resp.Status
	fmt.Printf("Daemon    : RUNNING (pid=%d, addr=%s, uptime=%ds)\n", st.PID, st.Addr, st.UptimeSec)
	fmt.Printf("Mode      : %s\n", st.Mode)
	fmt.Printf("Policy    : %s (ssh_hosts=%d, trusted_dirs=%d)\n", st.PolicyPath, st.SSHHostCount, st.TrustedDirCount)
	fmt.Printf("Classifier: %s (fast_model=%s)\n", st.ClassifierState, st.FastModel)
	fmt.Printf("Grants    : %d active\n", st.ActiveGrants)
}

func runGrants(args []string) {
	info, err := ipc.LoadDaemonInfo()
	if err != nil {
		fmt.Println("Daemon is not running (no active session grants).")
		return
	}
	if len(args) > 0 && strings.EqualFold(args[0], "clear") {
		convID := ""
		if len(args) > 1 {
			convID = args[1]
		}
		resp, err := ipc.Call(info, ipc.RPCRequest{Action: "grants_clear", ConversationID: convID}, 1*time.Second)
		if err != nil || !resp.OK {
			fmt.Fprintf(os.Stderr, "Failed to clear session grants: %v %s\n", err, resp.Error)
			os.Exit(1)
		}
		if convID != "" {
			fmt.Printf("Cleared %d session grant(s) for conversation %s.\n", resp.Cleared, convID)
		} else {
			fmt.Printf("Cleared %d active session grant(s) across all conversations.\n", resp.Cleared)
		}
		return
	}

	if len(args) > 0 && !strings.EqualFold(args[0], "list") {
		fmt.Println("Usage: agy-guard grants [list | clear [conversationId]]")
		os.Exit(1)
	}

	resp, err := ipc.Call(info, ipc.RPCRequest{Action: "grants"}, 1*time.Second)
	if err != nil || !resp.OK {
		fmt.Fprintf(os.Stderr, "Failed to query session grants: %v %s\n", err, resp.Error)
		os.Exit(1)
	}
	if len(resp.Grants) == 0 {
		fmt.Println("No active session grants.")
		return
	}
	for _, cg := range resp.Grants {
		fmt.Printf("Conversation %s (%d grant(s)):\n", cg.ConversationID, len(cg.Grants))
		for _, g := range cg.Grants {
			idle := time.Since(g.LastUsed).Round(time.Second)
			fmt.Printf("  [%-12s] %-52s hits=%-3d idle=%s\n", g.Kind, g.Description, g.Hits, idle)
		}
	}
}

func runStop() {
	info, err := ipc.LoadDaemonInfo()
	if err != nil {
		fmt.Println("Daemon is not running.")
		return
	}
	if _, err := ipc.Call(info, ipc.RPCRequest{Action: "shutdown"}, 1*time.Second); err != nil {
		fmt.Printf("Daemon stop error: %v\n", err)
		return
	}
	fmt.Println("Daemon stopped.")
}

func runInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	force := fs.Bool("force", false, "overwrite existing policy.yaml")
	syncSSH := fs.Bool("sync-ssh", true, "import hosts from ~/.ssh/config")
	_ = fs.Parse(args)

	pPath := config.DefaultPolicyPath()
	if _, err := os.Stat(pPath); err == nil && !*force {
		fmt.Printf("Policy already exists at %s (use --force to overwrite).\n", pPath)
		return
	}
	pol := config.DefaultPolicy()
	if *syncSSH {
		_, _ = pol.SyncSSHHosts("", config.SSHTierDev)
	}
	mustSave(pPath, pol)
	fmt.Printf("Initialized policy at %s (mode=%s, ssh_hosts=%d, trusted_dirs=%d)\n",
		pPath, pol.Mode, len(pol.SSHHosts), len(pol.TrustedDirs))
}

func loadOrDefaultPolicy(pPath string) *config.Policy {
	pol, err := config.LoadPolicy(pPath)
	if err != nil {
		return config.DefaultPolicy()
	}
	return pol
}

func mustSave(pPath string, pol *config.Policy) {
	if err := config.SavePolicy(pPath, pol); err != nil {
		fmt.Fprintf(os.Stderr, "failed saving %s: %v\n", pPath, err)
		os.Exit(1)
	}
}
