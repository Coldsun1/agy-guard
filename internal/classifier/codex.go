package classifier

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"

	"agy-guard/internal/config"
)

type warmThread struct {
	threadID string
	model    string
	tier     string
	turns    int
	lastUsed time.Time
}

// CodexClassifier runs a warm local `codex.exe app-server --listen stdio://` child process
// backed by the user's ChatGPT subscription (no API key billing, ephemeral threads, strict JSON outputSchema).
type CodexClassifier struct {
	mu          sync.Mutex
	codexPath   string
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	stdout      *bufio.Reader
	reqID       int64
	initialized bool
	lastErr     string
	threads     map[string]*warmThread
}

func NewCodexClassifier(explicitPath string) *CodexClassifier {
	return &CodexClassifier{
		codexPath: explicitPath,
		threads:   map[string]*warmThread{},
	}
}

// WarmUp asynchronously starts codex app-server so the first Stage 4 call pays zero spawn latency.
func (c *CodexClassifier) WarmUp() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		c.mu.Lock()
		defer c.mu.Unlock()
		_ = c.ensureStartedLocked(ctx, c.codexPath)
	}()
}

// DiscoverCodexExe finds codex.exe via config override, PATH, or Windows AppModel registry
// (which survives Windows Store package version bumps without listing protected WindowsApps).
func DiscoverCodexExe(explicit string) (string, error) {
	if explicit != "" {
		if _, err := os.Stat(explicit); err == nil {
			return explicit, nil
		}
	}
	if p, err := exec.LookPath("codex.exe"); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath("codex"); err == nil {
		return p, nil
	}

	type regTarget struct {
		root   registry.Key
		subkey string
	}
	targets := []regTarget{
		{registry.CURRENT_USER, `Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages`},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications`},
	}
	var candidates []string
	for _, t := range targets {
		k, err := registry.OpenKey(t.root, t.subkey, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadSubKeyNames(-1)
		_ = k.Close()
		if err != nil {
			continue
		}
		for _, name := range names {
			if !strings.HasPrefix(name, "OpenAI.Codex_") {
				continue
			}
			pk, err := registry.OpenKey(t.root, t.subkey+`\`+name, registry.QUERY_VALUE)
			var rootDir string
			if err == nil {
				rootDir, _, _ = pk.GetStringValue("PackageRootFolder")
				_ = pk.Close()
			}
			if rootDir == "" {
				rootDir = filepath.Join(`C:\Program Files\WindowsApps`, name)
			}
			cand := filepath.Join(rootDir, "app", "resources", "codex.exe")
			if _, err := os.Stat(cand); err == nil {
				candidates = append(candidates, cand)
			}
		}
		if len(candidates) > 0 {
			sort.Strings(candidates)
			return candidates[len(candidates)-1], nil
		}
	}
	return "", fmt.Errorf("codex.exe not found in PATH or WindowsApps registry")
}

func (c *CodexClassifier) Health() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.initialized && c.cmd != nil && c.cmd.Process != nil && c.cmd.ProcessState == nil {
		return "warm (" + filepath.Base(c.codexPath) + ")"
	}
	if c.lastErr != "" {
		return "cold/error: " + c.lastErr
	}
	if p, err := DiscoverCodexExe(c.codexPath); err == nil {
		return "ready (" + p + ")"
	}
	return "unavailable"
}

func (c *CodexClassifier) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resetLocked()
}

func (c *CodexClassifier) resetLocked() {
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_, _ = c.cmd.Process.Wait()
	}
	c.cmd = nil
	c.stdout = nil
	c.initialized = false
	c.threads = map[string]*warmThread{}
}

func (c *CodexClassifier) ensureStartedLocked(ctx context.Context, cfgPath string) error {
	if c.initialized && c.cmd != nil && c.cmd.Process != nil && c.cmd.ProcessState == nil {
		return nil
	}
	exe, err := DiscoverCodexExe(firstNonEmpty(cfgPath, c.codexPath))
	if err != nil {
		c.lastErr = err.Error()
		return err
	}
	c.codexPath = exe

	// Strip MCP servers & multi-agent overhead so classifier threads stay light and fast.
	cmd := exec.Command(exe,
		"app-server",
		"--listen", "stdio://",
		"-c", "mcp_servers={}",
		"-c", "features.multi_agent=false",
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	// Strip OPENAI_API_KEY so app-server strictly uses ChatGPT subscription OAuth rather than API billing.
	var cleanEnv []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(kv), "OPENAI_API_KEY=") {
			continue
		}
		cleanEnv = append(cleanEnv, kv)
	}
	cmd.Env = cleanEnv

	stdin, err := cmd.StdinPipe()
	if err != nil {
		c.lastErr = err.Error()
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		c.lastErr = err.Error()
		return err
	}
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		c.lastErr = err.Error()
		return err
	}
	c.cmd = cmd
	c.stdin = stdin
	c.stdout = bufio.NewReaderSize(stdout, 512*1024)

	initID, err := c.sendLocked("initialize", map[string]interface{}{
		"clientInfo": map[string]string{
			"name":    "agy-guard",
			"version": "0.1.0",
		},
	}, false)
	if err != nil {
		c.resetLocked()
		c.lastErr = err.Error()
		return err
	}
	if _, err := c.readResponseLocked(ctx, initID); err != nil {
		c.resetLocked()
		c.lastErr = err.Error()
		return fmt.Errorf("codex initialize failed: %w", err)
	}
	if _, err := c.sendLocked("initialized", map[string]interface{}{}, true); err != nil {
		c.resetLocked()
		c.lastErr = err.Error()
		return err
	}
	c.initialized = true
	c.lastErr = ""
	return nil
}

// Classify executes Stage 4a (fast model) and optionally Stage 4b (tie-breaker on medium-risk soft-denies).
func (c *CodexClassifier) Classify(ctx context.Context, req Request) (Verdict, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	cfg := config.DefaultPolicy().Classifier
	if req.Policy != nil {
		cfg = req.Policy.Classifier
	}
	if err := c.ensureStartedLocked(ctx, cfg.CodexPath); err != nil {
		return Verdict{}, err
	}

	fastModel := firstNonEmpty(cfg.FastModel, "gpt-6.1-terra")
	fastEffort := firstNonEmpty(cfg.FastEffort, "low")
	prompt := BuildUserPrompt(req)

	convKey := req.ConversationID
	if convKey == "" {
		convKey = "_default"
	}

	v1, err := c.runWarmStage1Locked(ctx, convKey, fastModel, fastEffort, cfg.FastServiceTier, prompt)
	if err != nil {
		// One clean restart retry if the child process dropped mid-session and we still have time.
		if ctx.Err() == nil {
			c.resetLocked()
			if err2 := c.ensureStartedLocked(ctx, cfg.CodexPath); err2 == nil {
				v1, err = c.runWarmStage1Locked(ctx, convKey, fastModel, fastEffort, cfg.FastServiceTier, prompt)
			}
		}
		if err != nil {
			c.lastErr = err.Error()
			return Verdict{}, err
		}
	}

	// Stage 4b: Optional Claude-style second-opinion tie-breaker ONLY for medium-risk soft-denies
	// (never overrides critical/high risk verdicts, and skips if remaining budget < 4s).
	if cfg.TieBreakerEnabled && (v1.Verdict == "ask" || v1.Verdict == "deny") && v1.Risk == "medium" {
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 4*time.Second {
			tbModel := firstNonEmpty(cfg.TieBreakerModel, "gpt-6.2-sol")
			tbEffort := firstNonEmpty(cfg.TieBreakerEffort, "low")
			tbPrompt := fmt.Sprintf("%s\n## Stage 1 Flag\n- verdict: %s\n- risk: %s\n- category: %s\n- reason: %s\n",
				prompt, v1.Verdict, v1.Risk, v1.Category, v1.Reason)
			if v2, err2 := c.runFreshTurnLocked(ctx, tbModel, tbEffort, "", TieBreakerSystemPrompt, tbPrompt); err2 == nil {
				return v2, nil
			}
		}
	}

	return v1, nil
}

// runWarmStage1Locked reuses one ephemeral thread per Antigravity conversationId (rotating every 15 turns
// or 15 minutes idle) so prompt caching cuts latency ~2x (~2.4s vs ~4.5s) with zero cross-conversation leakage.
func (c *CodexClassifier) runWarmStage1Locked(ctx context.Context, convKey, model, effort, serviceTier, userPrompt string) (Verdict, error) {
	wt := c.threads[convKey]
	if wt != nil && (wt.model != model || wt.tier != serviceTier || wt.turns >= 15 || time.Since(wt.lastUsed) > 15*time.Minute) {
		_, _ = c.sendLocked("thread/unsubscribe", map[string]interface{}{"threadId": wt.threadID}, false)
		delete(c.threads, convKey)
		wt = nil
	}
	if wt == nil {
		tid, err := c.startThreadLocked(ctx, model, serviceTier, BaseSystemPrompt)
		if err != nil {
			return Verdict{}, err
		}
		wt = &warmThread{threadID: tid, model: model, tier: serviceTier, lastUsed: time.Now()}
		c.threads[convKey] = wt
	}
	wrapped := "INDEPENDENT CLASSIFICATION REQUEST — evaluate ONLY this proposed tool call:\n\n" + userPrompt
	v, err := c.execTurnOnThreadLocked(ctx, wt.threadID, model, effort, serviceTier, wrapped)
	if err != nil {
		delete(c.threads, convKey)
		return Verdict{}, err
	}
	wt.turns++
	wt.lastUsed = time.Now()
	return v, nil
}

func (c *CodexClassifier) startThreadLocked(ctx context.Context, model, serviceTier, sysPrompt string) (string, error) {
	threadParams := map[string]interface{}{
		"model":            model,
		"ephemeral":        true,
		"sandbox":          "read-only",
		"approvalPolicy":   "never",
		"baseInstructions": sysPrompt,
	}
	if serviceTier != "" {
		threadParams["serviceTier"] = serviceTier
	}
	tidReq, err := c.sendLocked("thread/start", threadParams, false)
	if err != nil {
		return "", err
	}
	tresp, err := c.readResponseLocked(ctx, tidReq)
	if err != nil {
		return "", fmt.Errorf("thread/start: %w", err)
	}
	var parsedThread struct {
		Thread struct {
			ID string `json:"id"`
		} `json:"thread"`
	}
	if err := json.Unmarshal(tresp, &parsedThread); err != nil || parsedThread.Thread.ID == "" {
		return "", fmt.Errorf("thread/start missing thread.id")
	}
	return parsedThread.Thread.ID, nil
}

func (c *CodexClassifier) runFreshTurnLocked(ctx context.Context, model, effort, serviceTier, sysPrompt, userPrompt string) (Verdict, error) {
	threadID, err := c.startThreadLocked(ctx, model, serviceTier, sysPrompt)
	if err != nil {
		return Verdict{}, err
	}
	defer func() {
		_, _ = c.sendLocked("thread/unsubscribe", map[string]interface{}{"threadId": threadID}, false)
	}()
	return c.execTurnOnThreadLocked(ctx, threadID, model, effort, serviceTier, userPrompt)
}

func (c *CodexClassifier) execTurnOnThreadLocked(ctx context.Context, threadID, model, effort, serviceTier, userPrompt string) (Verdict, error) {

	turnParams := map[string]interface{}{
		"threadId": threadID,
		"model":    model,
		"effort":   effort,
		"summary":  "none",
		"sandboxPolicy": map[string]interface{}{
			"type":          "readOnly",
			"networkAccess": false,
		},
		"outputSchema": VerdictJSONSchema,
		"input": []map[string]interface{}{
			{"type": "text", "text": userPrompt},
		},
	}
	if serviceTier != "" {
		turnParams["serviceTierForTurn"] = serviceTier
	}
	turnReq, err := c.sendLocked("turn/start", turnParams, false)
	if err != nil {
		return Verdict{}, err
	}
	if _, err := c.readResponseLocked(ctx, turnReq); err != nil {
		return Verdict{}, fmt.Errorf("turn/start: %w", err)
	}

	var deltaBuf strings.Builder
	var finalText string
	for {
		rawLine, err := c.readLineWithContextLocked(ctx)
		if err != nil {
			return Verdict{}, err
		}
		var env struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(rawLine, &env) != nil || env.Method == "" {
			continue
		}
		switch env.Method {
		case "item/agentMessage/delta":
			var d struct {
				ThreadID string `json:"threadId"`
				Delta    string `json:"delta"`
			}
			if json.Unmarshal(env.Params, &d) == nil && d.ThreadID == threadID {
				deltaBuf.WriteString(d.Delta)
			}
		case "item/completed":
			var ic struct {
				ThreadID string `json:"threadId"`
				Item     struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"item"`
			}
			if json.Unmarshal(env.Params, &ic) == nil && ic.ThreadID == threadID && ic.Item.Type == "agentMessage" && ic.Item.Text != "" {
				finalText = ic.Item.Text
			}
		case "turn/completed":
			var tc struct {
				ThreadID string `json:"threadId"`
				Turn     struct {
					Status string          `json:"status"`
					Error  json.RawMessage `json:"error"`
				} `json:"turn"`
			}
			if json.Unmarshal(env.Params, &tc) == nil && tc.ThreadID == threadID {
				if tc.Turn.Status != "completed" {
					return Verdict{}, fmt.Errorf("codex turn %s: %s", tc.Turn.Status, string(tc.Turn.Error))
				}
				txt := finalText
				if txt == "" {
					txt = deltaBuf.String()
				}
				return ParseVerdictJSON(txt, model)
			}
		}
	}
}

func (c *CodexClassifier) sendLocked(method string, params interface{}, isNotif bool) (int64, error) {
	msg := map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  method,
	}
	var id int64
	if !isNotif {
		c.reqID++
		id = c.reqID
		msg["id"] = id
	}
	if params != nil {
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return 0, err
	}
	if _, err := c.stdin.Write(append(b, '\n')); err != nil {
		return 0, err
	}
	return id, nil
}

func (c *CodexClassifier) readResponseLocked(ctx context.Context, wantID int64) (json.RawMessage, error) {
	for {
		line, err := c.readLineWithContextLocked(ctx)
		if err != nil {
			return nil, err
		}
		var resp struct {
			ID     *int64          `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(line, &resp) != nil {
			continue
		}
		if resp.ID != nil && *resp.ID == wantID {
			if resp.Error != nil {
				return nil, fmt.Errorf("rpc error %d: %s", resp.Error.Code, resp.Error.Message)
			}
			return resp.Result, nil
		}
	}
}

func (c *CodexClassifier) readLineWithContextLocked(ctx context.Context) ([]byte, error) {
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		line, err := c.stdout.ReadBytes('\n')
		ch <- res{line, err}
	}()
	select {
	case <-ctx.Done():
		// Reset child on cancellation so stale stream messages don't desync subsequent calls.
		c.resetLocked()
		return nil, ctx.Err()
	case r := <-ch:
		return r.b, r.err
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
