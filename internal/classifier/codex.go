package classifier

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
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
	"agy-guard/internal/procgroup"
)

const maxConcurrentCodexTurns = 16

var errCodexClosed = errors.New("codex app-server connection closed")

type warmThread struct {
	gen      uint64
	threadID string
	model    string
	tier     string
	turns    int
	lastUsed time.Time
	inUse    bool
}

type rpcResponse struct {
	result json.RawMessage
	err    error
}

type pendingRPC struct {
	gen uint64
	ch  chan rpcResponse
}

type turnOutcome struct {
	status    string
	errJSON   string
	finalText string
	delta     string
	err       error
}

type turnState struct {
	gen       uint64
	deltaBuf  strings.Builder
	finalText string
	done      chan turnOutcome
}

// CodexClassifier runs ONE warm local `codex.exe app-server --listen stdio://` child process
// backed by the user's ChatGPT subscription (no API key billing, ephemeral threads, strict JSON outputSchema).
//
// Concurrency model:
//   - A single background readLoop goroutine multiplexes JSON-RPC responses by `id` and
//     turn notifications by `threadId`, allowing up to maxConcurrentCodexTurns parallel
//     classifications over ONE codex.exe process without holding a lock across LLM latency.
//   - A single caller timing out ONLY unsubscribes its own ephemeral thread and never
//     kills codex.exe for other concurrent subagents.
//   - Health() never blocks on in-flight LLM turns.
type CodexClassifier struct {
	startMu sync.Mutex // serializes starting/restarting codex.exe only
	writeMu sync.Mutex // serializes writing single JSON lines to stdin only

	mu          sync.Mutex // guards in-memory state maps and process metadata (never held across waits)
	codexPath   string
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	gen         uint64
	reqID       int64
	initialized bool
	lastErr     string
	pending     map[int64]pendingRPC
	activeTurns map[string]*turnState
	threads     map[string]*warmThread

	sem chan struct{} // bounds total concurrent in-flight turns

	// startHook allows unit tests to inject an in-memory JSON-RPC transport.
	startHook func(cfgPath string) (io.WriteCloser, io.ReadCloser, *exec.Cmd, string, error)
}

func NewCodexClassifier(explicitPath string) *CodexClassifier {
	return &CodexClassifier{
		codexPath:   explicitPath,
		pending:     map[int64]pendingRPC{},
		activeTurns: map[string]*turnState{},
		threads:     map[string]*warmThread{},
		sem:         make(chan struct{}, maxConcurrentCodexTurns),
	}
}

// WarmUp asynchronously starts codex app-server so the first Stage 4 call pays zero spawn latency.
func (c *CodexClassifier) WarmUp() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = c.ensureStarted(ctx, c.codexPath)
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

// Health returns classifier state immediately without ever blocking on in-flight LLM calls.
func (c *CodexClassifier) Health() string {
	c.mu.Lock()
	initialized := c.initialized
	codexPath := c.codexPath
	lastErr := c.lastErr
	c.mu.Unlock()

	if initialized {
		return "warm (" + filepath.Base(codexPath) + ")"
	}
	if lastErr != "" {
		return "cold/error: " + lastErr
	}
	if p, err := DiscoverCodexExe(codexPath); err == nil {
		return "ready (" + p + ")"
	}
	return "unavailable"
}

func (c *CodexClassifier) Close() {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	c.killProcess(errCodexClosed)
}

func (c *CodexClassifier) killProcess(reason error) {
	c.mu.Lock()
	cmd := c.cmd
	stdin := c.stdin
	gen := c.gen
	c.cmd = nil
	c.stdin = nil
	c.initialized = false
	c.threads = map[string]*warmThread{}
	c.failAllForGenLocked(gen, reason)
	c.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
}

func (c *CodexClassifier) failAllForGenLocked(gen uint64, reason error) {
	if reason == nil {
		reason = errCodexClosed
	}
	for id, p := range c.pending {
		if p.gen == gen {
			delete(c.pending, id)
			select {
			case p.ch <- rpcResponse{err: reason}:
			default:
			}
		}
	}
	for tid, ts := range c.activeTurns {
		if ts.gen == gen {
			delete(c.activeTurns, tid)
			select {
			case ts.done <- turnOutcome{err: reason}:
			default:
			}
		}
	}
}

func (c *CodexClassifier) spawnProcess(cfgPath string) (io.WriteCloser, io.ReadCloser, *exec.Cmd, string, error) {
	if c.startHook != nil {
		return c.startHook(cfgPath)
	}
	exe, err := DiscoverCodexExe(firstNonEmpty(cfgPath, c.codexPath))
	if err != nil {
		return nil, nil, nil, "", err
	}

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
		return nil, nil, nil, "", err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, "", err
	}
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return nil, nil, nil, "", err
	}
	procgroup.AssignChild(cmd.Process)
	return stdin, stdout, cmd, exe, nil
}

func (c *CodexClassifier) ensureStarted(ctx context.Context, cfgPath string) (uint64, error) {
	// Fast lock-free-of-I/O check.
	c.mu.Lock()
	if c.initialized && c.stdin != nil {
		gen := c.gen
		c.mu.Unlock()
		return gen, nil
	}
	c.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	c.startMu.Lock()
	defer c.startMu.Unlock()

	// Double-check after acquiring startMu (another goroutine may have just started it).
	c.mu.Lock()
	if c.initialized && c.stdin != nil {
		gen := c.gen
		c.mu.Unlock()
		return gen, nil
	}
	c.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	// Clean up any dead remnants before spawning fresh.
	c.killProcess(errCodexClosed)

	stdin, stdout, cmd, exe, err := c.spawnProcess(cfgPath)
	if err != nil {
		c.mu.Lock()
		c.lastErr = err.Error()
		c.mu.Unlock()
		return 0, err
	}

	c.mu.Lock()
	c.gen++
	gen := c.gen
	c.codexPath = exe
	c.cmd = cmd
	c.stdin = stdin
	c.initialized = false
	c.mu.Unlock()

	go c.readLoop(gen, stdout)

	initCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	if _, err := c.callRPC(initCtx, gen, "initialize", map[string]interface{}{
		"clientInfo": map[string]string{
			"name":    "agy-guard",
			"version": "0.2.0",
		},
	}); err != nil {
		c.killProcess(err)
		c.mu.Lock()
		c.lastErr = err.Error()
		c.mu.Unlock()
		return 0, fmt.Errorf("codex initialize failed: %w", err)
	}
	if err := c.sendNotification(gen, "initialized", map[string]interface{}{}); err != nil {
		c.killProcess(err)
		c.mu.Lock()
		c.lastErr = err.Error()
		c.mu.Unlock()
		return 0, err
	}

	c.mu.Lock()
	if c.gen == gen && c.stdin != nil {
		c.initialized = true
		c.lastErr = ""
		c.mu.Unlock()
		return gen, nil
	}
	c.mu.Unlock()
	return 0, errCodexClosed
}

func (c *CodexClassifier) readLoop(gen uint64, stdout io.ReadCloser) {
	defer stdout.Close()
	rd := bufio.NewReaderSize(stdout, 512*1024)
	for {
		line, err := rd.ReadBytes('\n')
		if err != nil {
			c.mu.Lock()
			if c.gen == gen {
				c.initialized = false
				c.stdin = nil
				c.cmd = nil
				c.threads = map[string]*warmThread{}
				c.lastErr = fmt.Sprintf("codex app-server exited: %v", err)
				c.failAllForGenLocked(gen, fmt.Errorf("codex app-server exited: %w", err))
			}
			c.mu.Unlock()
			return
		}

		var env struct {
			ID     *int64          `json:"id"`
			Method string          `json:"method"`
			Result json.RawMessage `json:"result"`
			Params json.RawMessage `json:"params"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(line, &env) != nil {
			continue
		}

		// 1. JSON-RPC response to a request we sent.
		if env.ID != nil && env.Method == "" {
			c.mu.Lock()
			p, ok := c.pending[*env.ID]
			if ok && p.gen == gen {
				delete(c.pending, *env.ID)
			} else {
				ok = false
			}
			c.mu.Unlock()
			if ok {
				var respErr error
				if env.Error != nil {
					respErr = fmt.Errorf("rpc error %d: %s", env.Error.Code, env.Error.Message)
				}
				p.ch <- rpcResponse{result: env.Result, err: respErr}
			}
			continue
		}

		// 2. Multiplexed streaming notifications keyed by threadId.
		switch env.Method {
		case "item/agentMessage/delta":
			var d struct {
				ThreadID string `json:"threadId"`
				Delta    string `json:"delta"`
			}
			if json.Unmarshal(env.Params, &d) == nil && d.ThreadID != "" {
				c.mu.Lock()
				if ts := c.activeTurns[d.ThreadID]; ts != nil && ts.gen == gen {
					ts.deltaBuf.WriteString(d.Delta)
				}
				c.mu.Unlock()
			}
		case "item/completed":
			var ic struct {
				ThreadID string `json:"threadId"`
				Item     struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"item"`
			}
			if json.Unmarshal(env.Params, &ic) == nil && ic.ThreadID != "" && ic.Item.Type == "agentMessage" && ic.Item.Text != "" {
				c.mu.Lock()
				if ts := c.activeTurns[ic.ThreadID]; ts != nil && ts.gen == gen {
					ts.finalText = ic.Item.Text
				}
				c.mu.Unlock()
			}
		case "turn/completed":
			var tc struct {
				ThreadID string `json:"threadId"`
				Turn     struct {
					Status string          `json:"status"`
					Error  json.RawMessage `json:"error"`
				} `json:"turn"`
			}
			if json.Unmarshal(env.Params, &tc) == nil && tc.ThreadID != "" {
				c.mu.Lock()
				ts := c.activeTurns[tc.ThreadID]
				if ts != nil && ts.gen == gen {
					delete(c.activeTurns, tc.ThreadID)
				} else {
					ts = nil
				}
				c.mu.Unlock()
				if ts != nil {
					ts.done <- turnOutcome{
						status:    tc.Turn.Status,
						errJSON:   string(tc.Turn.Error),
						finalText: ts.finalText,
						delta:     ts.deltaBuf.String(),
					}
				}
			}
		}
	}
}

func (c *CodexClassifier) callRPC(ctx context.Context, gen uint64, method string, params interface{}) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ch := make(chan rpcResponse, 1)

	c.writeMu.Lock()
	c.mu.Lock()
	if c.gen != gen || c.stdin == nil {
		c.mu.Unlock()
		c.writeMu.Unlock()
		return nil, errCodexClosed
	}
	c.reqID++
	id := c.reqID
	c.pending[id] = pendingRPC{gen: gen, ch: ch}
	stdin := c.stdin
	c.mu.Unlock()

	msg := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
	}
	if params != nil {
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err == nil {
		_, err = stdin.Write(append(b, '\n'))
	}
	c.writeMu.Unlock()

	if err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, err
	}

	select {
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, ctx.Err()
	case resp := <-ch:
		return resp.result, resp.err
	}
}

func (c *CodexClassifier) sendNotification(gen uint64, method string, params interface{}) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.Lock()
	if c.gen != gen || c.stdin == nil {
		c.mu.Unlock()
		return errCodexClosed
	}
	stdin := c.stdin
	c.mu.Unlock()

	msg := map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if params != nil {
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = stdin.Write(append(b, '\n'))
	return err
}

func (c *CodexClassifier) unsubscribeAsync(gen uint64, threadID string) {
	if threadID == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = c.callRPC(ctx, gen, "thread/unsubscribe", map[string]interface{}{"threadId": threadID})
	}()
}

// Classify executes Stage 4a (fast model) and optionally Stage 4b (tie-breaker on medium-risk soft-denies).
// Multiple subagents run concurrently over one shared codex.exe process.
func (c *CodexClassifier) Classify(ctx context.Context, req Request) (Verdict, error) {
	if err := ctx.Err(); err != nil {
		return Verdict{}, err
	}

	// Acquire bounded concurrency slot while respecting caller deadline.
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return Verdict{}, ctx.Err()
	}

	cfg := config.DefaultPolicy().Classifier
	if req.Policy != nil {
		cfg = req.Policy.Classifier
	}
	gen, err := c.ensureStarted(ctx, cfg.CodexPath)
	if err != nil {
		return Verdict{}, err
	}

	fastModel := firstNonEmpty(cfg.FastModel, "gpt-6.1-terra")
	fastEffort := firstNonEmpty(cfg.FastEffort, "low")
	prompt := BuildUserPrompt(req)

	convKey := req.ConversationID
	if convKey == "" {
		convKey = "_default"
	}

	v1, err := c.runWarmStage1(ctx, gen, convKey, fastModel, fastEffort, cfg.FastServiceTier, prompt)
	if err != nil {
		// Retry ONCE only if the codex process itself crashed (NOT on caller deadline timeout)
		// and the caller still has enough budget left.
		if ctx.Err() == nil && isTransportCrash(err) {
			if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 3*time.Second {
				if gen2, err2 := c.ensureStarted(ctx, cfg.CodexPath); err2 == nil {
					gen = gen2
					v1, err = c.runWarmStage1(ctx, gen, convKey, fastModel, fastEffort, cfg.FastServiceTier, prompt)
				}
			}
		}
		if err != nil {
			if ctx.Err() == nil {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
			}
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
			if v2, err2 := c.runFreshTurn(ctx, gen, tbModel, tbEffort, "", TieBreakerSystemPrompt, tbPrompt); err2 == nil {
				return v2, nil
			}
		}
	}

	return v1, nil
}

func isTransportCrash(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errCodexClosed) || errors.Is(err, io.EOF) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "exited") || strings.Contains(low, "broken pipe") || strings.Contains(low, "connection closed")
}

// runWarmStage1 reuses one ephemeral thread per Antigravity conversationId when idle,
// or uses a fresh ephemeral thread immediately if the same conversation already has an
// in-flight turn (zero blocking across parallel calls).
func (c *CodexClassifier) runWarmStage1(ctx context.Context, gen uint64, convKey, model, effort, serviceTier, userPrompt string) (Verdict, error) {
	now := time.Now()
	var claimed *warmThread
	var staleIDs []string
	var staleGen uint64
	busySameConv := false

	c.mu.Lock()
	for k, wt := range c.threads {
		if !wt.inUse && (wt.gen != gen || time.Since(wt.lastUsed) > 15*time.Minute) {
			if wt.gen == gen {
				staleIDs = append(staleIDs, wt.threadID)
				staleGen = wt.gen
			}
			delete(c.threads, k)
		}
	}
	if wt, ok := c.threads[convKey]; ok {
		if wt.inUse {
			busySameConv = true
		} else if wt.gen != gen || wt.model != model || wt.tier != serviceTier || wt.turns >= 15 || now.Sub(wt.lastUsed) > 15*time.Minute {
			if wt.gen == gen {
				staleIDs = append(staleIDs, wt.threadID)
				staleGen = wt.gen
			}
			delete(c.threads, convKey)
		} else {
			wt.inUse = true
			claimed = wt
		}
	}
	c.mu.Unlock()

	for _, id := range staleIDs {
		c.unsubscribeAsync(staleGen, id)
	}

	wrapped := "INDEPENDENT CLASSIFICATION REQUEST — evaluate ONLY this proposed tool call:\n\n" + userPrompt

	if busySameConv {
		return c.runFreshTurn(ctx, gen, model, effort, serviceTier, BaseSystemPrompt, wrapped)
	}

	if claimed == nil {
		tid, err := c.startThread(ctx, gen, model, serviceTier, BaseSystemPrompt)
		if err != nil {
			return Verdict{}, err
		}
		v, err := c.execTurnOnThread(ctx, gen, tid, model, effort, serviceTier, wrapped)
		if err != nil {
			c.unsubscribeAsync(gen, tid)
			return Verdict{}, err
		}
		// Cache as warm thread if no other goroutine populated convKey first.
		keepCached := false
		c.mu.Lock()
		if c.gen == gen {
			if _, exists := c.threads[convKey]; !exists {
				c.threads[convKey] = &warmThread{
					gen:      gen,
					threadID: tid,
					model:    model,
					tier:     serviceTier,
					turns:    1,
					lastUsed: time.Now(),
					inUse:    false,
				}
				keepCached = true
			}
		}
		c.mu.Unlock()
		if !keepCached {
			c.unsubscribeAsync(gen, tid)
		}
		return v, nil
	}

	v, err := c.execTurnOnThread(ctx, gen, claimed.threadID, model, effort, serviceTier, wrapped)
	c.mu.Lock()
	if err != nil {
		if cur, ok := c.threads[convKey]; ok && cur == claimed {
			delete(c.threads, convKey)
		}
		c.mu.Unlock()
		c.unsubscribeAsync(gen, claimed.threadID)
		return Verdict{}, err
	}
	claimed.turns++
	claimed.lastUsed = time.Now()
	claimed.inUse = false
	c.mu.Unlock()
	return v, nil
}

func (c *CodexClassifier) startThread(ctx context.Context, gen uint64, model, serviceTier, sysPrompt string) (string, error) {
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
	tresp, err := c.callRPC(ctx, gen, "thread/start", threadParams)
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

func (c *CodexClassifier) runFreshTurn(ctx context.Context, gen uint64, model, effort, serviceTier, sysPrompt, userPrompt string) (Verdict, error) {
	threadID, err := c.startThread(ctx, gen, model, serviceTier, sysPrompt)
	if err != nil {
		return Verdict{}, err
	}
	defer c.unsubscribeAsync(gen, threadID)
	return c.execTurnOnThread(ctx, gen, threadID, model, effort, serviceTier, userPrompt)
}

func (c *CodexClassifier) execTurnOnThread(ctx context.Context, gen uint64, threadID, model, effort, serviceTier, userPrompt string) (Verdict, error) {
	ts := &turnState{
		gen:  gen,
		done: make(chan turnOutcome, 1),
	}
	c.mu.Lock()
	if c.gen != gen || c.stdin == nil {
		c.mu.Unlock()
		return Verdict{}, errCodexClosed
	}
	c.activeTurns[threadID] = ts
	c.mu.Unlock()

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
	if _, err := c.callRPC(ctx, gen, "turn/start", turnParams); err != nil {
		c.mu.Lock()
		if c.activeTurns[threadID] == ts {
			delete(c.activeTurns, threadID)
		}
		c.mu.Unlock()
		return Verdict{}, fmt.Errorf("turn/start: %w", err)
	}

	select {
	case <-ctx.Done():
		c.mu.Lock()
		if c.activeTurns[threadID] == ts {
			delete(c.activeTurns, threadID)
		}
		c.mu.Unlock()
		return Verdict{}, ctx.Err()
	case out := <-ts.done:
		if out.err != nil {
			return Verdict{}, out.err
		}
		if out.status != "completed" {
			return Verdict{}, fmt.Errorf("codex turn %s: %s", out.status, out.errJSON)
		}
		txt := out.finalText
		if txt == "" {
			txt = out.delta
		}
		return ParseVerdictJSON(txt, model)
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
