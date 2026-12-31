package classifier

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agy-guard/internal/config"
)

type fakeCodexServer struct {
	starts       int32
	turnDelay    time.Duration
	slowMatch    string
	slowDelay    time.Duration
	crashFirst   int32
	mu           sync.Mutex
	threadCounter int64
}

func (f *fakeCodexServer) startHook(_ string) (io.WriteCloser, io.ReadCloser, *exec.Cmd, string, error) {
	gen := atomic.AddInt32(&f.starts, 1)
	clientInR, clientInW := io.Pipe()
	serverOutR, serverOutW := io.Pipe()

	go f.serve(gen, clientInR, serverOutW)
	return clientInW, serverOutR, nil, "fake-codex.exe", nil
}

func (f *fakeCodexServer) serve(gen int32, r io.Reader, w *io.PipeWriter) {
	defer w.Close()
	var writeMu sync.Mutex
	sendJSON := func(v interface{}) {
		b, _ := json.Marshal(v)
		writeMu.Lock()
		_, _ = w.Write(append(b, '\n'))
		writeMu.Unlock()
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var req struct {
			ID     *int64                 `json:"id"`
			Method string                 `json:"method"`
			Params map[string]interface{} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			continue
		}
		switch req.Method {
		case "initialize":
			sendJSON(map[string]interface{}{"id": req.ID, "result": map[string]interface{}{"ok": true}})
		case "initialized":
			// notification
		case "thread/start":
			f.mu.Lock()
			f.threadCounter++
			tid := fmt.Sprintf("thr_%d_%d", gen, f.threadCounter)
			f.mu.Unlock()
			sendJSON(map[string]interface{}{"id": req.ID, "result": map[string]interface{}{"thread": map[string]interface{}{"id": tid}}})
		case "thread/unsubscribe":
			if req.ID != nil {
				sendJSON(map[string]interface{}{"id": req.ID, "result": map[string]interface{}{}})
			}
		case "turn/start":
			if atomic.CompareAndSwapInt32(&f.crashFirst, 1, 0) {
				// Simulate sudden codex.exe crash mid-turn.
				return
			}
			tid, _ := req.Params["threadId"].(string)
			text := ""
			if inp, ok := req.Params["input"].([]interface{}); ok && len(inp) > 0 {
				if m, ok := inp[0].(map[string]interface{}); ok {
					text, _ = m["text"].(string)
				}
			}
			sendJSON(map[string]interface{}{"id": req.ID, "result": map[string]interface{}{"turnId": "turn_" + tid}})
			go func(threadID, prompt string) {
				delay := f.turnDelay
				if f.slowMatch != "" && strings.Contains(prompt, f.slowMatch) {
					delay = f.slowDelay
				}
				if delay > 0 {
					time.Sleep(delay)
				}
				verdict := `{"verdict":"allow","risk":"low","category":"test","reason":"ok"}`
				sendJSON(map[string]interface{}{
					"method": "item/completed",
					"params": map[string]interface{}{
						"threadId": threadID,
						"item":     map[string]interface{}{"type": "agentMessage", "text": verdict},
					},
				})
				sendJSON(map[string]interface{}{
					"method": "turn/completed",
					"params": map[string]interface{}{
						"threadId": threadID,
						"turn":     map[string]interface{}{"status": "completed"},
					},
				})
			}(tid, text)
		}
	}
}

func TestCodexClassifierConcurrentMultiplexingAndNonBlockingHealth(t *testing.T) {
	srv := &fakeCodexServer{turnDelay: 150 * time.Millisecond}
	cls := NewCodexClassifier("")
	cls.startHook = srv.startHook
	defer cls.Close()

	pol := config.DefaultPolicy()
	pol.Classifier.TieBreakerEnabled = false

	const N = 16
	start := time.Now()
	var wg sync.WaitGroup
	errs := make([]error, N)

	// Verify Health() never blocks while 16 turns are concurrently in-flight.
	healthDone := make(chan time.Duration, 1)
	go func() {
		time.Sleep(40 * time.Millisecond)
		t0 := time.Now()
		_ = cls.Health()
		healthDone <- time.Since(t0)
	}()

	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			v, err := cls.Classify(ctx, Request{
				ConversationID: fmt.Sprintf("conv-%d", idx),
				ToolName:       "run_command",
				Summary:        fmt.Sprintf("cmd-%d", idx),
				Policy:         pol,
			})
			if err != nil {
				errs[idx] = err
				return
			}
			if v.Verdict != "allow" {
				errs[idx] = fmt.Errorf("unexpected verdict %+v", v)
			}
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)
	healthDur := <-healthDone

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d failed: %v", i, err)
		}
	}
	if got := atomic.LoadInt32(&srv.starts); got != 1 {
		t.Fatalf("expected strictly 1 shared codex process, got %d", got)
	}
	// Serialized execution would take 16 * 150ms = 2400ms; multiplexed should finish well under 1000ms.
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("expected concurrent multiplexing (<1.2s), took %v", elapsed)
	}
	if healthDur > 25*time.Millisecond {
		t.Fatalf("Health() blocked during in-flight LLM turns: took %v", healthDur)
	}
}

func TestCodexClassifierSingleTimeoutDoesNotKillProcessForPeers(t *testing.T) {
	srv := &fakeCodexServer{
		turnDelay: 120 * time.Millisecond,
		slowMatch: "SLOW_CALLER",
		slowDelay: 400 * time.Millisecond,
	}
	cls := NewCodexClassifier("")
	cls.startHook = srv.startHook
	defer cls.Close()

	pol := config.DefaultPolicy()
	pol.Classifier.TieBreakerEnabled = false

	// Warm start first so all callers share gen 1.
	ctx0, cancel0 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel0()
	if _, err := cls.Classify(ctx0, Request{ConversationID: "warm", ToolName: "run_command", Summary: "warmup", Policy: pol}); err != nil {
		t.Fatalf("warmup failed: %v", err)
	}

	var wg sync.WaitGroup
	var slowErr error
	peerErrs := make([]error, 8)

	wg.Add(1)
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		_, slowErr = cls.Classify(ctx, Request{ConversationID: "conv-slow", ToolName: "run_command", Summary: "SLOW_CALLER", Policy: pol})
	}()

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, peerErrs[idx] = cls.Classify(ctx, Request{ConversationID: fmt.Sprintf("peer-%d", idx), ToolName: "run_command", Summary: "fast", Policy: pol})
		}(i)
	}
	wg.Wait()

	if slowErr == nil {
		t.Fatalf("expected slow caller to time out")
	}
	for i, err := range peerErrs {
		if err != nil {
			t.Fatalf("peer %d should not fail when sibling timed out: %v", i, err)
		}
	}
	if got := atomic.LoadInt32(&srv.starts); got != 1 {
		t.Fatalf("single caller timeout must NOT restart codex process; starts=%d", got)
	}
}

func TestCodexClassifierSameConversationParallelAndCrashRecovery(t *testing.T) {
	srv := &fakeCodexServer{turnDelay: 80 * time.Millisecond, crashFirst: 1}
	cls := NewCodexClassifier("")
	cls.startHook = srv.startHook
	defer cls.Close()

	pol := config.DefaultPolicy()
	pol.Classifier.TieBreakerEnabled = false

	// 1. Crash on first turn -> recovers cleanly on second generation.
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	v, err := cls.Classify(ctx, Request{ConversationID: "same-conv", ToolName: "run_command", Summary: "first", Policy: pol})
	if err != nil || v.Verdict != "allow" {
		t.Fatalf("expected crash recovery to succeed, got v=%+v err=%v", v, err)
	}
	if got := atomic.LoadInt32(&srv.starts); got != 2 {
		t.Fatalf("expected 2 starts after single crash recovery, got %d", got)
	}

	// 2. Four parallel calls in the EXACT same conversation run concurrently without blocking each other.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer ccancel()
			_, errs[idx] = cls.Classify(cctx, Request{ConversationID: "same-conv", ToolName: "run_command", Summary: fmt.Sprintf("p-%d", idx), Policy: pol})
		}(i)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("same-conv parallel caller %d failed: %v", i, e)
		}
	}
}
