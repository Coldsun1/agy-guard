package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one JSONL audit record written for every PreToolUse / PostToolUse evaluation.
type Entry struct {
	Timestamp      string   `json:"ts"`
	Event          string   `json:"event"` // pre_tool_use | post_tool_use
	Mode           string   `json:"mode"`  // shadow | enforce
	ConversationID string   `json:"conversation_id"`
	ToolCallID     string   `json:"tool_call_id"`
	ToolName       string   `json:"tool_name"`
	ToolKind       string   `json:"tool_kind"`
	Summary        string   `json:"summary"`
	EffectiveDec   string   `json:"effective_decision"` // what was actually returned to Antigravity
	EngineDec      string   `json:"engine_decision"`    // what the engine decided (differs from effective in shadow mode)
	Stage          string   `json:"stage"`              // stage0_meta | stage2_rules | stage3_breaker | stage4_llm | post_observed
	Rule           string   `json:"rule,omitempty"`
	Risk           string   `json:"risk,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	HostContext    string   `json:"host_context,omitempty"`
	PathZone       string   `json:"path_zone,omitempty"`
	Taints         []string `json:"taints,omitempty"`
	SessionGrant   string   `json:"session_grant,omitempty"`
	Model          string   `json:"model,omitempty"`
	LatencyMS      int64    `json:"latency_ms"`
	UserApproved   bool     `json:"user_approved,omitempty"`
	RawArgKeys     []string `json:"raw_arg_keys,omitempty"`
}

// DefaultMaxAuditBytes caps audit.jsonl before rotating to audit.jsonl.1.
const DefaultMaxAuditBytes int64 = 10 * 1024 * 1024 // 10 MB

// Logger appends JSONL records safely across concurrent requests and rotates once full.
type Logger struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
}

func NewLogger(path string) *Logger {
	return &Logger{path: path, maxBytes: DefaultMaxAuditBytes}
}

func (l *Logger) Path() string { return l.path }

func (l *Logger) Log(e Entry) {
	if l == nil || l.path == "" {
		return
	}
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = os.MkdirAll(filepath.Dir(l.path), 0o700)
	if l.maxBytes > 0 {
		if st, err := os.Stat(l.path); err == nil && st.Size() >= l.maxBytes {
			backup := l.path + ".1"
			_ = os.Remove(backup)
			_ = os.Rename(l.path, backup)
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

// ReadTail reads up to the last n entries from the audit JSONL log.
func ReadTail(path string, n int) ([]Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var all []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for sc.Scan() {
		var e Entry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			all = append(all, e)
		}
	}
	if n > 0 && len(all) > n {
		all = all[len(all)-n:]
	}
	return all, sc.Err()
}
