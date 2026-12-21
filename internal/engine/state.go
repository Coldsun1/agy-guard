package engine

import (
	"strings"
	"sync"
	"time"

	"agy-guard/internal/config"
	"agy-guard/internal/pathzone"
	"agy-guard/internal/protocol"
)

// PendingPrompt records a tool call that agy-guard escalated to force_ask
// so PostToolUse can detect when the user approved it.
type PendingPrompt struct {
	ToolCallID string
	ToolName   string
	Summary    string
	Rule       string
	CreatedAt  time.Time
}

// SessionState holds per-conversation taint flags and circuit-breaker counters.
type SessionState struct {
	ConversationID    string
	ReadSecrets       bool
	SecretPaths       []string
	UntrustedWeb      bool
	ConsecutiveBlocks int
	TotalBlocks       int
	PendingPrompts    map[string]PendingPrompt
	LastSeen          time.Time
}

// StateStore maintains in-memory per-conversation security state in agy-guardd.
type StateStore struct {
	mu       sync.Mutex
	sessions map[string]*SessionState
}

func NewStateStore() *StateStore {
	return &StateStore{sessions: map[string]*SessionState{}}
}

func (s *StateStore) getLocked(convID string) *SessionState {
	if convID == "" {
		convID = "_default"
	}
	st, ok := s.sessions[convID]
	if !ok {
		st = &SessionState{
			ConversationID: convID,
			PendingPrompts: map[string]PendingPrompt{},
		}
		s.sessions[convID] = st
	}
	st.LastSeen = time.Now()
	return st
}

// ActiveTaints returns the active taint labels for a conversation.
func (s *StateStore) ActiveTaints(convID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getLocked(convID)
	var out []string
	if st.ReadSecrets {
		out = append(out, "read_secrets")
	}
	if st.UntrustedWeb {
		out = append(out, "untrusted_web")
	}
	return out
}

// ObserveTaint updates session taint flags based on the tool call being evaluated.
func (s *StateStore) ObserveTaint(in protocol.HookInput, kind protocol.ToolKind, pol *config.Policy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getLocked(in.ConversationID)

	switch kind {
	case protocol.ToolBrowser, protocol.ToolNetworkRead:
		st.UntrustedWeb = true
	case protocol.ToolSearch:
		if strings.EqualFold(in.ToolCall.Name, "search_web") {
			st.UntrustedWeb = true
		}
	case protocol.ToolFileRead:
		if p := in.ToolCall.TargetPath(); p != "" {
			z, norm := pathzone.Classify(p, in.Cwd, in.WorkspacePaths, pol)
			if z == pathzone.ZoneSensitive || z == pathzone.ZoneMetaProtected {
				st.ReadSecrets = true
				st.SecretPaths = appendUnique(st.SecretPaths, norm)
			}
		}
	case protocol.ToolShellExec:
		cmdLow := strings.ToLower(in.ToolCall.CommandLine())
		for _, tok := range []string{".env", ".pem", ".key", "auth.json", "credentials", "id_rsa", "id_ed25519"} {
			if strings.Contains(cmdLow, tok) {
				st.ReadSecrets = true
				break
			}
		}
		for _, tok := range []string{"curl ", "wget ", "invoke-webrequest", "invoke-restmethod", "irm ", "iwr "} {
			if strings.Contains(cmdLow, tok) {
				st.UntrustedWeb = true
				break
			}
		}
	}
}

// CheckCircuitBreaker returns true if the session has exceeded Claude-style block thresholds.
func (s *StateStore) CheckCircuitBreaker(convID string, cfg config.CircuitBreakerConfig) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getLocked(convID)
	if cfg.MaxConsecutiveBlocks > 0 && st.ConsecutiveBlocks >= cfg.MaxConsecutiveBlocks {
		return true, "Circuit breaker tripped: 3 consecutive blocked/escalated actions; requiring human review."
	}
	if cfg.MaxSessionBlocks > 0 && st.TotalBlocks >= cfg.MaxSessionBlocks {
		return true, "Circuit breaker tripped: session block threshold reached; requiring human review."
	}
	return false, ""
}

// RecordPreDecision records block counts and pending force_ask prompts for PostToolUse correlation.
func (s *StateStore) RecordPreDecision(convID, toolCallID, toolName, summary, rule, decision string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getLocked(convID)
	switch decision {
	case protocol.DecisionAllow:
		st.ConsecutiveBlocks = 0
	case protocol.DecisionDeny:
		st.ConsecutiveBlocks++
		st.TotalBlocks++
	case protocol.DecisionForceAsk, protocol.DecisionAsk:
		st.ConsecutiveBlocks++
		st.TotalBlocks++
		if toolCallID != "" {
			st.PendingPrompts[toolCallID] = PendingPrompt{
				ToolCallID: toolCallID,
				ToolName:   toolName,
				Summary:    summary,
				Rule:       rule,
				CreatedAt:  time.Now(),
			}
		}
	}
}

// ObservePostTool checks whether toolCallID was previously force_ask'd (meaning the user approved it!).
func (s *StateStore) ObservePostTool(convID, toolCallID string) (PendingPrompt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getLocked(convID)
	st.ConsecutiveBlocks = 0
	if toolCallID == "" {
		return PendingPrompt{}, false
	}
	p, ok := st.PendingPrompts[toolCallID]
	if ok {
		delete(st.PendingPrompts, toolCallID)
	}
	return p, ok
}

func appendUnique(list []string, item string) []string {
	for _, s := range list {
		if s == item {
			return list
		}
	}
	if len(list) >= 16 {
		return list
	}
	return append(list, item)
}
