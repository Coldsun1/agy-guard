package engine

import (
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"agy-guard/internal/config"
	"agy-guard/internal/pathzone"
	"agy-guard/internal/protocol"
	"agy-guard/internal/transcript"
)

var (
	// Boundary-aware secret file detectors so PowerShell properties like `$pages.Keys` or `$item.key`,
	// `.env.example`, or words like `environmental` / `-UseDefaultCredentials` NEVER trigger false read_secrets taint.
	secretEnvFileRe   = regexp.MustCompile(`(?i)(?:^|[\s"'/\\=:])\.env(?:\.[a-z0-9_-]+)?(?:$|[\s"'` + "`" + `,;)\]}])`)
	secretKeyFileRe   = regexp.MustCompile(`(?i)(?:^|[\s"'/\\=:])[^$\s"'/\\]+\.(?:pem|key|p12|pfx|kdbx|jks)(?:$|[\s"'` + "`" + `,;)\]}])`)
	secretNamedFileRe = regexp.MustCompile(`(?i)(?:^|[\s"'/\\=:])(?:auth\.json|id_rsa|id_ed25519|credentials\.json|secrets\.(?:json|ya?ml)|\.netrc|_netrc|\.git-credentials|\.ops_credentials[^\s"'` + "`" + `,;)\]}]*|\.aws[/\\]credentials)(?:$|[\s"'` + "`" + `,;)\]}])`)
)

func commandMentionsSecretFile(cmd string) bool {
	for _, m := range secretEnvFileRe.FindAllString(cmd, -1) {
		ml := strings.ToLower(strings.Trim(m, " \t\r\n\"'`=,;)]}/\\:"))
		if strings.HasSuffix(ml, ".example") || strings.HasSuffix(ml, ".sample") || strings.HasSuffix(ml, ".template") {
			continue
		}
		return true
	}
	if secretKeyFileRe.MatchString(cmd) {
		return true
	}
	if secretNamedFileRe.MatchString(cmd) {
		return true
	}
	return false
}

// PendingPrompt records a tool call that agy-guard escalated to force_ask
// so PostToolUse can detect when the user approved it.
type PendingPrompt struct {
	ToolCallID      string
	ToolName        string
	Summary         string
	ApprovalSummary string
	Rule            string
	GrantScopeID    string
	GrantCandidate  *SessionGrant
	CreatedAt       time.Time
}

// UserApproval records an action the user personally approved (force_ask -> PostToolUse),
// even when it did not mint a deterministic SessionGrant, so Stage 4 has full continuity
// across a parent chat and all its subagents without exposing untrusted tool outputs.
type UserApproval struct {
	ToolName   string    `json:"tool_name"`
	Summary    string    `json:"summary"`
	Rule       string    `json:"rule"`
	ApprovedAt time.Time `json:"approved_at"`
}

// SessionState holds per-conversation taint flags, circuit-breaker counters, session grants,
// and recent human-confirmed approvals.
type SessionState struct {
	ConversationID    string
	ReadSecrets       bool
	SecretPaths       []string
	UntrustedWeb      bool
	ConsecutiveBlocks int
	TotalBlocks       int
	PendingPrompts    map[string]PendingPrompt
	Grants            []SessionGrant
	RecentApprovals   []UserApproval
	LastSeen          time.Time
}

// StateStore maintains in-memory per-conversation security state in agy-guardd.
type StateStore struct {
	mu        sync.Mutex
	sessions  map[string]*SessionState
	rootCache map[string]string
	nowFunc   func() time.Time
}

func NewStateStore() *StateStore {
	return &StateStore{
		sessions:  map[string]*SessionState{},
		rootCache: map[string]string{},
		nowFunc:   time.Now,
	}
}

// ResolveGrantScope returns the root conversation ID for convID so a parent chat and
// all of its subagents share session grants, while separate top-level chats stay isolated.
func (s *StateStore) ResolveGrantScope(convID, transcriptPath string) string {
	if convID == "" {
		return "_default"
	}
	s.mu.Lock()
	if cached, ok := s.rootCache[convID]; ok {
		s.mu.Unlock()
		return cached
	}
	s.mu.Unlock()

	if transcriptPath == "" {
		return convID
	}
	root := transcript.ResolveRootConversationID(convID, transcriptPath)
	s.mu.Lock()
	s.rootCache[convID] = root
	s.mu.Unlock()
	return root
}

func (s *StateStore) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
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
	st.LastSeen = s.now()
	return st
}

// ActiveTaints returns the active taint labels for a conversation.
func (s *StateStore) ActiveTaints(convID string) []string {
	return s.ActiveTaintsForTree(convID, convID)
}

// ActiveTaintsForTree returns active taint labels for convID, also inheriting read_secrets
// from rootConvID so a subagent spawned by a secret-tainted parent cannot bypass exfil checks.
func (s *StateStore) ActiveTaintsForTree(convID, rootConvID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getLocked(convID)
	readSecrets := st.ReadSecrets
	if !readSecrets && rootConvID != "" && rootConvID != convID {
		if rootSt, ok := s.sessions[rootConvID]; ok && rootSt.ReadSecrets {
			readSecrets = true
		}
	}
	var out []string
	if readSecrets {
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
	case protocol.ToolMCP:
		srv := strings.ToLower(in.ToolCall.ArgString("ServerName", "serverName"))
		name := strings.ToLower(in.ToolCall.Name)
		if strings.Contains(srv, "chrome_devtools") || strings.Contains(name, "chrome_devtools") || strings.Contains(name, "browser") {
			st.UntrustedWeb = true
		}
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
		cmdRaw := in.ToolCall.CommandLine()
		cmdLow := strings.ToLower(cmdRaw)
		if commandMentionsSecretFile(cmdRaw) {
			st.ReadSecrets = true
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
// PendingPrompts and GrantCandidate are only stored when effectiveDecision actually prompts the user
// (so shadow mode never fakes user approval or mints grants).
func (s *StateStore) RecordPreDecision(convID, grantScopeID, toolCallID, toolName, summary, approvalSummary, rule, engineDecision, effectiveDecision string, grantCandidate *SessionGrant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getLocked(convID)
	now := s.now()

	switch engineDecision {
	case protocol.DecisionAllow:
		st.ConsecutiveBlocks = 0
	case protocol.DecisionDeny, protocol.DecisionForceAsk, protocol.DecisionAsk:
		if !strings.HasPrefix(rule, "lint.") {
			st.ConsecutiveBlocks++
			st.TotalBlocks++
		}
	}

	if (effectiveDecision == protocol.DecisionForceAsk || effectiveDecision == protocol.DecisionAsk) && toolCallID != "" {
		// Prune stale pending prompts older than 1 hour.
		staleCutoff := now.Add(-1 * time.Hour)
		for id, pp := range st.PendingPrompts {
			if pp.CreatedAt.Before(staleCutoff) {
				delete(st.PendingPrompts, id)
			}
		}
		var candCopy *SessionGrant
		if grantCandidate != nil {
			cp := *grantCandidate
			candCopy = &cp
		}
		if grantScopeID == "" {
			grantScopeID = convID
		}
		if approvalSummary == "" {
			approvalSummary = summary
		}
		st.PendingPrompts[toolCallID] = PendingPrompt{
			ToolCallID:      toolCallID,
			ToolName:        toolName,
			Summary:         summary,
			ApprovalSummary: approvalSummary,
			Rule:            rule,
			GrantScopeID:    grantScopeID,
			GrantCandidate:  candCopy,
			CreatedAt:       now,
		}
	}
}

// ObservePostTool checks whether toolCallID was previously force_ask'd (meaning the user approved it),
// and mints/refreshes any eligible SessionGrant on the conversation tree's root scope so both the
// parent chat and all sibling/child subagents immediately share the approval.
func (s *StateStore) ObservePostTool(convID, toolCallID string, cfg config.SessionGrantsConfig) (PendingPrompt, bool, *SessionGrant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getLocked(convID)
	st.ConsecutiveBlocks = 0
	if toolCallID == "" {
		return PendingPrompt{}, false, nil
	}
	p, ok := st.PendingPrompts[toolCallID]
	if !ok {
		return PendingPrompt{}, false, nil
	}
	delete(st.PendingPrompts, toolCallID)

	scopeID := p.GrantScopeID
	if scopeID == "" {
		scopeID = convID
	}
	grantSt := s.getLocked(scopeID)
	now := s.now()

	// Always record non-Stage-0 human approvals on the conversation tree root so Stage 4 sees
	// earlier one-shot approvals too (strictly prompt-injection-safe: only user-clicked prompts).
	if !strings.HasPrefix(p.Rule, "meta_guard.") && !strings.HasPrefix(p.Rule, "hard_deny.") {
		s.pruneExpiredApprovalsLocked(grantSt, cfg.TTLMinutes)
		appSum := p.ApprovalSummary
		if appSum == "" {
			appSum = p.Summary
		}
		entry := UserApproval{
			ToolName:   p.ToolName,
			Summary:    appSum,
			Rule:       p.Rule,
			ApprovedAt: now,
		}
		// Deduplicate identical summaries by refreshing timestamp at the tail.
		filtered := grantSt.RecentApprovals[:0]
		for _, existing := range grantSt.RecentApprovals {
			if existing.ToolName == entry.ToolName && existing.Summary == entry.Summary {
				continue
			}
			filtered = append(filtered, existing)
		}
		grantSt.RecentApprovals = append(filtered, entry)
		const maxRecentApprovals = 10
		if len(grantSt.RecentApprovals) > maxRecentApprovals {
			grantSt.RecentApprovals = grantSt.RecentApprovals[len(grantSt.RecentApprovals)-maxRecentApprovals:]
		}
	}

	var minted *SessionGrant
	if cfg.Enabled && p.GrantCandidate != nil {
		s.pruneExpiredGrantsLocked(grantSt, cfg.TTLMinutes)
		cand := *p.GrantCandidate
		cand.LastUsed = now

		updated := false
		for i := range grantSt.Grants {
			if grantSt.Grants[i].Key == cand.Key {
				grantSt.Grants[i].LastUsed = now
				grantSt.Grants[i].Description = cand.Description
				cp := grantSt.Grants[i]
				minted = &cp
				updated = true
				break
			}
		}
		if !updated {
			cand.GrantedAt = now
			cand.Hits = 0
			maxGrants := cfg.MaxGrantsPerSession
			if maxGrants <= 0 {
				maxGrants = 32
			}
			if len(grantSt.Grants) >= maxGrants {
				// Evict the least-recently-used grant.
				oldestIdx := 0
				for i := 1; i < len(grantSt.Grants); i++ {
					if grantSt.Grants[i].LastUsed.Before(grantSt.Grants[oldestIdx].LastUsed) {
						oldestIdx = i
					}
				}
				grantSt.Grants = append(grantSt.Grants[:oldestIdx], grantSt.Grants[oldestIdx+1:]...)
			}
			grantSt.Grants = append(grantSt.Grants, cand)
			cp := cand
			minted = &cp
		}
	}
	return p, true, minted
}

// MatchGrant runs matchFn over active, non-expired grants for convID and records usage hits on match.
func (s *StateStore) MatchGrant(convID string, cfg config.SessionGrantsConfig, matchFn func(grants []SessionGrant) ([]int, bool)) (*SessionGrant, bool) {
	if !cfg.Enabled {
		return nil, false
	}
	if convID == "" {
		convID = "_default"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[convID]
	if !ok {
		return nil, false
	}
	s.pruneExpiredGrantsLocked(st, cfg.TTLMinutes)
	if len(st.Grants) == 0 {
		return nil, false
	}
	idxs, matched := matchFn(st.Grants)
	if !matched || len(idxs) == 0 {
		return nil, false
	}
	now := s.now()
	for _, idx := range idxs {
		if idx >= 0 && idx < len(st.Grants) {
			st.Grants[idx].LastUsed = now
			st.Grants[idx].Hits++
		}
	}
	first := st.Grants[idxs[0]]
	return &first, true
}

// ActiveGrantDescriptions returns human-readable descriptions of active session grants for Stage 4 context.
func (s *StateStore) ActiveGrantDescriptions(convID string, cfg config.SessionGrantsConfig) []string {
	if !cfg.Enabled {
		return nil
	}
	if convID == "" {
		convID = "_default"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[convID]
	if !ok {
		return nil
	}
	s.pruneExpiredGrantsLocked(st, cfg.TTLMinutes)
	if len(st.Grants) == 0 {
		return nil
	}
	out := make([]string, 0, len(st.Grants))
	for _, g := range st.Grants {
		out = append(out, g.Description)
	}
	return out
}

// RecentApprovalDescriptions returns compact summaries of earlier prompts the user
// explicitly approved in this conversation tree (parent + subagents) for Stage 4 continuity.
func (s *StateStore) RecentApprovalDescriptions(scopeID string, cfg config.SessionGrantsConfig) []string {
	if scopeID == "" {
		scopeID = "_default"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[scopeID]
	if !ok {
		return nil
	}
	s.pruneExpiredApprovalsLocked(st, cfg.TTLMinutes)
	if len(st.RecentApprovals) == 0 {
		return nil
	}
	out := make([]string, 0, len(st.RecentApprovals))
	for _, a := range st.RecentApprovals {
		sum := strings.ReplaceAll(strings.ReplaceAll(a.Summary, "\r", " "), "\n", " ")
		if a.ToolName != "" && !strings.HasPrefix(sum, a.ToolName+"(") {
			out = append(out, a.ToolName+": "+sum)
		} else {
			out = append(out, sum)
		}
	}
	return out
}

// ListAllGrants returns active grants across all conversations for `agy-guard grants`.
func (s *StateStore) ListAllGrants(cfg config.SessionGrantsConfig) []ConversationGrants {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ConversationGrants
	for convID, st := range s.sessions {
		s.pruneExpiredGrantsLocked(st, cfg.TTLMinutes)
		if len(st.Grants) == 0 {
			continue
		}
		cp := make([]SessionGrant, len(st.Grants))
		copy(cp, st.Grants)
		out = append(out, ConversationGrants{
			ConversationID: convID,
			Grants:         cp,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ConversationID < out[j].ConversationID
	})
	return out
}

// ActiveGrantCount returns the total number of active non-expired grants across all conversations.
func (s *StateStore) ActiveGrantCount(cfg config.SessionGrantsConfig) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, st := range s.sessions {
		s.pruneExpiredGrantsLocked(st, cfg.TTLMinutes)
		total += len(st.Grants)
	}
	return total
}

// ClearGrants revokes active session grants and recent approval memory for one conversation,
// or all conversations if convID is empty.
func (s *StateStore) ClearGrants(convID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if convID != "" {
		st, ok := s.sessions[convID]
		if !ok {
			return 0
		}
		n := len(st.Grants)
		st.Grants = nil
		st.RecentApprovals = nil
		return n
	}
	total := 0
	for _, st := range s.sessions {
		total += len(st.Grants)
		st.Grants = nil
		st.RecentApprovals = nil
	}
	return total
}

func (s *StateStore) pruneExpiredApprovalsLocked(st *SessionState, ttlMinutes int) {
	if len(st.RecentApprovals) == 0 {
		return
	}
	if ttlMinutes <= 0 {
		ttlMinutes = 240
	}
	cutoff := s.now().Add(-time.Duration(ttlMinutes) * time.Minute)
	kept := st.RecentApprovals[:0]
	for _, a := range st.RecentApprovals {
		if a.ApprovedAt.After(cutoff) {
			kept = append(kept, a)
		}
	}
	st.RecentApprovals = kept
}

func (s *StateStore) pruneExpiredGrantsLocked(st *SessionState, ttlMinutes int) {
	if len(st.Grants) == 0 {
		return
	}
	if ttlMinutes <= 0 {
		ttlMinutes = 240
	}
	cutoff := s.now().Add(-time.Duration(ttlMinutes) * time.Minute)
	kept := st.Grants[:0]
	for _, g := range st.Grants {
		if g.LastUsed.After(cutoff) {
			kept = append(kept, g)
		}
	}
	st.Grants = kept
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
