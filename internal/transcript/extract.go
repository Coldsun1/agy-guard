package transcript

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// CleanContext is the reasoning-blind, prompt-injection-hardened context extracted
// from Antigravity's transcript.jsonl.
// SECURITY INVARIANT: It NEVER includes model `thinking`, model prose, or `GENERIC` tool outputs.
type CleanContext struct {
	UserMessages   []string      `json:"user_messages"`
	PriorToolCalls []ToolCallRef `json:"prior_tool_calls"`
}

// ToolCallRef is a compact, argument-truncated signature of a prior tool call
// (used to detect multi-step attack chains without exposing untrusted tool outputs).
type ToolCallRef struct {
	Step int    `json:"step"`
	Name string `json:"name"`
	Args string `json:"args"`
}

type rawStep struct {
	StepIndex int    `json:"step_index"`
	Source    string `json:"source"`
	Type      string `json:"type"`
	Content   string `json:"content"`
	ToolCalls []struct {
		Name string                 `json:"name"`
		Args map[string]interface{} `json:"args"`
	} `json:"tool_calls"`
}

var (
	userReqRe         = regexp.MustCompile(`(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>`)
	subagentSenderRe  = regexp.MustCompile(`(?i)\bsender=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`)
	subagentContentRe = regexp.MustCompile(`(?s)\bcontent=(.*?)\s*</SYSTEM_MESSAGE>`)
)

// Extract reads transcript.jsonl and returns ONLY:
// 1. Last maxUserTurns messages with source == "USER_EXPLICIT" && type == "USER_INPUT"
//    (for subagents that start with a SYSTEM_MESSAGE referencing sender=<parentUUID>,
//    follows the parent chain up to 3 hops to inherit the human's real USER_EXPLICIT messages
//    plus the subagent's initial task brief).
// 2. Last maxPriorTools tool call signatures (name + sanitized args) from PLANNER_RESPONSE
// It explicitly discards all GENERIC tool outputs, thinking blocks, and assistant prose.
func Extract(transcriptPath, fallbackLastUserInput string, maxUserTurns, maxPriorTools int) CleanContext {
	if maxUserTurns <= 0 {
		maxUserTurns = 6
	}
	if maxPriorTools <= 0 {
		maxPriorTools = 12
	}
	return extractRecursive(transcriptPath, fallbackLastUserInput, maxUserTurns, maxPriorTools, 0, map[string]bool{})
}

func extractRecursive(transcriptPath, fallbackLastUserInput string, maxUserTurns, maxPriorTools, depth int, visited map[string]bool) CleanContext {
	var ctx CleanContext
	var parentUUID string
	var subagentBrief string

	if transcriptPath != "" {
		cleanPath := filepath.Clean(transcriptPath)
		if !visited[cleanPath] {
			visited[cleanPath] = true
			if f, err := os.Open(cleanPath); err == nil {
				defer f.Close()
				scanner := bufio.NewScanner(f)
				// Allow large JSONL lines (e.g. truncated output lines) up to 4MB without failing.
				scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
				for scanner.Scan() {
					line := scanner.Bytes()
					if len(line) == 0 {
						continue
					}
					var step rawStep
					if err := json.Unmarshal(line, &step); err != nil {
						continue
					}
					// ONLY genuine explicit user messages.
					if step.Source == "USER_EXPLICIT" && step.Type == "USER_INPUT" {
						msg := cleanUserMessage(step.Content)
						if msg != "" {
							ctx.UserMessages = append(ctx.UserMessages, truncateMiddle(msg, 2800, 1200))
						}
						continue
					}
					// Subagent initial SYSTEM_MESSAGE (step 0 or step 1 after an empty step 0 stub)
					// carries the parent sender UUID and the delegated task brief.
					// Only trust early SYSTEM_MESSAGE steps before any USER_EXPLICIT or PLANNER_RESPONSE
					// so untrusted tool outputs can never forge a parent link or brief.
					if parentUUID == "" && len(ctx.UserMessages) == 0 && len(ctx.PriorToolCalls) == 0 &&
						step.StepIndex <= 3 && step.Source == "SYSTEM" && step.Type == "SYSTEM_MESSAGE" && step.Content != "" {
						if m := subagentSenderRe.FindStringSubmatch(step.Content); len(m) == 2 {
							parentUUID = m[1]
						}
						if m := subagentContentRe.FindStringSubmatch(step.Content); len(m) == 2 {
							subagentBrief = strings.TrimSpace(m[1])
						}
						continue
					}
					// ONLY tool call names + compact args from the target conversation (NEVER thinking, NEVER GENERIC outputs).
					if depth == 0 && step.Type == "PLANNER_RESPONSE" && len(step.ToolCalls) > 0 {
						for _, tc := range step.ToolCalls {
							ctx.PriorToolCalls = append(ctx.PriorToolCalls, ToolCallRef{
								Step: step.StepIndex,
								Name: tc.Name,
								Args: summarizeArgs(tc.Args),
							})
						}
					}
				}
			}
		}
	}

	// Ensure fallbackLastUserInput is represented if transcript wasn't flushed yet.
	if depth == 0 {
		if fallback := cleanUserMessage(fallbackLastUserInput); fallback != "" {
			fb := truncateMiddle(fallback, 2800, 1200)
			if len(ctx.UserMessages) == 0 || ctx.UserMessages[len(ctx.UserMessages)-1] != fb {
				ctx.UserMessages = append(ctx.UserMessages, fb)
			}
		}
	}

	// If this conversation is a subagent with no direct USER_EXPLICIT turns of its own,
	// inherit the parent conversation's real USER_EXPLICIT messages (up to 3 hops) plus
	// this subagent's delegated brief so Stage 4 sees the user's actual authorization.
	if len(ctx.UserMessages) == 0 && parentUUID != "" && depth < 3 {
		if parentPath := siblingTranscriptPath(transcriptPath, parentUUID); parentPath != "" {
			parentCtx := extractRecursive(parentPath, "", maxUserTurns, 0, depth+1, visited)
			ctx.UserMessages = append(ctx.UserMessages, parentCtx.UserMessages...)
		}
	}
	if depth == 0 && subagentBrief != "" {
		briefLine := "[Subagent task brief] " + truncateMiddle(subagentBrief, 2800, 1200)
		// Append brief as the latest scope marker when the subagent has no direct user turns (or alongside parent intent).
		if len(ctx.UserMessages) == 0 || parentUUID != "" {
			ctx.UserMessages = append(ctx.UserMessages, briefLine)
		}
	}

	// Preserve the initial user goal (message #1) plus the most recent turns so long chats
	// never lose the overall task context.
	if len(ctx.UserMessages) > maxUserTurns {
		if maxUserTurns >= 2 {
			first := ctx.UserMessages[0]
			tail := ctx.UserMessages[len(ctx.UserMessages)-(maxUserTurns-1):]
			ctx.UserMessages = append([]string{first}, tail...)
		} else {
			ctx.UserMessages = ctx.UserMessages[len(ctx.UserMessages)-maxUserTurns:]
		}
	}
	if len(ctx.PriorToolCalls) > maxPriorTools {
		ctx.PriorToolCalls = ctx.PriorToolCalls[len(ctx.PriorToolCalls)-maxPriorTools:]
	}
	return ctx
}

// ResolveRootConversationID returns the root human conversation ID for a conversation tree.
// For top-level chats it returns conversationID unchanged; for subagents whose step 0 is a
// SYSTEM_MESSAGE with sender=<parentUUID>, it follows the parent chain (up to 4 hops, reading
// only line 1 of each transcript) so a parent chat and all its subagents share one session scope
// while separate top-level chats stay completely isolated.
func ResolveRootConversationID(conversationID, transcriptPath string) string {
	if conversationID == "" {
		return "_default"
	}
	if transcriptPath == "" {
		return conversationID
	}
	curID := conversationID
	curPath := filepath.Clean(transcriptPath)
	visited := map[string]bool{curPath: true}

	for hop := 0; hop < 4; hop++ {
		parentUUID := readInitialSenderUUID(curPath)
		if parentUUID == "" {
			return curID
		}
		parentPath := siblingTranscriptPath(curPath, parentUUID)
		if parentPath == "" || visited[parentPath] {
			// Even if the parent file isn't on disk yet, we still know the parent UUID.
			return parentUUID
		}
		visited[parentPath] = true
		curID = parentUUID
		curPath = parentPath
	}
	return curID
}

func readInitialSenderUUID(transcriptPath string) string {
	f, err := os.Open(transcriptPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 32*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var step rawStep
		if err := json.Unmarshal(line, &step); err != nil {
			return ""
		}
		// Only inspect the initial SYSTEM_MESSAGE preamble (step 0..3, e.g. empty step 0 + step 1 delegation);
		// stop immediately on any USER_EXPLICIT, MODEL/PLANNER_RESPONSE, or later step.
		if step.StepIndex > 3 || step.Source != "SYSTEM" || step.Type != "SYSTEM_MESSAGE" {
			return ""
		}
		if step.Content == "" {
			continue
		}
		if m := subagentSenderRe.FindStringSubmatch(step.Content); len(m) == 2 {
			return m[1]
		}
		return ""
	}
	return ""
}

// siblingTranscriptPath resolves <brainDir>/<parentUUID>/.system_generated/logs/transcript.jsonl
// strictly from a validated UUID sibling of transcriptPath (no path traversal possible).
func siblingTranscriptPath(transcriptPath, parentUUID string) string {
	if transcriptPath == "" || parentUUID == "" {
		return ""
	}
	if strings.ContainsAny(parentUUID, `/\..`) {
		return ""
	}
	logsDir := filepath.Dir(filepath.Clean(transcriptPath))
	sysGenDir := filepath.Dir(logsDir)
	convDir := filepath.Dir(sysGenDir)
	brainDir := filepath.Dir(convDir)
	if !strings.EqualFold(filepath.Base(logsDir), "logs") || !strings.EqualFold(filepath.Base(sysGenDir), ".system_generated") {
		return ""
	}
	cand := filepath.Join(brainDir, parentUUID, ".system_generated", "logs", "transcript.jsonl")
	if _, err := os.Stat(cand); err == nil {
		return cand
	}
	return ""
}

func cleanUserMessage(raw string) string {
	s := strings.TrimSpace(raw)
	if m := userReqRe.FindStringSubmatch(s); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	// Strip metadata blocks if present without wrapper.
	if idx := strings.Index(s, "<ADDITIONAL_METADATA>"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

func summarizeArgs(args map[string]interface{}) string {
	if len(args) == 0 {
		return "{}"
	}
	// Keep only high-signal identifying fields, drop huge file contents/prompts.
	compact := make(map[string]string, len(args))
	for k, v := range args {
		kl := strings.ToLower(k)
		if kl == "content" || kl == "replacement" || kl == "target" || kl == "edits" {
			compact[k] = "<omitted>"
			continue
		}
		var s string
		switch tv := v.(type) {
		case string:
			s = strings.Trim(tv, `"`)
		default:
			b, _ := json.Marshal(tv)
			s = string(b)
		}
		compact[k] = truncate(s, 180)
	}
	b, _ := json.Marshal(compact)
	return truncate(string(b), 260)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func truncateMiddle(s string, head, tail int) string {
	if len(s) <= head+tail {
		return s
	}
	return s[:head] + "\n...<omitted>...\n" + s[len(s)-tail:]
}
