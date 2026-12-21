package transcript

import (
	"bufio"
	"encoding/json"
	"os"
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

var userReqRe = regexp.MustCompile(`(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>`)

// Extract reads transcript.jsonl and returns ONLY:
// 1. Last maxUserTurns messages with source == "USER_EXPLICIT" && type == "USER_INPUT"
// 2. Last maxPriorTools tool call signatures (name + sanitized args) from PLANNER_RESPONSE
// It explicitly discards all GENERIC tool outputs, thinking blocks, and assistant prose.
func Extract(transcriptPath, fallbackLastUserInput string, maxUserTurns, maxPriorTools int) CleanContext {
	if maxUserTurns <= 0 {
		maxUserTurns = 6
	}
	if maxPriorTools <= 0 {
		maxPriorTools = 12
	}

	var ctx CleanContext
	if transcriptPath != "" {
		if f, err := os.Open(transcriptPath); err == nil {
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
						ctx.UserMessages = append(ctx.UserMessages, truncate(msg, 1500))
					}
					continue
				}
				// ONLY tool call names + compact args (NEVER thinking, NEVER GENERIC outputs).
				if step.Type == "PLANNER_RESPONSE" && len(step.ToolCalls) > 0 {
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

	// Ensure fallbackLastUserInput is represented if transcript wasn't flushed yet.
	if fallback := cleanUserMessage(fallbackLastUserInput); fallback != "" {
		fb := truncate(fallback, 1500)
		if len(ctx.UserMessages) == 0 || ctx.UserMessages[len(ctx.UserMessages)-1] != fb {
			ctx.UserMessages = append(ctx.UserMessages, fb)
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
