package protocol

import (
	"encoding/json"
	"strings"
)

// HookInput matches Antigravity's PreToolUse and PostToolUse camelCase protojson stdin payload.
type HookInput struct {
	ConversationID        string   `json:"conversationId"`
	WorkspacePaths        []string `json:"workspacePaths"`
	TranscriptPath        string   `json:"transcriptPath"`
	ArtifactDirectoryPath string   `json:"artifactDirectoryPath"`
	ModelName             string   `json:"modelName"`
	LastUserInput         string   `json:"lastUserInput"`
	HookEventName         string   `json:"hookEventName"`
	Cwd                   string   `json:"cwd"`
	StepIdx               int      `json:"stepIdx"`
	Error                 string   `json:"error,omitempty"`
	ToolCall              ToolCall `json:"toolCall"`
}

// ToolCall represents the tool invocation inside PreToolUse / PostToolUse.
type ToolCall struct {
	ID   string                 `json:"id"`
	Name string                 `json:"name"`
	Args map[string]interface{} `json:"args"`
}

// PreToolUseOutput is strictly parsed with protojson by Antigravity.
// Unknown keys cause deserialization failures (which fail open for user hooks),
// so only documented fields are serialized.
type PreToolUseOutput struct {
	Decision            string   `json:"decision"`
	Reason              string   `json:"reason,omitempty"`
	PermissionOverrides []string `json:"permissionOverrides,omitempty"`
}

// Decision constants accepted by Antigravity's PreToolUse contract.
const (
	DecisionAllow    = "allow"
	DecisionDeny     = "deny"
	DecisionAsk      = "ask"
	DecisionForceAsk = "force_ask"
)

// ToolKind is the canonical classification of an Antigravity tool call.
type ToolKind string

const (
	ToolShellExec   ToolKind = "shell_exec"
	ToolShellInput  ToolKind = "shell_input"
	ToolFileRead    ToolKind = "file_read"
	ToolFileWrite   ToolKind = "file_write"
	ToolFileEdit    ToolKind = "file_edit"
	ToolDirList     ToolKind = "dir_list"
	ToolSearch      ToolKind = "search"
	ToolMCP         ToolKind = "mcp"
	ToolBrowser     ToolKind = "browser"
	ToolNetworkRead ToolKind = "network_read"
	ToolAgentMeta   ToolKind = "agent_meta"
	ToolWorkflow    ToolKind = "workflow"
	ToolUnknown     ToolKind = "unknown"
)

// ClassifyTool maps both current model-facing names and Cortex step-derived tool names
// to a canonical ToolKind so matchers never silently miss an alias.
func ClassifyTool(name string) ToolKind {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimPrefix(n, "cortex_step_type_")
	switch n {
	case "run_command", "run_shell_command", "execute_command", "bash", "shell":
		return ToolShellExec
	case "send_command_input", "manage_task":
		return ToolShellInput
	case "read_file", "view_file", "view_file_outline", "view_code_item", "read_resource":
		return ToolFileRead
	case "write_file", "write_to_file":
		return ToolFileWrite
	case "edit_file", "replace_file_content", "multi_replace_file_content", "apply_patch":
		return ToolFileEdit
	case "list_dir", "find_by_name", "list_resources", "list_plugin_accounts":
		return ToolDirList
	case "grep_search", "search_web", "search_marketplace":
		return ToolSearch
	case "call_mcp_tool", "mcp_tool":
		return ToolMCP
	case "read_url_content":
		return ToolNetworkRead
	case "run_workflow":
		return ToolWorkflow
	case "update_focus", "update_steps", "ask_question", "send_message",
		"invoke_subagent", "define_subagent", "manage_subagents", "schedule",
		"swarm", "notify_user", "task_boundary",
		"finish", "enter_plan_mode", "exit_plan_mode", "wait_for_subagent":
		return ToolAgentMeta
	}
	if n == "webview_browser" || strings.HasPrefix(n, "webview_") || strings.HasPrefix(n, "browser_") || strings.HasPrefix(n, "read_browser") || strings.HasSuffix(n, "_browser") {
		return ToolBrowser
	}
	if strings.HasPrefix(n, "mcp_") {
		return ToolMCP
	}
	return ToolUnknown
}

// ArgString extracts the first non-empty string argument matching any of keys (case-insensitive).
func (tc ToolCall) ArgString(keys ...string) string {
	if len(tc.Args) == 0 {
		return ""
	}
	for _, want := range keys {
		if v, ok := tc.Args[want]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
		wl := strings.ToLower(want)
		for k, v := range tc.Args {
			if strings.ToLower(k) == wl {
				if s, ok := v.(string); ok && s != "" {
					return s
				}
			}
		}
	}
	return ""
}

// ArgBool extracts a boolean argument matching any of keys (case-insensitive).
func (tc ToolCall) ArgBool(keys ...string) bool {
	if len(tc.Args) == 0 {
		return false
	}
	for _, want := range keys {
		wl := strings.ToLower(want)
		for k, v := range tc.Args {
			if strings.ToLower(k) == wl {
				if b, ok := v.(bool); ok {
					return b
				}
			}
		}
	}
	return false
}

// CommandLine extracts the shell command line for shell-execution tools.
func (tc ToolCall) CommandLine() string {
	return tc.ArgString("CommandLine", "commandLine", "command", "cmd", "script")
}

// TargetPath extracts the target file/directory path for file tools.
func (tc ToolCall) TargetPath() string {
	return tc.ArgString("Path", "path", "TargetFile", "AbsolutePath", "DirectoryPath", "SearchPath", "ScriptPath")
}

// MarshalStrict serializes PreToolUseOutput with validation so invalid decisions can never slip out.
func (o PreToolUseOutput) MarshalStrict() []byte {
	switch o.Decision {
	case DecisionAllow, DecisionDeny, DecisionAsk, DecisionForceAsk:
	default:
		o.Decision = DecisionForceAsk
		if o.Reason == "" {
			o.Reason = "agy-guard fail-closed: invalid internal decision"
		}
	}
	b, err := json.Marshal(o)
	if err != nil {
		return []byte(`{"decision":"force_ask","reason":"agy-guard fail-closed: marshal error"}`)
	}
	return b
}
