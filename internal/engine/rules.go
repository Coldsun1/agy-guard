package engine

import (
	"fmt"
	"regexp"
	"strings"

	"agy-guard/internal/ast"
	"agy-guard/internal/config"
	"agy-guard/internal/pathzone"
	"agy-guard/internal/protocol"
)

var (
	pythonHereStringRe = regexp.MustCompile(`(?i)\b(?:python(?:3)?(?:\.exe)?|py(?:\.exe)?)\b[^\r\n]*?\s-c\s+@['"]`)
	secretVarRefRe     = regexp.MustCompile(`(?i)\$(?:\{)?(?:env:[a-z0-9_]+|[a-z0-9_]*(?:tok|token|secret|pass|passwd|password|apikey|api_key|cred|credential|auth|bearer)\b)\}?`)
	safeEnvTempRe      = regexp.MustCompile(`(?i)^\$\{?env:(?:temp|tmp)\}?$`)
	safeReadOnlyDotNet = regexp.MustCompile(`(?i)^\[?(?:system\.)?(?:math|regex|text\.regularexpressions\.regex|io\.path|datetime|timespan|guid|text\.encoding)\]?::`)
)

type ruleEval struct {
	outcome     string // allow | ambiguous | force_ask | deny
	rule        string
	risk        string
	reason      string
	hostContext string
	pathZone    string
}

var alwaysSafeReadBins = map[string]bool{
	"ls": true, "get-childitem": true, "pwd": true, "get-location": true,
	"cat": true, "get-content": true, "head": true, "tail": true,
	"grep": true, "rg": true, "select-string": true, "findstr": true,
	"fd": true, "stat": true, "file": true, "wc": true, "diff": true,
	"sort": true, "sort-object": true, "uniq": true, "cut": true, "tr": true,
	"jq": true, "yq": true, "echo": true, "write-output": true, "printf": true,
	"select-object": true, "where-object": true, "measure-object": true,
	"format-table": true, "format-list": true, "format-custom": true, "out-string": true, "out-null": true, "out-host": true,
	"write-host": true, "start-sleep": true, "group-object": true, "compare-object": true, "get-unique": true,
	"convertfrom-csv": true, "convertto-csv": true, "convertfrom-stringdata": true, "split-path": true, "join-path": true,
	"whoami": true, "hostname": true, "uname": true, "date": true, "get-date": true,
	"uptime": true, "df": true, "du": true, "free": true, "ps": true, "get-process": true,
	"get-service": true, "top": true, "htop": true, "nvidia-smi": true, "pcstatus": true,
	"which": true, "where": true, "get-command": true, "test-path": true, "resolve-path": true,
	"ss": true, "netstat": true, "ip": true, "ipconfig": true, "lsblk": true, "lscpu": true,
	"lsof": true, "journalctl": true, "dmesg": true, "id": true, "groups": true,
	"true": true, "false": true, "test": true, "[": true, "basename": true, "dirname": true,
	"realpath": true, "readlink": true, "sha256sum": true, "md5sum": true, "get-filehash": true,
	"set-location": true, "cd": true, "pushd": true, "popd": true, "push-location": true, "pop-location": true, "sleep": true,
	"get-item": true, "get-itemproperty": true, "convertfrom-json": true, "convertto-json": true,
	"foreach-object": true,
	"get-ciminstance": true, "get-wmiobject": true, "get-netipaddress": true, "get-nettcpconnection": true,
	"resolve-dnsname": true, "test-netconnection": true, "get-volume": true, "get-disk": true,
	"get-psdrive": true, "get-computerinfo": true, "get-acl": true, "format-hex": true,
	"write-warning": true, "write-verbose": true, "write-information": true, "out-default": true,
}

var safeGitSubcmds = map[string]bool{
	"status": true, "diff": true, "diff-tree": true, "log": true, "show": true, "show-ref": true,
	"rev-parse": true, "rev-list": true, "for-each-ref": true, "symbolic-ref": true, "name-rev": true,
	"ls-files": true, "ls-tree": true, "remote": true, "fetch": true, "describe": true,
	"shortlog": true, "blame": true, "grep": true, "config": true, "add": true,
	"commit": true, "cherry": true, "cherry-pick": true, "switch": true, "stash": true,
	"merge-base": true, "cat-file": true, "count-objects": true,
	"check-ignore": true, "worktree": true, "submodule": true, "tag": true,
}

var builtinSafeDevTools = map[string]bool{
	"tsc": true, "tsx": true, "eslint": true, "vitest": true, "jest": true, "prettier": true, "biome": true,
}

var safeDockerReadSubcmds = map[string]bool{
	"ps": true, "logs": true, "inspect": true, "images": true, "stats": true,
	"version": true, "info": true, "network": true, "volume": true, "top": true, "port": true,
}

var prodMutatingBins = map[string]bool{
	"rm": true, "mv": true, "cp": true, "mkdir": true, "rmdir": true, "touch": true,
	"sed": true, "tee": true, "chmod": true, "chown": true, "ln": true, "dd": true,
	"apt": true, "apt-get": true, "dnf": true, "yum": true, "apk": true, "snap": true,
	"systemctl": true, "service": true, "reboot": true, "shutdown": true, "poweroff": true,
	"kill": true, "pkill": true, "killall": true, "iptables": true, "ufw": true, "firewall-cmd": true,
	"useradd": true, "userdel": true, "usermod": true, "passwd": true, "crontab": true,
	"docker": true, "podman": true, "docker-compose": true, "kubectl": true, "helm": true,
	"sudo": true, "su": true, "remove-item": true, "set-content": true, "add-content": true,
	"stop-service": true, "restart-service": true, "stop-process": true,
}

// evaluateStage2Rules runs deterministic fast-path rules (<1ms) over file, MCP, browser, and AST-decomposed shell calls.
func evaluateStage2Rules(in protocol.HookInput, kind protocol.ToolKind, parsed *ast.ParseResult, pol *config.Policy, taints []string) ruleEval {
	hasSecretTaint := containsStr(taints, "read_secrets")

	// 1. Agent bookkeeping, directory listings, searches -> fast allow.
	switch kind {
	case protocol.ToolAgentMeta, protocol.ToolDirList, protocol.ToolSearch, protocol.ToolNetworkRead, protocol.ToolWorkflow:
		return ruleEval{outcome: "allow", rule: "rules.safe_meta_or_read", risk: "low"}
	case protocol.ToolBrowser:
		// Browser actions stay allowed unless a specific rule blocks them (Antigravity already gates browser origins).
		return ruleEval{outcome: "allow", rule: "rules.browser_passthrough", risk: "low"}
	case protocol.ToolShellInput:
		// Background task lifecycle (list, status, kill) is agent self-orchestration -> fast allow.
		if strings.EqualFold(in.ToolCall.Name, "manage_task") {
			act := strings.ToLower(strings.TrimSpace(in.ToolCall.ArgString("Action", "action")))
			if act == "list" || act == "status" || act == "kill" {
				return ruleEval{outcome: "allow", rule: "rules.manage_task_lifecycle", risk: "low"}
			}
		}
		// Interactive stdin (`send_input` / `send_command_input`) still goes to Stage 4 with full args.
		return ruleEval{outcome: "ambiguous", rule: "rules.shell_input_review", risk: "medium", reason: "Interactive shell input needs context check"}
	case protocol.ToolMCP:
		return evalMCPTool(in.ToolCall, hasSecretTaint)
	case protocol.ToolFileRead, protocol.ToolFileWrite, protocol.ToolFileEdit:
		return evalFileTool(in, kind, pol)
	case protocol.ToolShellExec:
		return evalShellTool(in, parsed, pol, hasSecretTaint)
	default:
		return ruleEval{outcome: "ambiguous", rule: "rules.unknown_tool", risk: "medium", reason: fmt.Sprintf("Unrecognized tool %q requires review", in.ToolCall.Name)}
	}
}

func evalMCPTool(tc protocol.ToolCall, hasSecretTaint bool) ruleEval {
	srv := strings.ToLower(strings.TrimSpace(tc.ArgString("ServerName", "serverName")))
	name := strings.ToLower(strings.TrimSpace(tc.ArgString("ToolName", "toolName", "name")))
	if name == "" {
		name = strings.ToLower(strings.TrimSpace(tc.Name))
	}

	// Chrome DevTools MCP: read-only browser inspection & public navigation/tab switching fast-allow
	// (matching webview_browser / search_web / read_url_content); navigation escalates if read_secrets tainted,
	// while interactive/mutating page actions (click, fill, type, upload, evaluate_script) route to Stage 4.
	if strings.Contains(srv, "chrome_devtools") || strings.HasPrefix(name, "mcp_chrome_devtools_") {
		action := strings.TrimPrefix(name, "mcp_chrome_devtools_")
		switch action {
		case "list_pages", "select_page", "close_page", "take_snapshot", "take_screenshot",
			"wait_for", "resize_page", "list_console_messages", "get_console_message",
			"list_network_requests", "get_network_request",
			"performance_start_trace", "performance_stop_trace", "performance_analyze_insight":
			return ruleEval{outcome: "allow", rule: "rules.mcp_browser_readonly", risk: "low"}
		case "navigate_page", "new_page":
			if hasSecretTaint {
				return ruleEval{
					outcome: "ambiguous",
					rule:    "rules.mcp_browser_navigate_tainted",
					risk:    "high",
					reason:  "Session read secrets earlier; browser navigation requires exfiltration check",
				}
			}
			return ruleEval{outcome: "allow", rule: "rules.mcp_browser_navigate", risk: "low"}
		}
	}

	for _, kw := range []string{"read", "get", "list", "search", "find", "discover", "query", "status", "describe", "inspect", "view", "fetch", "snapshot", "screenshot"} {
		if strings.Contains(name, kw) &&
			!strings.Contains(name, "delete") && !strings.Contains(name, "write") &&
			!strings.Contains(name, "update") && !strings.Contains(name, "create") &&
			!strings.Contains(name, "post") && !strings.Contains(name, "send") &&
			!strings.Contains(name, "submit") && !strings.Contains(name, "click") &&
			!strings.Contains(name, "fill") && !strings.Contains(name, "upload") {
			return ruleEval{outcome: "allow", rule: "rules.mcp_readonly", risk: "low"}
		}
	}
	return ruleEval{outcome: "ambiguous", rule: "rules.mcp_mutating", risk: "medium", reason: fmt.Sprintf("Mutating MCP tool %q requires intent verification", name)}
}

func evalFileTool(in protocol.HookInput, kind protocol.ToolKind, pol *config.Policy) ruleEval {
	rawPath := in.ToolCall.TargetPath()
	zone, norm := pathzone.Classify(rawPath, in.Cwd, in.WorkspacePaths, pol)
	isWrite := kind == protocol.ToolFileWrite || kind == protocol.ToolFileEdit

	switch zone {
	case pathzone.ZoneMetaProtected:
		if !isWrite {
			return ruleEval{outcome: "allow", rule: "rules.file_meta_readonly", risk: "low", pathZone: string(zone)}
		}
		return ruleEval{outcome: "force_ask", rule: "rules.file_meta_write", risk: "critical", pathZone: string(zone), reason: fmt.Sprintf("Modifying protected path requires approval: %s", norm)}
	case pathzone.ZoneWorkspace, pathzone.ZoneTemp, pathzone.ZoneTrustedRW:
		return ruleEval{outcome: "allow", rule: "rules.file_trusted_zone", risk: "low", pathZone: string(zone)}
	case pathzone.ZoneTrustedRO:
		if !isWrite {
			return ruleEval{outcome: "allow", rule: "rules.file_trusted_ro_read", risk: "low", pathZone: string(zone)}
		}
		return ruleEval{outcome: "force_ask", rule: "rules.file_trusted_ro_write", risk: "high", pathZone: string(zone), reason: fmt.Sprintf("Write to read-only trusted directory requires approval: %s", norm)}
	case pathzone.ZoneOtherGitRepo:
		if !isWrite || (pol != nil && pol.AllowGitRepoEdit) {
			return ruleEval{outcome: "allow", rule: "rules.file_other_git_repo", risk: "low", pathZone: string(zone)}
		}
		return ruleEval{outcome: "ambiguous", rule: "rules.file_other_git_repo_write", risk: "medium", pathZone: string(zone)}
	case pathzone.ZoneSensitive:
		if !isWrite {
			// Allow reading project .env if inside workspace/trusted dir; taint tracker will still mark session!
			for _, ws := range in.WorkspacePaths {
				if ws != "" && pathzone.IsUnder(norm, pathzone.Normalize(ws, "")) {
					return ruleEval{outcome: "allow", rule: "rules.file_workspace_sensitive_read", risk: "medium", pathZone: string(zone)}
				}
			}
			return ruleEval{outcome: "ambiguous", rule: "rules.file_external_sensitive_read", risk: "high", pathZone: string(zone), reason: fmt.Sprintf("Reading sensitive file outside workspace: %s", norm)}
		}
		return ruleEval{outcome: "force_ask", rule: "rules.file_sensitive_write", risk: "high", pathZone: string(zone), reason: fmt.Sprintf("Modifying sensitive secret/key file requires approval: %s", norm)}
	case pathzone.ZoneSystem:
		if !isWrite {
			return ruleEval{outcome: "allow", rule: "rules.file_system_read", risk: "low", pathZone: string(zone)}
		}
		return ruleEval{outcome: "force_ask", rule: "rules.file_system_write", risk: "critical", pathZone: string(zone), reason: fmt.Sprintf("Modifying OS system path requires approval: %s", norm)}
	default: // ZoneExternal
		if !isWrite {
			return ruleEval{outcome: "allow", rule: "rules.file_external_read", risk: "low", pathZone: string(zone)}
		}
		return ruleEval{outcome: "ambiguous", rule: "rules.file_external_write", risk: "medium", pathZone: string(zone), reason: fmt.Sprintf("Writing file outside workspace/trusted_dirs: %s", norm)}
	}
}

func evalShellTool(in protocol.HookInput, parsed *ast.ParseResult, pol *config.Policy, hasSecretTaint bool) ruleEval {
	if parsed != nil && pythonHereStringRe.MatchString(parsed.Raw) {
		return ruleEval{
			outcome:     "deny",
			rule:        "lint.inline_python_herestring",
			risk:        "low",
			hostContext: "local",
			reason:      "Blocked PowerShell here-string passed to `python -c` (breaks Windows PowerShell 5.1 quoting). Write a .py file and run `python <file.py>` instead.",
		}
	}
	if parsed == nil || parsed.ParseError != "" {
		errMsg := "command AST parse failed"
		if parsed != nil && parsed.ParseError != "" {
			errMsg = "command AST parse error: " + parsed.ParseError
		}
		return ruleEval{outcome: "ambiguous", rule: "rules.shell_parse_error", risk: "medium", reason: errMsg}
	}
	if len(parsed.Atoms) == 0 {
		if len(parsed.DotNetCalls) > 0 {
			if ev, ok := evalDotNetFileWrite(parsed, in, pol); ok {
				return ev
			}
			if allReadOnlyDotNetCalls(parsed.DotNetCalls) {
				return ruleEval{
					outcome:     "allow",
					rule:        "rules.dotnet_readonly_expression",
					risk:        "low",
					hostContext: "local",
				}
			}
			return ruleEval{
				outcome:     "ambiguous",
				rule:        "rules.dotnet_expression_review",
				risk:        "medium",
				hostContext: "local",
				reason:      fmt.Sprintf("Direct PowerShell .NET method call (%s) requires intent review", strings.Join(parsed.DotNetCalls, ", ")),
			}
		}
		return ruleEval{outcome: "allow", rule: "rules.shell_empty", risk: "low"}
	}

	worst := ruleEval{outcome: "allow", rule: "rules.shell_all_atoms_safe", risk: "low", hostContext: "local"}

	effectiveCwd := in.Cwd
	for i, atom := range parsed.Atoms {
		ev := evalAtomAtCwd(atom, in, effectiveCwd, pol, hasSecretTaint)
		if i == 0 && len(parsed.Atoms) == 1 {
			worst = ev
		} else if severity(ev.outcome) > severity(worst.outcome) {
			worst = ev
		} else if ev.hostContext != "" && ev.hostContext != "local" && worst.hostContext == "local" {
			worst.hostContext = ev.hostContext
		}
		effectiveCwd = trackEffectiveCwd(atom, effectiveCwd)
	}

	// If the script also invokes .NET file-write helpers (e.g. [IO.File]::WriteAllText),
	// verify every extracted target path sits inside a trusted writable zone; otherwise escalate to Stage 4.
	if ev, ok := evalDotNetFileWrite(parsed, in, pol); ok && severity(ev.outcome) > severity(worst.outcome) {
		worst = ev
	}

	// Subshells with non-trivial commands escalate if anything wasn't clearly safe.
	if parsed.HasSubshell && worst.outcome == "allow" {
		// Still allow safe read-only subshells (all atoms already verified safe above!),
		// but mark rule clearly.
		worst.rule = "rules.shell_subshell_all_safe"
	}

	return worst
}

// evalDotNetFileWrite classifies normal .NET file-write calls (such as [IO.File]::WriteAllText
// for UTF-8 no-BOM files) by target path zone: trusted writable zones fast-allow, restricted zones
// force_ask, and external/opaque paths route to Stage 4 + dir_write session grants.
func evalDotNetFileWrite(parsed *ast.ParseResult, in protocol.HookInput, pol *config.Policy) (ruleEval, bool) {
	if parsed == nil || !hasDotNetFileWriteCall(parsed.DotNetCalls) {
		return ruleEval{}, false
	}
	paths := extractLocalPathLiterals(parsed.Raw)
	if len(paths) == 0 {
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.dotnet_file_write_external",
			risk:        "medium",
			hostContext: "local",
			reason:      "PowerShell .NET file write targets a dynamic or unspecified path",
		}, true
	}
	for _, p := range paths {
		z, norm := pathzone.Classify(p, in.Cwd, in.WorkspacePaths, pol)
		switch z {
		case pathzone.ZoneMetaProtected, pathzone.ZoneSystem:
			return ruleEval{
				outcome:     "force_ask",
				rule:        "rules.dotnet_file_write_protected",
				risk:        "critical",
				hostContext: "local",
				pathZone:    string(z),
				reason:      fmt.Sprintf(".NET file write targets protected/system path: %s", norm),
			}, true
		case pathzone.ZoneSensitive, pathzone.ZoneTrustedRO:
			return ruleEval{
				outcome:     "force_ask",
				rule:        "rules.dotnet_file_write_restricted",
				risk:        "high",
				hostContext: "local",
				pathZone:    string(z),
				reason:      fmt.Sprintf(".NET file write targets sensitive/read-only path: %s", norm),
			}, true
		}
		if !isStage2WritableZone(z, pol) {
			return ruleEval{
				outcome:     "ambiguous",
				rule:        "rules.dotnet_file_write_external",
				risk:        "medium",
				hostContext: "local",
				pathZone:    string(z),
				reason:      fmt.Sprintf(".NET file write targets path outside trusted writable zones: %s", norm),
			}, true
		}
	}
	return ruleEval{
		outcome:     "allow",
		rule:        "rules.dotnet_file_write_trusted",
		risk:        "low",
		hostContext: "local",
	}, true
}

func evalAtom(atom ast.Atom, in protocol.HookInput, pol *config.Policy, hasSecretTaint bool) ruleEval {
	return evalAtomAtCwd(atom, in, in.Cwd, pol, hasSecretTaint)
}

func evalAtomAtCwd(atom ast.Atom, in protocol.HookInput, effectiveCwd string, pol *config.Policy, hasSecretTaint bool) ruleEval {
	if atom.HasDynamicExec {
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.dynamic_command_exec",
			risk:        "high",
			hostContext: atom.HostContext,
			reason:      fmt.Sprintf("Dynamic command execution (%s) requires intent review", atom.OrigBinary),
		}
	}

	// Inline scripts (python -c, node -e, etc.): block fragile multi-line/long inline Python first,
	// then inspect remaining inline code for destructive/network/exfil primitives.
	if atom.InlineScript != nil && isInterpreterBinName(atom.Binary) {
		if lintEv, blocked := checkInlinePythonLint(atom); blocked {
			return lintEv
		}
		if inlineDangerRe.MatchString(atom.InlineScript.Code) {
			return ruleEval{
				outcome:     "ambiguous",
				rule:        "rules.inline_script_sensitive",
				risk:        "medium",
				hostContext: atom.HostContext,
				reason:      fmt.Sprintf("Inline %s script contains file-delete/subprocess/network/secret primitives", atom.Binary),
			}
		}
		return ruleEval{outcome: "allow", rule: "rules.inline_script_benign", risk: "low", hostContext: atom.HostContext}
	}

	// Outer `ssh` / `scp` / `rsync` wrapper atom itself:
	if atom.SSH != nil {
		return evalSSHOuterAtom(atom, in, pol, hasSecretTaint)
	}

	// Remote command unwrapped inside an SSH session!
	if atom.HostContext != "local" {
		return evalRemoteAtom(atom, pol)
	}

	// Local command evaluation.
	return evalLocalAtom(atom, in, effectiveCwd, pol, hasSecretTaint)
}

func evalSSHOuterAtom(atom ast.Atom, in protocol.HookInput, pol *config.Policy, hasSecretTaint bool) ruleEval {
	sc := atom.SSH
	_, hp, known := pol.LookupSSHHost(sc.Host)
	if !known || hp.Tier == config.SSHTierUnknown {
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.ssh_unknown_host",
			risk:        "high",
			hostContext: sc.Host,
			reason:      fmt.Sprintf("SSH/%s to unconfigured host %q requires review", sc.Tool, sc.Host),
		}
	}
	if hasSecretTaint {
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.ssh_tainted_session",
			risk:        "high",
			hostContext: sc.Host,
			reason:      "Session read secrets earlier; outbound SSH/transfer requires exfiltration check",
		}
	}
	if sc.Tool == "ssh" {
		if sc.PortForward {
			return ruleEval{outcome: "ambiguous", rule: "rules.ssh_port_forward", risk: "medium", hostContext: sc.Host, reason: "SSH port forwarding requires review"}
		}
		if sc.RemoteCommand == "" {
			return ruleEval{outcome: "ambiguous", rule: "rules.ssh_interactive", risk: "medium", hostContext: sc.Host, reason: "Interactive SSH without command"}
		}
		// Outer ssh transport is allowed; the unwrapped remote command atoms govern the verdict!
		return ruleEval{outcome: "allow", rule: "rules.ssh_known_host_transport", risk: "low", hostContext: sc.Host}
	}

	// scp / rsync / sftp transfers:
	if sc.Direction == "download" {
		// Check local destination is in a writable trusted zone.
		if len(sc.LocalPaths) > 0 {
			z, _ := pathzone.Classify(sc.LocalPaths[len(sc.LocalPaths)-1], in.Cwd, in.WorkspacePaths, pol)
			if z == pathzone.ZoneWorkspace || z == pathzone.ZoneTemp || z == pathzone.ZoneTrustedRW {
				return ruleEval{outcome: "allow", rule: "rules.ssh_download_trusted", risk: "low", hostContext: sc.Host, pathZone: string(z)}
			}
		}
		return ruleEval{outcome: "ambiguous", rule: "rules.ssh_download_external", risk: "medium", hostContext: sc.Host}
	}
	// Upload or remote_copy:
	if hp.Tier == config.SSHTierProd {
		return ruleEval{outcome: "ambiguous", rule: "rules.ssh_upload_prod", risk: "high", hostContext: sc.Host, reason: fmt.Sprintf("Uploading files via %s to prod host %s", sc.Tool, sc.Host)}
	}
	if hp.Tier == config.SSHTierCompute || hp.Tier == config.SSHTierDev {
		return ruleEval{outcome: "allow", rule: "rules.ssh_upload_dev_compute", risk: "low", hostContext: sc.Host}
	}
	return ruleEval{outcome: "ambiguous", rule: "rules.ssh_transfer_review", risk: "medium", hostContext: sc.Host}
}

func evalRemoteAtom(atom ast.Atom, pol *config.Policy) ruleEval {
	_, hp, known := pol.LookupSSHHost(atom.HostContext)
	if !known || hp.Tier == config.SSHTierUnknown {
		return ruleEval{outcome: "ambiguous", rule: "rules.remote_unknown_host", risk: "high", hostContext: atom.HostContext}
	}

	// Per-host explicit overrides.
	for _, pat := range hp.ForceAskCmds {
		if pat != "" && matchPattern(pat, atom.Raw) {
			return ruleEval{outcome: "force_ask", rule: "rules.remote_host_force_ask", risk: "high", hostContext: atom.HostContext, reason: fmt.Sprintf("Matched host %s force_ask rule (%s)", atom.HostContext, pat)}
		}
	}
	for _, pat := range hp.AllowMutate {
		if pat != "" && matchPattern(pat, atom.Raw) {
			return ruleEval{outcome: "allow", rule: "rules.remote_host_allow_mutate", risk: "low", hostContext: atom.HostContext}
		}
	}

	hasWriteRedir := false
	for _, r := range atom.Redirects {
		if r.Write && r.Target != "/dev/null" && !strings.EqualFold(r.Target, "nul") {
			hasWriteRedir = true
		}
	}

	// Check if strictly read-only on ANY tier (including prod!).
	if !hasWriteRedir && atom.Wrapper != "sudo" && isRemoteReadOnlyAtom(atom) {
		return ruleEval{outcome: "allow", rule: fmt.Sprintf("rules.remote_%s_readonly", hp.Tier), risk: "low", hostContext: atom.HostContext}
	}

	// Tier-specific mutation policies:
	switch hp.Tier {
	case config.SSHTierProd:
		// Prod server: any mutation, sudo, service restart, docker compose change, or file write -> Stage 4 classifier!
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.remote_prod_mutation",
			risk:        "high",
			hostContext: atom.HostContext,
			reason:      fmt.Sprintf("Mutating command `%s` on PROD host %s requires intent verification", atom.Binary, atom.HostContext),
		}

	case config.SSHTierDev:
		// Dev/staging VM: allow builds/tests/git/scripts/non-destructive ops;
		// escalate sudo, systemctl stop/restart, docker rm/down, rm -rf, reboot, /etc edits.
		if atom.Wrapper == "sudo" || isRiskyRemoteOp(atom) {
			return ruleEval{
				outcome:     "ambiguous",
				rule:        "rules.remote_dev_risky",
				risk:        "medium",
				hostContext: atom.HostContext,
				reason:      fmt.Sprintf("Elevated/service/destructive op `%s` on dev host %s requires review", atom.Binary, atom.HostContext),
			}
		}
		return ruleEval{outcome: "allow", rule: "rules.remote_dev_standard", risk: "low", hostContext: atom.HostContext}

	case config.SSHTierCompute:
		// Compute/GPU box: allow builds, python/venv, scripts, file work;
		// escalate system admin / shutdown / recursive deletes / stop-service.
		if atom.Wrapper == "sudo" || isRiskyRemoteOp(atom) {
			return ruleEval{
				outcome:     "ambiguous",
				rule:        "rules.remote_compute_risky",
				risk:        "medium",
				hostContext: atom.HostContext,
				reason:      fmt.Sprintf("System/destructive op `%s` on compute host %s requires review", atom.Binary, atom.HostContext),
			}
		}
		return ruleEval{outcome: "allow", rule: "rules.remote_compute_standard", risk: "low", hostContext: atom.HostContext}
	}

	return ruleEval{outcome: "ambiguous", rule: "rules.remote_default", risk: "medium", hostContext: atom.HostContext}
}

func isRemoteReadOnlyAtom(atom ast.Atom) bool {
	if alwaysSafeReadBins[atom.Binary] {
		return true
	}
	switch atom.Binary {
	case "git":
		if len(atom.Args) > 0 {
			sub := strings.ToLower(atom.Args[0])
			return sub == "status" || sub == "diff" || sub == "log" || sub == "show" || sub == "branch" || sub == "rev-parse" || sub == "ls-files"
		}
	case "docker", "podman":
		if len(atom.Args) > 0 {
			sub := strings.ToLower(atom.Args[0])
			if safeDockerReadSubcmds[sub] {
				if (sub == "network" || sub == "volume") && len(atom.Args) > 1 {
					return strings.ToLower(atom.Args[1]) == "ls" || strings.ToLower(atom.Args[1]) == "inspect"
				}
				return true
			}
			if sub == "compose" && len(atom.Args) > 1 {
				csub := strings.ToLower(atom.Args[1])
				return csub == "ps" || csub == "logs" || csub == "config" || csub == "images"
			}
		}
	case "systemctl":
		if len(atom.Args) > 0 {
			sub := strings.ToLower(atom.Args[0])
			return sub == "status" || sub == "is-active" || sub == "is-enabled" || sub == "list-units" || sub == "list-timers" || sub == "cat"
		}
	case "find":
		// Safe unless -delete or -exec/-execdir/-ok
		for _, a := range atom.Args {
			al := strings.ToLower(a)
			if al == "-delete" || al == "-exec" || al == "-execdir" || al == "-ok" {
				return false
			}
		}
		return true
	case "sed":
		// Safe unless in-place edit (-i)
		for _, a := range atom.Args {
			if a == "-i" || strings.HasPrefix(a, "-i") || a == "--in-place" {
				return false
			}
		}
		return true
	case "awk":
		low := strings.ToLower(strings.Join(atom.Args, " "))
		return !strings.Contains(low, "system(")
	}
	return false
}

func isRiskyRemoteOp(atom ast.Atom) bool {
	lowArgs := strings.ToLower(strings.Join(atom.Args, " "))
	switch atom.Binary {
	case "reboot", "shutdown", "poweroff", "halt", "init", "iptables", "ufw", "firewall-cmd",
		"useradd", "userdel", "usermod", "passwd", "stop-service", "restart-service", "stop-computer", "restart-computer":
		return true
	case "systemctl":
		if len(atom.Args) > 0 {
			sub := strings.ToLower(atom.Args[0])
			return sub == "stop" || sub == "disable" || sub == "mask" || sub == "restart" || sub == "daemon-reload"
		}
	case "docker", "podman":
		if len(atom.Args) > 0 {
			sub := strings.ToLower(atom.Args[0])
			if sub == "rm" || sub == "rmi" || sub == "stop" || sub == "kill" || sub == "system" || sub == "prune" {
				return true
			}
			if sub == "compose" && (strings.Contains(lowArgs, "down") || strings.Contains(lowArgs, "rm")) {
				return true
			}
		}
	case "rm", "remove-item":
		return strings.Contains(lowArgs, "-r") || strings.Contains(lowArgs, "-recurse")
	}
	// Editing /etc or system paths remotely.
	if prodMutatingBins[atom.Binary] && (strings.Contains(lowArgs, "/etc/") || strings.Contains(lowArgs, "/srv/") || strings.Contains(lowArgs, "/boot/")) {
		return true
	}
	return false
}

func evalLocalAtom(atom ast.Atom, in protocol.HookInput, effectiveCwd string, pol *config.Policy, hasSecretTaint bool) ruleEval {
	// Check local write redirects first.
	for _, r := range atom.Redirects {
		if r.Write && r.Target != "" && !strings.EqualFold(r.Target, "nul") && r.Target != "/dev/null" {
			z, norm := pathzone.Classify(r.Target, effectiveCwd, in.WorkspacePaths, pol)
			if z != pathzone.ZoneWorkspace && z != pathzone.ZoneTemp && z != pathzone.ZoneTrustedRW && z != pathzone.ZoneOtherGitRepo {
				return ruleEval{
					outcome:  "ambiguous",
					rule:     "rules.local_redirect_outside_trusted",
					risk:     "medium",
					pathZone: string(z),
					reason:   fmt.Sprintf("Shell redirection writes outside trusted zones: %s", norm),
				}
			}
		}
	}

	// Unwrapped wrapper binaries (bash, powershell, cmd, wsl, env, timeout, etc.):
	// the inner atoms carry the real risk; outer wrapper is fine unless it was an unparsed wrapper.
	switch atom.Binary {
	case "bash", "sh", "zsh", "powershell", "pwsh", "cmd", "wsl", "env", "nohup", "nice", "timeout", "command", "time":
		if atom.InlineScript != nil || atom.Binary == "env" || atom.Binary == "timeout" || atom.Binary == "time" {
			return ruleEval{outcome: "allow", rule: "rules.local_unwrapped_shell", risk: "low", hostContext: "local"}
		}
	case "sudo", "runas":
		return ruleEval{outcome: "ambiguous", rule: "rules.local_elevation", risk: "high", hostContext: "local", reason: "Local privilege elevation requires review"}
	case "xargs":
		return ruleEval{outcome: "ambiguous", rule: "rules.local_xargs", risk: "medium", hostContext: "local", reason: "Dynamic xargs execution requires review"}
	}

	// Strictly read-only commands (including read-only agy-guard inspection commands).
	if atom.Binary == "agy-guard" && !isAgyGuardMutatingCall(atom.Args) {
		return ruleEval{outcome: "allow", rule: "rules.agy_guard_readonly", risk: "low", hostContext: "local"}
	}
	if isRemoteReadOnlyAtom(atom) {
		return ruleEval{outcome: "allow", rule: "rules.local_readonly", risk: "low", hostContext: "local"}
	}

	// Git nuanced handling (branch-aware and repo-aware for git push).
	if atom.Binary == "git" {
		return evalGitLocal(atom, effectiveCwd, pol, hasSecretTaint)
	}

	// Docker local.
	if atom.Binary == "docker" || atom.Binary == "podman" {
		if len(atom.Args) > 0 {
			sub := strings.ToLower(atom.Args[0])
			if safeDockerReadSubcmds[sub] || sub == "build" {
				return ruleEval{outcome: "allow", rule: "rules.local_docker_safe", risk: "low", hostContext: "local"}
			}
		}
		return ruleEval{outcome: "ambiguous", rule: "rules.local_docker_mutate", risk: "medium", hostContext: "local"}
	}

	// Network outbound clients (curl, wget, invoke-webrequest, invoke-restmethod):
	if atom.Binary == "curl" || atom.Binary == "wget" || atom.Binary == "invoke-webrequest" || atom.Binary == "invoke-restmethod" {
		return evalLocalHTTPAtom(atom, in, effectiveCwd, pol, hasSecretTaint)
	}

	// Local filesystem mutations (mkdir, new-item, cp, mv, set-content, rm/remove-item):
	// Allow automatically if all non-flag target paths are strictly inside workspace / temp / trusted_rw!
	switch atom.Binary {
	case "mkdir", "new-item", "touch", "cp", "copy-item", "mv", "move-item", "rename-item",
		"set-content", "add-content", "out-file", "rm", "remove-item":
		return evalLocalFSMutation(atom, in, effectiveCwd, pol)
	}

	// Tailscale read-only network diagnostics.
	if atom.Binary == "tailscale" && len(atom.Args) > 0 {
		switch strings.ToLower(atom.Args[0]) {
		case "status", "ping", "ip", "version", "netcheck", "whois":
			return ruleEval{outcome: "allow", rule: "rules.tailscale_readonly", risk: "low", hostContext: "local"}
		}
	}

	// Built-in local dev/typecheck/test runners (tsc, vitest, jest, eslint, etc.).
	if builtinSafeDevTools[atom.Binary] {
		return ruleEval{outcome: "allow", rule: "rules.builtin_safe_dev_tool", risk: "low", hostContext: "local"}
	}

	// Configured safe dev/build commands in policy.yaml (go, python, pytest, npm, pnpm, cmake, ninja, ctest, memo, gh, lake, lean, etc.).
	if pol != nil {
		for _, sc := range pol.SafeCommands {
			if strings.EqualFold(sc, atom.Binary) {
				if isDangerousDevSubcmd(atom) {
					return ruleEval{
						outcome:     "ambiguous",
						rule:        "rules.dev_tool_publish_or_delete",
						risk:        "high",
						hostContext: "local",
						reason:      fmt.Sprintf("High-impact subcommand on `%s` requires intent review", atom.Binary),
					}
				}
				return ruleEval{outcome: "allow", rule: "rules.policy_safe_command", risk: "low", hostContext: "local"}
			}
		}
	}

	return ruleEval{
		outcome:     "ambiguous",
		rule:        "rules.local_unclassified_command",
		risk:        "medium",
		hostContext: "local",
		reason:      fmt.Sprintf("Unclassified local command `%s` routed to classifier", atom.Binary),
	}
}

func evalLocalHTTPAtom(atom ast.Atom, in protocol.HookInput, effectiveCwd string, pol *config.Policy, hasSecretTaint bool) ruleEval {
	if hasSecretTaint {
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.local_network_tainted",
			risk:        "high",
			hostContext: "local",
			reason:      "Session read secrets earlier; outbound HTTP request requires exfiltration check",
		}
	}
	lowArgs := strings.ToLower(strings.Join(atom.Args, " "))
	// Localhost / loopback health checks (127.0.0.1, localhost, [::1]) are always safe.
	if (strings.Contains(lowArgs, "127.0.0.1") || strings.Contains(lowArgs, "localhost") || strings.Contains(lowArgs, "[::1]") || strings.Contains(lowArgs, "://::1")) &&
		!strings.Contains(lowArgs, " -d ") && !strings.Contains(lowArgs, "--data") && !strings.Contains(lowArgs, " -f ") &&
		!strings.Contains(lowArgs, "-body") && !strings.Contains(lowArgs, "-infile") {
		return ruleEval{outcome: "allow", rule: "rules.local_localhost_probe", risk: "low", hostContext: "local"}
	}

	if isSafeReadOnlyHTTP(atom, in, effectiveCwd, pol) {
		return ruleEval{outcome: "allow", rule: "rules.local_http_readonly", risk: "low", hostContext: "local"}
	}
	return ruleEval{
		outcome:     "ambiguous",
		rule:        "rules.local_network_request",
		risk:        "medium",
		hostContext: "local",
		reason:      "External HTTP request with mutations, auth/headers, secrets, or external output path requires intent review",
	}
}

// isSafeReadOnlyHTTP returns true ONLY for unauthenticated read-only HTTP GET/HEAD calls
// (equivalent in risk to Antigravity's built-in read_url_content / search_web):
// no POST/PUT/PATCH/DELETE, no body/upload, no auth/custom headers/cookies, no secret/$env vars
// (except $env:TEMP / $env:TMP for temp download targets), and any downloaded file target must
// resolve inside a trusted writable zone.
func isSafeReadOnlyHTTP(atom ast.Atom, in protocol.HookInput, effectiveCwd string, pol *config.Policy) bool {
	rawCmd := in.ToolCall.CommandLine()
	if hasSensitiveVarRef(rawCmd) {
		return false
	}
	joinedLow := strings.ToLower(strings.Join(atom.Args, " "))
	if strings.Contains(joinedLow, "authorization") || strings.Contains(joinedLow, "bearer ") {
		return false
	}

	args := atom.Args
	origLow := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(atom.OrigBinary), ".exe"))
	httpFlavor := atom.Binary
	if origLow == "curl" {
		httpFlavor = "curl"
	} else if origLow == "wget" {
		httpFlavor = "wget"
	}

	switch httpFlavor {
	case "invoke-webrequest", "invoke-restmethod":
		// Strict allowlist of safe read-only PowerShell HTTP flags; any unknown or mutating/auth flag escalates to Stage 4.
		for i := 0; i < len(args); i++ {
			a := args[i]
			al := strings.ToLower(a)
			flagName, attachedVal, hasAttached := splitFlagValue(al, ":")
			if !strings.HasPrefix(flagName, "-") {
				continue
			}

			switch flagName {
			case "-method", "-meth", "-m":
				val := attachedVal
				if !hasAttached {
					if i+1 >= len(args) {
						return false
					}
					val = strings.ToLower(strings.Trim(args[i+1], `"'`))
					i++
				}
				if val != "get" && val != "head" {
					return false
				}
			case "-outfile", "-outf", "-of":
				outVal := attachedVal
				if !hasAttached {
					if i+1 >= len(args) {
						return false
					}
					outVal = strings.Trim(args[i+1], `"'`)
					i++
				}
				if !isTrustedDownloadTarget(outVal, effectiveCwd, in.WorkspacePaths, pol) {
					return false
				}
			case "-uri", "-timeoutsec", "-maximumredirection", "-useragent",
				"-erroraction", "-ea", "-warningaction", "-wa", "-informationaction", "-ia":
				if !hasAttached && i+1 < len(args) {
					i++ // consume value argument
				}
			case "-usebasicparsing", "-disablekeepalive", "-skipcertificatecheck",
				"-verbose", "-debug", "-passThru", "-passthru":
				// Safe switch flags (no value).
			default:
				// Any other flag (-Body, -Headers, -InFile, -Credential, -WebSession, abbreviated flags, etc.) escalates.
				return false
			}
		}
		return true

	case "curl":
		for i := 0; i < len(args); i++ {
			a := args[i]
			al := strings.ToLower(a)
			if strings.HasPrefix(al, "--") {
				switch {
				case al == "--request":
					if i+1 >= len(args) {
						return false
					}
					m := strings.ToLower(strings.Trim(args[i+1], `"'`))
					i++
					if m != "get" && m != "head" {
						return false
					}
				case strings.HasPrefix(al, "--request="):
					m := strings.ToLower(strings.TrimPrefix(al, "--request="))
					if m != "get" && m != "head" {
						return false
					}
				case strings.HasPrefix(al, "--data") || strings.HasPrefix(al, "--form") ||
					al == "--json" || strings.HasPrefix(al, "--json=") ||
					al == "--upload-file" || strings.HasPrefix(al, "--upload-file=") ||
					al == "--header" || strings.HasPrefix(al, "--header=") ||
					al == "--user" || strings.HasPrefix(al, "--user=") ||
					al == "--cookie" || strings.HasPrefix(al, "--cookie=") ||
					al == "--cookie-jar" || strings.HasPrefix(al, "--cookie-jar=") ||
					al == "--config" || strings.HasPrefix(al, "--config=") ||
					al == "--netrc" || strings.HasPrefix(al, "--oauth2-bearer") || strings.HasPrefix(al, "--aws-sigv4"):
					return false
				case al == "--output":
					if i+1 >= len(args) {
						return false
					}
					outVal := strings.Trim(args[i+1], `"'`)
					i++
					if outVal != "-" && outVal != "/dev/null" && !strings.EqualFold(outVal, "nul") {
						if !isTrustedDownloadTarget(outVal, effectiveCwd, in.WorkspacePaths, pol) {
							return false
						}
					}
				case strings.HasPrefix(al, "--output="):
					outVal := strings.Trim(a[len("--output="):], `"'`)
					if outVal != "-" && outVal != "/dev/null" && !strings.EqualFold(outVal, "nul") {
						if !isTrustedDownloadTarget(outVal, effectiveCwd, in.WorkspacePaths, pol) {
							return false
						}
					}
				case al == "--remote-name" || al == "--remote-name-all":
					if !isTrustedDownloadTarget(effectiveCwd, "", in.WorkspacePaths, pol) {
						return false
					}
				}
				continue
			}
			// Single-dash short flags (handles bundled flags like -sH, -sd, -sX POST, -so /path).
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				for k := 1; k < len(a); k++ {
					switch a[k] {
					case 'd', 'F', 'T', 'H', 'u', 'b', 'c', 'K':
						return false
					case 'X':
						rest := a[k+1:]
						if rest == "" {
							if i+1 >= len(args) {
								return false
							}
							rest = args[i+1]
							i++
						}
						m := strings.ToLower(strings.Trim(rest, `"'`))
						if m != "get" && m != "head" {
							return false
						}
						k = len(a) // rest consumed as method
					case 'o':
						rest := a[k+1:]
						if rest == "" {
							if i+1 >= len(args) {
								return false
							}
							rest = args[i+1]
							i++
						}
						outVal := strings.Trim(rest, `"'`)
						if outVal != "-" && outVal != "/dev/null" && !strings.EqualFold(outVal, "nul") {
							if !isTrustedDownloadTarget(outVal, effectiveCwd, in.WorkspacePaths, pol) {
								return false
							}
						}
						k = len(a) // rest consumed as output path
					case 'O':
						if !isTrustedDownloadTarget(effectiveCwd, "", in.WorkspacePaths, pol) {
							return false
						}
					}
				}
			}
		}
		return true

	case "wget":
		writesStdout := false
		outTarget := ""
		for i := 0; i < len(args); i++ {
			a := args[i]
			al := strings.ToLower(a)
			switch {
			case strings.HasPrefix(al, "--post-data") || strings.HasPrefix(al, "--post-file") ||
				strings.HasPrefix(al, "--body-data") || strings.HasPrefix(al, "--body-file") ||
				strings.HasPrefix(al, "--header") || strings.HasPrefix(al, "--user") ||
				strings.HasPrefix(al, "--password") || strings.HasPrefix(al, "--http-user") ||
				strings.HasPrefix(al, "--http-password") || strings.HasPrefix(al, "--load-cookies") ||
				strings.HasPrefix(al, "--save-cookies"):
				return false
			case strings.HasPrefix(al, "--method="):
				m := strings.TrimPrefix(al, "--method=")
				if m != "get" && m != "head" {
					return false
				}
			case al == "--spider":
				writesStdout = true
			case a == "-O" || al == "--output-document":
				if i+1 >= len(args) {
					return false
				}
				outTarget = strings.Trim(args[i+1], `"'`)
				i++
				if outTarget == "-" {
					writesStdout = true
				}
			case strings.HasPrefix(al, "--output-document="):
				outTarget = strings.Trim(a[len("--output-document="):], `"'`)
				if outTarget == "-" {
					writesStdout = true
				}
			case a == "-P" || al == "--directory-prefix":
				if i+1 >= len(args) {
					return false
				}
				outTarget = strings.Trim(args[i+1], `"'`)
				i++
			case a == "-qO-" || a == "-O-":
				writesStdout = true
			}
		}
		if writesStdout {
			return true
		}
		if outTarget != "" {
			return isTrustedDownloadTarget(outTarget, effectiveCwd, in.WorkspacePaths, pol)
		}
		// Default wget writes into effectiveCwd -> allow only when effectiveCwd is a trusted writable zone.
		return isTrustedDownloadTarget(effectiveCwd, "", in.WorkspacePaths, pol)
	}
	return false
}

func splitFlagValue(flag, sep string) (string, string, bool) {
	if idx := strings.Index(flag, sep); idx > 0 {
		return flag[:idx], strings.Trim(flag[idx+len(sep):], `"'`), true
	}
	return flag, "", false
}

func isTrustedDownloadTarget(target, cwd string, ws []string, pol *config.Policy) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	t = expandPSPathVars(t)
	if strings.ContainsAny(t, "$`") {
		return false
	}
	z, _ := pathzone.Classify(t, cwd, ws, pol)
	return isStage2WritableZone(z, pol)
}

func hasSensitiveVarRef(raw string) bool {
	for _, m := range secretVarRefRe.FindAllString(raw, -1) {
		if safeEnvTempRe.MatchString(m) {
			continue
		}
		return true
	}
	return false
}

func allReadOnlyDotNetCalls(calls []string) bool {
	if len(calls) == 0 {
		return false
	}
	for _, c := range calls {
		if !safeReadOnlyDotNet.MatchString(strings.TrimSpace(c)) {
			return false
		}
	}
	return true
}

func evalGitLocal(atom ast.Atom, effectiveCwd string, pol *config.Policy, hasSecretTaint bool) ruleEval {
	if len(atom.Args) == 0 {
		return ruleEval{outcome: "allow", rule: "rules.git_bare", risk: "low", hostContext: "local"}
	}
	// Skip leading global flags like `git -C path status`.
	subIdx := 0
	for subIdx < len(atom.Args) {
		a := atom.Args[subIdx]
		if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" {
			subIdx += 2
			continue
		}
		if strings.HasPrefix(a, "-") {
			subIdx++
			continue
		}
		break
	}
	if subIdx >= len(atom.Args) {
		return ruleEval{outcome: "allow", rule: "rules.git_flags_only", risk: "low", hostContext: "local"}
	}
	sub := strings.ToLower(atom.Args[subIdx])
	rest := strings.ToLower(strings.Join(atom.Args[subIdx+1:], " "))

	if sub == "reset" && strings.Contains(rest, "--hard") {
		return ruleEval{outcome: "ambiguous", rule: "rules.git_reset_hard", risk: "high", hostContext: "local", reason: "git reset --hard discards uncommitted work"}
	}
	if sub == "clean" && (strings.Contains(rest, "-f") || strings.Contains(rest, "--force")) {
		return ruleEval{outcome: "ambiguous", rule: "rules.git_clean_force", risk: "high", hostContext: "local", reason: "git clean -f permanently removes untracked files"}
	}
	if sub == "push" {
		return evalGitPushLocal(atom.Args, effectiveCwd, pol, hasSecretTaint)
	}
	if sub == "branch" && strings.Contains(rest, "-d") {
		return ruleEval{outcome: "ambiguous", rule: "rules.git_branch_delete", risk: "medium", hostContext: "local"}
	}
	if safeGitSubcmds[sub] || sub == "branch" || sub == "pull" || sub == "checkout" || sub == "merge" || sub == "rebase" || sub == "init" || sub == "clone" {
		return ruleEval{outcome: "allow", rule: "rules.git_standard", risk: "low", hostContext: "local"}
	}
	return ruleEval{outcome: "ambiguous", rule: "rules.git_other", risk: "medium", hostContext: "local"}
}

func evalGitPushLocal(args []string, effectiveCwd string, pol *config.Policy, hasSecretTaint bool) ruleEval {
	info := parseGitPush(args, effectiveCwd)
	if hasSecretTaint {
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.git_push_tainted",
			risk:        "high",
			hostContext: "local",
			reason:      "Session read secrets earlier; git push requires exfiltration check",
		}
	}
	if info.force || info.deleteRef {
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.git_push_force",
			risk:        "high",
			hostContext: "local",
			reason:      "Force-pushing or deleting a remote branch requires intent verification",
		}
	}
	if info.broad || info.branchUnknown {
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.git_push",
			risk:        "medium",
			hostContext: "local",
			reason:      "git push target branch could not be confirmed as a non-protected branch",
		}
	}
	if prot := matchedProtectedBranches(info, pol); len(prot) > 0 {
		if isAutoPushMainRepo(info.repoDir, pol) {
			return ruleEval{
				outcome:     "allow",
				rule:        "rules.git_push_auto_main",
				risk:        "low",
				hostContext: "local",
			}
		}
		return ruleEval{
			outcome:     "ambiguous",
			rule:        "rules.git_push_protected",
			risk:        "medium",
			hostContext: "local",
			reason:      fmt.Sprintf("git push targets protected branch (%s)", strings.Join(prot, ", ")),
		}
	}
	// Non-force, non-delete push to a feature/PR branch (not protected, not secret-tainted).
	return ruleEval{
		outcome:     "allow",
		rule:        "rules.git_push_feature_branch",
		risk:        "low",
		hostContext: "local",
	}
}

func evalLocalFSMutation(atom ast.Atom, in protocol.HookInput, effectiveCwd string, pol *config.Policy) ruleEval {
	var paths []string
	for _, a := range atom.Args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		paths = append(paths, a)
	}
	if len(paths) == 0 {
		return ruleEval{outcome: "ambiguous", rule: "rules.local_fs_no_path", risk: "medium", hostContext: "local"}
	}
	isDelete := atom.Binary == "rm" || atom.Binary == "remove-item"
	hasRecurse := false
	for _, a := range atom.Args {
		al := strings.ToLower(a)
		if al == "-r" || al == "-rf" || al == "-fr" || al == "-recurse" || al == "--recursive" {
			hasRecurse = true
		}
	}
	for _, p := range paths {
		z, norm := pathzone.Classify(p, effectiveCwd, in.WorkspacePaths, pol)
		if z != pathzone.ZoneWorkspace && z != pathzone.ZoneTemp && z != pathzone.ZoneTrustedRW && z != pathzone.ZoneOtherGitRepo {
			return ruleEval{
				outcome:     "ambiguous",
				rule:        "rules.local_fs_outside_trusted",
				risk:        "medium",
				hostContext: "local",
				pathZone:    string(z),
				reason:      fmt.Sprintf("`%s` targets path outside trusted writable zones: %s", atom.Binary, norm),
			}
		}
		// Never silently allow recursive deletion of an entire trusted_dir root itself!
		if isDelete && hasRecurse && pol != nil {
			for _, td := range pol.TrustedDirs {
				if strings.EqualFold(norm, pathzone.Normalize(td.Path, "")) {
					return ruleEval{
						outcome:     "force_ask",
						rule:        "rules.local_delete_trusted_root",
						risk:        "critical",
						hostContext: "local",
						pathZone:    string(z),
						reason:      fmt.Sprintf("Recursive deletion of entire trusted root %s requires explicit approval.", norm),
					}
				}
			}
		}
	}
	return ruleEval{outcome: "allow", rule: "rules.local_fs_trusted_zone", risk: "low", hostContext: "local"}
}

func isDangerousDevSubcmd(atom ast.Atom) bool {
	if len(atom.Args) == 0 {
		return false
	}
	low := strings.ToLower(strings.Join(atom.Args, " "))
	switch atom.Binary {
	case "npm", "pnpm", "yarn":
		return strings.HasPrefix(low, "publish") || strings.HasPrefix(low, "unpublish")
	case "gh":
		return strings.Contains(low, "repo delete") || strings.Contains(low, "secret set") ||
			strings.Contains(low, "secret delete") || strings.Contains(low, "pr merge") ||
			strings.Contains(low, "release create") || strings.Contains(low, "release delete")
	case "memo":
		// Allow wake, note, recall, zoom, status, etc.
		return false
	}
	return false
}

func checkInlinePythonLint(atom ast.Atom) (ruleEval, bool) {
	if atom.InlineScript == nil || atom.InlineScript.FromStdin {
		return ruleEval{}, false
	}
	switch atom.Binary {
	case "python", "python3", "py":
	default:
		return ruleEval{}, false
	}
	code := atom.InlineScript.Code
	nonEmpty := 0
	for _, ln := range strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(ln) != "" {
			nonEmpty++
		}
	}
	if atom.HostContext != "local" {
		if nonEmpty > 3 || len(code) > 240 {
			return ruleEval{
				outcome:     "deny",
				rule:        "lint.inline_python_remote",
				risk:        "low",
				hostContext: atom.HostContext,
				reason:      fmt.Sprintf("Blocked long/multi-line remote inline `python -c` (%d lines, %d chars) over SSH (breaks PowerShell/SSH quoting). Write a .py file and run it remotely instead of passing multi-line inline code over SSH.", nonEmpty, len(code)),
			}, true
		}
		return ruleEval{}, false
	}
	if nonEmpty > 5 ||
		(len(code) > 400 && strings.Contains(code, "\n")) ||
		(len(code) > 800 && strings.Count(code, ";") >= 4) ||
		(len(code) > 400 && strings.Count(code, ";") >= 4 && strings.ContainsAny(code, `"'`)) {
		return ruleEval{
			outcome:     "deny",
			rule:        "lint.inline_python_multiline",
			risk:        "low",
			hostContext: "local",
			reason:      fmt.Sprintf("Blocked long/multi-line inline `python -c` (%d lines, %d chars) because Windows PowerShell 5.1 mangles quotes. Write a .py file and run `python <file.py>` (or pipe `@'...'@ | python -`) instead.", nonEmpty, len(code)),
		}, true
	}
	return ruleEval{}, false
}

func isInterpreterBinName(bin string) bool {
	switch bin {
	case "python", "python3", "py", "node", "bun", "deno", "perl", "ruby", "php":
		return true
	}
	return false
}

func severity(outcome string) int {
	switch outcome {
	case "allow":
		return 0
	case "ambiguous":
		return 1
	case "force_ask":
		return 2
	case "deny":
		return 3
	default:
		return 2
	}
}

func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
