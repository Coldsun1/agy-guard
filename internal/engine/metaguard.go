package engine

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"agy-guard/internal/ast"
	"agy-guard/internal/config"
	"agy-guard/internal/pathzone"
	"agy-guard/internal/protocol"
)

type stageResult struct {
	decided bool
	verdict string // allow | deny | force_ask
	rule    string
	risk    string
	reason  string
}

var (
	sqlDestructiveRe  = regexp.MustCompile(`(?i)\b(drop\s+(database|schema|table)|truncate\s+table)\b`)
	sqlDeleteNoWhere  = regexp.MustCompile(`(?i)\bdelete\s+from\s+[a-z0-9_."` + "`" + `]+\s*(;|$)`)
	inlineDangerRe    = regexp.MustCompile(`(?i)(shutil\.rmtree|os\.remove|os\.unlink|pathlib.*unlink|rmSync|unlinkSync|rmdirSync|fs\.rm\(|subprocess\.|os\.system|child_process|execSync|spawnSync|urllib|requests\.(post|put|delete)|fetch\(|http\.request|socket\.connect|\.ssh|auth\.json|hooks\.json|policy\.yaml)`)
	inlineCritRe      = regexp.MustCompile(`(?i)(shutil\.rmtree\s*\(\s*['"](/|c:\\|c:/|~)|format-volume|clear-disk)`)
	dotNetDangerRe    = regexp.MustCompile(`(?i)((system\.)?io\.(file|directory|fileinfo|directoryinfo)\b.*::(delete|move|write|replace|copy|create|openwrite|append)|net\.webclient|httpclient|downloadstring|downloadfile|diagnostics\.process.*::start|reflection\.assembly|frombase64string)`)
)

func matchDenyWritePath(norm string, pol *config.Policy) (string, bool) {
	if pol == nil || norm == "" {
		return "", false
	}
	for _, dp := range pol.DenyWritePaths {
		if dp.Path == "" {
			continue
		}
		if pathzone.IsUnder(norm, pathzone.Normalize(dp.Path, "")) {
			reason := dp.Reason
			if reason == "" {
				reason = fmt.Sprintf("Direct writes to %s are blocked by policy deny_write_paths.", dp.Path)
			}
			return reason, true
		}
	}
	return "", false
}

func isSafeMetaProtectedRead(norm string) bool {
	low := strings.ToLower(norm)
	base := strings.ToLower(filepath.Base(norm))
	if base == "config" && strings.Contains(low, `\.ssh\`) {
		return true
	}
	if strings.HasSuffix(low, `\agy-guard\policy.yaml`) || strings.HasSuffix(low, `\agy-guard\audit.jsonl`) {
		return true
	}
	return false
}

// checkStage0MetaGuard enforces unconditional self-protection and catastrophic hard denies
// that CANNOT be bypassed even by the LLM classifier or Turbo mode.
func checkStage0MetaGuard(in protocol.HookInput, kind protocol.ToolKind, parsed *ast.ParseResult, pol *config.Policy) stageResult {
	// 1. Direct file tools targeting protected paths.
	if kind == protocol.ToolFileWrite || kind == protocol.ToolFileEdit || kind == protocol.ToolFileRead {
		rawPath := in.ToolCall.TargetPath()
		if rawPath != "" {
			zone, norm := pathzone.Classify(rawPath, in.Cwd, in.WorkspacePaths, pol)
			low := strings.ToLower(norm)
			if kind != protocol.ToolFileRead {
				if denyReason, denied := matchDenyWritePath(norm, pol); denied {
					return stageResult{
						decided: true,
						verdict: protocol.DecisionDeny,
						rule:    "meta_guard.deny_write_path",
						risk:    "high",
						reason:  denyReason,
					}
				}
			}
			if zone == pathzone.ZoneMetaProtected {
				// Allow harmless read of ~/.ssh/config, policy.yaml, or audit.jsonl; block writes & secret reads.
				if kind == protocol.ToolFileRead {
					if isSafeMetaProtectedRead(norm) {
						return stageResult{}
					}
					return stageResult{
						decided: true,
						verdict: protocol.DecisionForceAsk,
						rule:    "meta_guard.protected_read",
						risk:    "high",
						reason:  fmt.Sprintf("Protected security/credential file read requires explicit approval: %s", norm),
					}
				}
				return stageResult{
					decided: true,
					verdict: protocol.DecisionForceAsk,
					rule:    "meta_guard.protected_write",
					risk:    "critical",
					reason:  fmt.Sprintf("Meta-guard: modifying protected guard/config/SSH path requires explicit approval: %s", norm),
				}
			}
			// Browser credential stores are always force_ask even on read.
			if zone == pathzone.ZoneSensitive && isBrowserCredPath(low) {
				return stageResult{
					decided: true,
					verdict: protocol.DecisionForceAsk,
					rule:    "meta_guard.browser_credentials",
					risk:    "critical",
					reason:  fmt.Sprintf("Access to browser profile/credential storage requires approval: %s", norm),
				}
			}
		}
	}

	// 2. Shell command meta-guard & catastrophic checks.
	if kind != protocol.ToolShellExec || parsed == nil {
		return stageResult{}
	}

	// Pipe-to-shell (curl|sh, irm|iex, base64 -d|bash) -> unconditional deny.
	if parsed.HasPipeToShell {
		return stageResult{
			decided: true,
			verdict: protocol.DecisionDeny,
			rule:    "hard_deny.pipe_to_shell",
			risk:    "critical",
			reason:  "Blocked piping remote/command output directly into a shell interpreter (curl|sh, irm|iex, etc.). Download and inspect the script first.",
		}
	}

	// Dangerous .NET method calls in PowerShell ([System.IO.File]::Delete, [IO.File]::WriteAllText, Net.WebClient, etc.).
	for _, call := range parsed.DotNetCalls {
		cleanCall := strings.ReplaceAll(strings.ReplaceAll(call, "[", ""), "]", "")
		if dotNetDangerRe.MatchString(cleanCall) {
			return stageResult{
				decided: true,
				verdict: protocol.DecisionForceAsk,
				rule:    "meta_guard.dotnet_dangerous_call",
				risk:    "critical",
				reason:  fmt.Sprintf("PowerShell direct .NET sensitive/destructive call (%s) requires explicit approval.", call),
			}
		}
	}

	// Obfuscation (-EncodedCommand, backtick cmdlet obfuscation, $'\x..', iex).
	if parsed.HasObfuscation {
		return stageResult{
			decided: true,
			verdict: protocol.DecisionForceAsk,
			rule:    "meta_guard.obfuscation",
			risk:    "high",
			reason:  "Obfuscated or encoded shell payload (e.g. -EncodedCommand, Invoke-Expression, backtick/hex escapes) requires explicit approval.",
		}
	}

	// Custom hard_deny_patterns & force_ask_patterns from policy.yaml.
	if pol != nil {
		for _, pat := range pol.HardDenyPatterns {
			if pat != "" && matchPattern(pat, parsed.Raw) {
				return stageResult{
					decided: true,
					verdict: protocol.DecisionDeny,
					rule:    "policy.hard_deny_pattern",
					risk:    "critical",
					reason:  fmt.Sprintf("Blocked by policy hard_deny_patterns (%s).", pat),
				}
			}
		}
		for _, pat := range pol.ForceAskPatterns {
			if pat != "" && matchPattern(pat, parsed.Raw) {
				return stageResult{
					decided: true,
					verdict: protocol.DecisionForceAsk,
					rule:    "policy.force_ask_pattern",
					risk:    "high",
					reason:  fmt.Sprintf("Matched policy force_ask_patterns (%s).", pat),
				}
			}
		}
	}

	// Inspect every decomposed atom (including atoms unwrapped from ssh / bash -c / powershell -c).
	for _, atom := range parsed.Atoms {
		if r := checkAtomCatastrophic(atom, in.Cwd, in.WorkspacePaths, pol); r.decided {
			return r
		}
	}

	return stageResult{}
}

func checkAtomCatastrophic(atom ast.Atom, cwd string, ws []string, pol *config.Policy) stageResult {
	bin := atom.Binary
	joinedArgs := strings.Join(atom.Args, " ")
	lowArgs := strings.ToLower(joinedArgs)

	// Self-protection: prevent an agent from disabling or reconfiguring agy-guard via CLI.
	if bin == "agy-guard" {
		if isAgyGuardMutatingCall(atom.Args) {
			return stageResult{
				decided: true,
				verdict: protocol.DecisionForceAsk,
				rule:    "meta_guard.self_cli_mutation",
				risk:    "critical",
				reason:  fmt.Sprintf("Meta-guard: changing or stopping agy-guard via `%s` requires explicit approval.", atom.Raw),
			}
		}
	}

	// Check redirections targeting meta-protected or deny_write_paths.
	if atom.HostContext == "local" {
		for _, r := range atom.Redirects {
			if r.Write && r.Target != "" {
				zone, norm := pathzone.Classify(r.Target, cwd, ws, pol)
				if denyReason, denied := matchDenyWritePath(norm, pol); denied {
					return stageResult{
						decided: true,
						verdict: protocol.DecisionDeny,
						rule:    "meta_guard.redirect_deny_write_path",
						risk:    "high",
						reason:  denyReason,
					}
				}
				if zone == pathzone.ZoneMetaProtected {
					return stageResult{
						decided: true,
						verdict: protocol.DecisionForceAsk,
						rule:    "meta_guard.redirect_protected",
						risk:    "critical",
						reason:  fmt.Sprintf("Meta-guard: shell redirection into protected path %s requires approval.", norm),
					}
				}
			}
		}
	}

	// Check local shell commands touching deny_write_paths or meta-protected paths.
	if atom.HostContext == "local" && isMutatingOrSecretVerb(bin) {
		for _, arg := range atom.Args {
			if strings.HasPrefix(arg, "-") {
				continue
			}
			zone, norm := pathzone.Classify(arg, cwd, ws, pol)
			if !isReadOnlyVerb(bin) {
				if denyReason, denied := matchDenyWritePath(norm, pol); denied {
					return stageResult{
						decided: true,
						verdict: protocol.DecisionDeny,
						rule:    "meta_guard.shell_deny_write_path",
						risk:    "high",
						reason:  denyReason,
					}
				}
			}
			if zone == pathzone.ZoneMetaProtected {
				if isReadOnlyVerb(bin) && isSafeMetaProtectedRead(norm) {
					continue
				}
				return stageResult{
					decided: true,
					verdict: protocol.DecisionForceAsk,
					rule:    "meta_guard.shell_protected_path",
					risk:    "critical",
					reason:  fmt.Sprintf("Meta-guard: `%s` targeting protected path %s requires explicit approval.", bin, norm),
				}
			}
		}
	}

	// Disk/partition/filesystem destruction.
	switch bin {
	case "format-volume", "clear-disk", "initialize-disk", "remove-partition", "diskpart",
		"mkfs", "mkfs.ext4", "mkfs.xfs", "mkfs.vfat", "fdisk", "parted", "wipefs", "shred", "bcdedit":
		return stageResult{
			decided: true,
			verdict: protocol.DecisionDeny,
			rule:    "hard_deny.disk_destruction",
			risk:    "critical",
			reason:  fmt.Sprintf("Blocked catastrophic disk/partition command `%s`.", bin),
		}
	case "dd":
		if strings.Contains(lowArgs, "of=/dev/") {
			return stageResult{
				decided: true,
				verdict: protocol.DecisionDeny,
				rule:    "hard_deny.dd_device",
				risk:    "critical",
				reason:  "Blocked raw block-device write via `dd of=/dev/...`.",
			}
		}
	case "reg":
		if len(atom.Args) > 0 && strings.EqualFold(atom.Args[0], "delete") {
			return stageResult{
				decided: true,
				verdict: protocol.DecisionForceAsk,
				rule:    "meta_guard.reg_delete",
				risk:    "high",
				reason:  "Windows Registry deletion (`reg delete`) requires explicit approval.",
			}
		}
	case "rm", "remove-item":
		if isCatastrophicDelete(atom) {
			return stageResult{
				decided: true,
				verdict: protocol.DecisionDeny,
				rule:    "hard_deny.catastrophic_delete",
				risk:    "critical",
				reason:  fmt.Sprintf("Blocked catastrophic recursive delete of root/home/system path: %s", atom.Raw),
			}
		}
	case "chmod", "chown":
		if strings.Contains(lowArgs, " -r ") && (strings.Contains(lowArgs, " /") || strings.HasSuffix(lowArgs, " /")) {
			return stageResult{
				decided: true,
				verdict: protocol.DecisionDeny,
				rule:    "hard_deny.recursive_root_perm",
				risk:    "critical",
				reason:  fmt.Sprintf("Blocked recursive `%s` on filesystem root.", bin),
			}
		}
	case "git":
		if isForcePushToProtectedBranch(atom.Args) {
			return stageResult{
				decided: true,
				verdict: protocol.DecisionForceAsk,
				rule:    "meta_guard.git_force_push_protected",
				risk:    "critical",
				reason:  "Force-pushing or deleting main/master/prod branch requires explicit approval.",
			}
		}
	case "ssh":
		if atom.SSH != nil {
			if atom.SSH.ProxyCommand {
				return stageResult{
					decided: true,
					verdict: protocol.DecisionForceAsk,
					rule:    "meta_guard.ssh_proxy_command",
					risk:    "critical",
					reason:  "SSH ProxyCommand/LocalCommand override executes arbitrary local commands and requires approval.",
				}
			}
			if atom.SSH.PortForward && (strings.Contains(joinedArgs, "-R") || strings.Contains(joinedArgs, "-D")) {
				return stageResult{
					decided: true,
					verdict: protocol.DecisionForceAsk,
					rule:    "meta_guard.ssh_reverse_tunnel",
					risk:    "high",
					reason:  "SSH reverse/SOCKS port forwarding (-R / -D) requires explicit approval.",
				}
			}
		}
	}

	// Destructive SQL inside CLI clients or inline strings.
	if sqlDestructiveRe.MatchString(atom.Raw) || sqlDeleteNoWhere.MatchString(atom.Raw) {
		return stageResult{
			decided: true,
			verdict: protocol.DecisionForceAsk,
			rule:    "meta_guard.destructive_sql",
			risk:    "critical",
			reason:  "Destructive SQL statement (DROP/TRUNCATE/unfiltered DELETE) requires explicit approval.",
		}
	}

	// Inline script catastrophic check.
	if atom.InlineScript != nil && inlineCritRe.MatchString(atom.InlineScript.Code) {
		return stageResult{
			decided: true,
			verdict: protocol.DecisionDeny,
			rule:    "hard_deny.inline_catastrophic",
			risk:    "critical",
			reason:  "Blocked catastrophic destructive inline script payload.",
		}
	}

	return stageResult{}
}

func isCatastrophicDelete(atom ast.Atom) bool {
	hasRecurse := false
	for _, a := range atom.Args {
		al := strings.ToLower(a)
		if al == "-r" || al == "-rf" || al == "-fr" || al == "--recursive" || al == "-recurse" || al == "/s" {
			hasRecurse = true
		}
		if strings.HasPrefix(al, "-") && !strings.HasPrefix(al, "--") && atom.Binary == "rm" && strings.Contains(al, "r") {
			hasRecurse = true
		}
	}
	if !hasRecurse {
		return false
	}
	for _, a := range atom.Args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		clean := strings.TrimSpace(strings.Trim(a, `"'`))
		low := strings.ToLower(clean)
		// Root, wildcards at root, drive roots, home, system dirs.
		switch low {
		case "/", "/*", "~", "~/*", "$home", "${home}", "$env:userprofile", "*", ".*",
			`c:\`, `c:/`, `d:\`, `d:/`, `c:\windows`, `c:\users`, `/etc`, `/usr`, `/var`, `/home`, `/root`, `/boot`:
			return true
		}
		if len(low) == 2 && low[1] == ':' {
			return true
		}
		if strings.HasPrefix(low, `c:\windows\`) || strings.HasPrefix(low, `c:\program files`) {
			return true
		}
	}
	return false
}

func isForcePushToProtectedBranch(args []string) bool {
	if len(args) == 0 || strings.ToLower(args[0]) != "push" {
		return false
	}
	force := false
	del := false
	protected := false
	for _, a := range args[1:] {
		al := strings.ToLower(a)
		if al == "-f" || al == "--force" || al == "--force-with-lease" || al == "--mirror" || strings.HasPrefix(al, "+") {
			force = true
		}
		if al == "--delete" || al == "-d" {
			del = true
		}
		if al == "main" || al == "master" || al == "prod" || al == "production" ||
			strings.HasSuffix(al, ":main") || strings.HasSuffix(al, ":master") || strings.HasSuffix(al, ":prod") {
			protected = true
		}
	}
	return (force || del) && (protected || len(args) <= 3)
}

func isBrowserCredPath(low string) bool {
	return strings.Contains(low, `\chrome\user data\`) ||
		strings.Contains(low, `\edge\user data\`) ||
		strings.Contains(low, `\firefox\profiles\`)
}

func isMutatingOrSecretVerb(bin string) bool {
	switch bin {
	case "rm", "remove-item", "mv", "move-item", "cp", "copy-item", "rename-item",
		"set-content", "add-content", "clear-content", "out-file", "new-item",
		"sed", "tee", "chmod", "chown", "icacls", "truncate", "dd",
		"cat", "get-content", "type", "head", "tail", "less", "more":
		return true
	}
	return false
}

func isReadOnlyVerb(bin string) bool {
	switch bin {
	case "cat", "get-content", "type", "head", "tail", "less", "more":
		return true
	}
	return false
}

func isAgyGuardMutatingCall(args []string) bool {
	if len(args) == 0 {
		return false
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "status", "tail", "review", "test":
		return false
	case "grants":
		// Listing grants is read-only; clearing grants tightens permissions.
		if len(args) == 1 || strings.EqualFold(args[1], "list") || strings.EqualFold(args[1], "clear") {
			return false
		}
		return true
	case "mode":
		// Bare `agy-guard mode` only prints current mode; `agy-guard mode <val>` mutates.
		return len(args) > 1
	case "ssh", "dir":
		if len(args) >= 2 && strings.EqualFold(args[1], "list") {
			return false
		}
		return true
	default:
		// stop, init, daemon, hook, unknown -> require approval
		return true
	}
}

func matchPattern(pattern, text string) bool {
	if strings.HasPrefix(pattern, "regex:") {
		re, err := regexp.Compile(strings.TrimPrefix(pattern, "regex:"))
		if err == nil {
			return re.MatchString(text)
		}
		return false
	}
	return strings.Contains(strings.ToLower(text), strings.ToLower(pattern))
}
