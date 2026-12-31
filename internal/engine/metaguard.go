package engine

import (
	"fmt"
	"os"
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
	// Stage 0 .NET hard-blocks: deletion, network downloaders, process launch, reflection assembly loading.
	dotNetDangerRe = regexp.MustCompile(`(?i)((system\.)?io\.(file|directory|fileinfo|directoryinfo)\b.*::delete\b|net\.webclient|httpclient|downloadstring|downloadfile|diagnostics\.process.*::start|reflection\.assembly)`)
	// Normal .NET file writes (commonly used in PowerShell 5.1 for UTF-8 no-BOM writes like [IO.File]::WriteAllText):
	// Stage 0 enforces protected_paths / deny_write_paths / system paths; trusted writable zones fast-allow in Stage 2;
	// external paths route to Stage 4 + dir_write session grants.
	dotNetFileWriteRe = regexp.MustCompile(`(?i)(system\.)?io\.(file|directory|fileinfo|directoryinfo)\b.*::(move|write|replace|copy|create|openwrite|append)`)
	psHereSingleRe    = regexp.MustCompile(`(?s)@'[ \t]*\r?\n.*?\r?\n'@`)
	psHereDoubleRe    = regexp.MustCompile(`(?s)@"[ \t]*\r?\n.*?\r?\n"@`)
	quotedLitRe       = regexp.MustCompile(`'([^'\r\n]+)'|"([^"\r\n]+)"`)
	unquotedWinPathRe = regexp.MustCompile(`(?i)(?:^|[\s(,=])([a-z]:[\\/][^\s"'` + "`" + `,;)\]}]+)`)
)

func stripPSHereStrings(raw string) string {
	s := psHereSingleRe.ReplaceAllString(raw, " '' ")
	s = psHereDoubleRe.ReplaceAllString(s, ` "" `)
	return s
}

func expandPSPathVars(p string) string {
	s := strings.TrimSpace(p)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		low := strings.ToLower(s)
		for _, pref := range []string{"$env:userprofile", "${env:userprofile}", "$env:home", "$home"} {
			if strings.HasPrefix(low, pref) {
				s = home + s[len(pref):]
				low = strings.ToLower(s)
			}
		}
	}
	if tmp := os.TempDir(); tmp != "" {
		low := strings.ToLower(s)
		for _, pref := range []string{"$env:temp", "$env:tmp", "${env:temp}", "${env:tmp}"} {
			if strings.HasPrefix(low, pref) {
				s = tmp + s[len(pref):]
				low = strings.ToLower(s)
			}
		}
	}
	return s
}

func looksLikeLocalPath(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
		return false
	}
	if strings.HasPrefix(s, "~") || strings.HasPrefix(s, `\\`) {
		return true
	}
	if len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	if strings.HasPrefix(s, "./") || strings.HasPrefix(s, `.\`) || strings.HasPrefix(s, "../") || strings.HasPrefix(s, `..\`) {
		return true
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "$env:userprofile") || strings.HasPrefix(low, "$env:temp") || strings.HasPrefix(low, "$env:tmp") || strings.HasPrefix(low, "$home") {
		return true
	}
	return false
}

// extractLocalPathLiterals extracts candidate local filesystem paths from PowerShell script code
// (ignoring multi-line here-string data bodies so remote paths embedded inside generated scripts/docs
// are not mistaken for local write targets).
func extractLocalPathLiterals(raw string) []string {
	code := stripPSHereStrings(raw)
	seen := map[string]bool{}
	var out []string
	add := func(cand string) {
		cand = strings.TrimSpace(cand)
		if !looksLikeLocalPath(cand) {
			return
		}
		expanded := expandPSPathVars(cand)
		// Skip paths that still contain unresolved PowerShell variables after known env expansion.
		if strings.Contains(expanded, "$") {
			return
		}
		key := strings.ToLower(expanded)
		if !seen[key] {
			seen[key] = true
			out = append(out, expanded)
		}
	}
	for _, m := range quotedLitRe.FindAllStringSubmatch(code, -1) {
		if m[1] != "" {
			add(m[1])
		} else if m[2] != "" {
			add(m[2])
		}
	}
	for _, m := range unquotedWinPathRe.FindAllStringSubmatch(code, -1) {
		if len(m) >= 2 {
			add(m[1])
		}
	}
	return out
}

func hasDangerousDotNetCall(calls []string) bool {
	for _, call := range calls {
		clean := strings.ReplaceAll(strings.ReplaceAll(call, "[", ""), "]", "")
		if dotNetDangerRe.MatchString(clean) {
			return true
		}
	}
	return false
}

func hasDotNetFileWriteCall(calls []string) bool {
	for _, call := range calls {
		clean := strings.ReplaceAll(strings.ReplaceAll(call, "[", ""), "]", "")
		if dotNetFileWriteRe.MatchString(clean) {
			return true
		}
	}
	return false
}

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

	// Dangerous .NET method calls in PowerShell (deletion, WebClient/HttpClient, Process::Start, Reflection.Assembly).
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

	// Normal .NET file writes (e.g. [IO.File]::WriteAllText for UTF-8 no-BOM):
	// Stage 0 still strictly blocks Base64-decoded binary file drops, deny_write_paths,
	// protected_paths, and OS system directories; safe zones fast-allow in Stage 2 and
	// external paths route to Stage 4 + dir_write grants.
	if hasDotNetFileWriteCall(parsed.DotNetCalls) {
		if strings.Contains(strings.ToLower(parsed.Raw), "frombase64string") {
			return stageResult{
				decided: true,
				verdict: protocol.DecisionForceAsk,
				rule:    "meta_guard.dotnet_base64_file_drop",
				risk:    "critical",
				reason:  "Writing a Base64-decoded payload to disk via .NET requires explicit approval.",
			}
		}
		for _, p := range extractLocalPathLiterals(parsed.Raw) {
			zone, norm := pathzone.Classify(p, in.Cwd, in.WorkspacePaths, pol)
			if denyReason, denied := matchDenyWritePath(norm, pol); denied {
				return stageResult{
					decided: true,
					verdict: protocol.DecisionDeny,
					rule:    "meta_guard.dotnet_deny_write_path",
					risk:    "high",
					reason:  denyReason,
				}
			}
			if zone == pathzone.ZoneMetaProtected {
				return stageResult{
					decided: true,
					verdict: protocol.DecisionForceAsk,
					rule:    "meta_guard.dotnet_protected_write",
					risk:    "critical",
					reason:  fmt.Sprintf("Meta-guard: .NET file write targeting protected path %s requires explicit approval.", norm),
				}
			}
			if zone == pathzone.ZoneSystem {
				return stageResult{
					decided: true,
					verdict: protocol.DecisionForceAsk,
					rule:    "meta_guard.dotnet_system_write",
					risk:    "critical",
					reason:  fmt.Sprintf("Meta-guard: .NET file write targeting OS system path %s requires explicit approval.", norm),
				}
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
	effectiveCwd := in.Cwd
	for _, atom := range parsed.Atoms {
		if r := checkAtomCatastrophic(atom, effectiveCwd, in.WorkspacePaths, pol); r.decided {
			return r
		}
		effectiveCwd = trackEffectiveCwd(atom, effectiveCwd)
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
		if isForcePushToProtectedBranch(atom.Args, cwd, pol) {
			return stageResult{
				decided: true,
				verdict: protocol.DecisionForceAsk,
				rule:    "meta_guard.git_force_push_protected",
				risk:    "critical",
				reason:  "Force-pushing or deleting a protected branch requires explicit approval.",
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

	// Destructive SQL inside CLI clients or inline strings (skip read-only code search commands like rg/grep/git grep).
	if !isSearchInspectAtom(atom) && (sqlDestructiveRe.MatchString(atom.Raw) || sqlDeleteNoWhere.MatchString(atom.Raw)) {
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

func isForcePushToProtectedBranch(args []string, cwd string, pol *config.Policy) bool {
	info := parseGitPush(args, cwd)
	if !info.isPush || (!info.force && !info.deleteRef) {
		return false
	}
	if len(matchedProtectedBranches(info, pol)) > 0 {
		return true
	}
	return info.broad || info.branchUnknown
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

func isSearchInspectAtom(atom ast.Atom) bool {
	switch atom.Binary {
	case "rg", "grep", "egrep", "fgrep", "select-string", "findstr":
		return true
	case "git":
		for _, a := range atom.Args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			switch strings.ToLower(a) {
			case "grep", "log", "diff", "show", "status", "blame":
				return true
			}
			return false
		}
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
