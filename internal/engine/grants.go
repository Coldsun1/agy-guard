package engine

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"agy-guard/internal/ast"
	"agy-guard/internal/config"
	"agy-guard/internal/pathzone"
	"agy-guard/internal/protocol"
)

var httpURLRe = regexp.MustCompile(`https?://[^\s"'` + "`" + `<>)\]}]+`)

// GrantKind identifies the scope of a conversation-tree session grant.
type GrantKind string

const (
	GrantDirWrite    GrantKind = "dir_write"
	GrantSSHReadOnly GrantKind = "ssh_readonly"
	GrantSSHCmd      GrantKind = "ssh_cmd"
	GrantLocalCmd    GrantKind = "local_cmd"
	GrantHTTPHost    GrantKind = "http_host"
	GrantMCPTool     GrantKind = "mcp_tool"
)

// SessionGrant is a strictly conversation-scoped, TTL-bounded permission minted
// when the user approves a non-Stage-0, non-critical force_ask prompt.
type SessionGrant struct {
	Kind        GrantKind `json:"kind"`
	Key         string    `json:"key"`
	Description string    `json:"description"`
	RootPath    string    `json:"root_path,omitempty"`
	ExactFile   bool      `json:"exact_file,omitempty"`
	Host        string    `json:"host,omitempty"`
	Binary      string    `json:"binary,omitempty"`
	Subcmd      string    `json:"subcmd,omitempty"`
	MCPServer   string    `json:"mcp_server,omitempty"`
	MCPTool     string    `json:"mcp_tool,omitempty"`
	GrantedAt   time.Time `json:"granted_at"`
	LastUsed    time.Time `json:"last_used"`
	Hits        int       `json:"hits"`
}

// ConversationGrants groups active session grants for one conversation ID.
type ConversationGrants struct {
	ConversationID string         `json:"conversation_id"`
	Grants         []SessionGrant `json:"grants"`
}

var projectRootMarkers = []string{
	"SKILL.md",
	".git",
	"go.mod",
	"package.json",
	"pyproject.toml",
	"Cargo.toml",
	"CMakeLists.txt",
}

// computeGrantRoot finds a bounded enclosing skill/project root (within 3 ancestor levels)
// or falls back to the immediate parent directory. Broad roots (drive roots, $HOME, Desktop,
// Documents, Downloads, top-level config/skills containers) are never granted; files directly
// inside a broad root narrow to exact-file grants only.
func computeGrantRoot(normPath string) (string, bool) {
	clean := filepath.Clean(normPath)
	startDir := filepath.Dir(clean)
	if st, err := os.Stat(clean); err == nil && st.IsDir() {
		startDir = clean
	}

	cur := startDir
	for depth := 0; depth <= 3; depth++ {
		if isBroadRoot(cur) {
			break
		}
		if hasProjectMarker(cur) {
			return cur, false
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	if !isBroadRoot(startDir) {
		return startDir, false
	}
	return clean, true
}

func hasProjectMarker(dir string) bool {
	for _, m := range projectRootMarkers {
		if _, err := os.Stat(filepath.Join(dir, m)); err == nil {
			return true
		}
	}
	return false
}

func isBroadRoot(dir string) bool {
	clean := filepath.Clean(dir)
	if clean == "" || clean == "." {
		return true
	}
	// Drive root (C:\, D:\) or POSIX /
	if filepath.Dir(clean) == clean {
		return true
	}
	low := strings.ToLower(clean)
	if len(low) == 2 && low[1] == ':' {
		return true
	}
	switch low {
	case `c:\users`, `c:\windows`, `c:\program files`, `c:\program files (x86)`, `c:\programdata`,
		"/", "/home", "/users", "/tmp", "/var", "/etc", "/usr", "/opt", "/srv":
		return true
	}

	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		homeNorm := strings.ToLower(pathzone.Normalize(home, ""))
		broadUserDirs := []string{
			homeNorm,
			strings.ToLower(filepath.Join(homeNorm, "desktop")),
			strings.ToLower(filepath.Join(homeNorm, "documents")),
			strings.ToLower(filepath.Join(homeNorm, "downloads")),
			strings.ToLower(filepath.Join(homeNorm, "appdata")),
			strings.ToLower(filepath.Join(homeNorm, "appdata", "local")),
			strings.ToLower(filepath.Join(homeNorm, "appdata", "roaming")),
			strings.ToLower(filepath.Join(homeNorm, ".claude")),
			strings.ToLower(filepath.Join(homeNorm, ".claude", "skills")),
			strings.ToLower(filepath.Join(homeNorm, ".agents")),
			strings.ToLower(filepath.Join(homeNorm, ".agents", "skills")),
			strings.ToLower(filepath.Join(homeNorm, ".gemini")),
			strings.ToLower(filepath.Join(homeNorm, ".codex")),
			strings.ToLower(filepath.Join(homeNorm, ".config")),
		}
		for _, bd := range broadUserDirs {
			if low == bd {
				return true
			}
		}
	}
	return false
}

// buildGrantCandidate returns the narrowest safe SessionGrant to mint if the user
// approves this force_ask prompt, or nil if the action must stay strictly one-shot.
func buildGrantCandidate(
	in protocol.HookInput,
	kind protocol.ToolKind,
	parsed *ast.ParseResult,
	r2 ruleEval,
	stage string,
	finalRisk string,
	taints []string,
	pol *config.Policy,
) *SessionGrant {
	// Security invariants: Stage 0, panic recovery, circuit breaker, Stage 2 hard force_ask,
	// and critical-risk decisions NEVER mint a session grant.
	if pol == nil || !pol.SessionGrants.Enabled {
		return nil
	}
	if stage == "stage0_meta" || stage == "fail_closed_panic" || stage == "stage3_breaker" {
		return nil
	}
	if r2.outcome != "ambiguous" {
		return nil
	}
	if strings.EqualFold(finalRisk, "critical") {
		return nil
	}

	hasSecretTaint := containsStr(taints, "read_secrets")

	switch kind {
	case protocol.ToolFileWrite, protocol.ToolFileEdit:
		rawPath := in.ToolCall.TargetPath()
		if rawPath == "" {
			return nil
		}
		zone, norm := pathzone.Classify(rawPath, in.Cwd, in.WorkspacePaths, pol)
		if !isGrantableDirZone(zone) {
			return nil
		}
		return makeDirWriteGrant(norm)

	case protocol.ToolMCP:
		srv := strings.TrimSpace(in.ToolCall.ArgString("ServerName", "serverName"))
		tool := strings.TrimSpace(in.ToolCall.ArgString("ToolName", "toolName", "name"))
		if tool == "" {
			tool = strings.TrimSpace(in.ToolCall.Name)
		}
		if tool == "" || isDestructiveMCPTool(tool) {
			return nil
		}
		desc := fmt.Sprintf("MCP tool %s", tool)
		if srv != "" {
			desc = fmt.Sprintf("MCP tool %s.%s", srv, tool)
		}
		return &SessionGrant{
			Kind:        GrantMCPTool,
			Key:         fmt.Sprintf("mcp_tool|%s|%s", strings.ToLower(srv), strings.ToLower(tool)),
			Description: desc,
			MCPServer:   strings.ToLower(srv),
			MCPTool:     strings.ToLower(tool),
		}

	case protocol.ToolShellExec:
		return buildShellGrantCandidate(in, parsed, r2, pol, hasSecretTaint)
	}

	return nil
}

type ambigAtom struct {
	atom ast.Atom
	ev   ruleEval
	cwd  string
}

func buildShellGrantCandidate(in protocol.HookInput, parsed *ast.ParseResult, r2 ruleEval, pol *config.Policy, hasSecretTaint bool) *SessionGrant {
	if parsed == nil || parsed.ParseError != "" {
		return nil
	}
	if parsed.HasObfuscation || parsed.HasPipeToShell || hasDangerousDotNetCall(parsed.DotNetCalls) {
		return nil
	}
	// External .NET file writes (e.g. [IO.File]::WriteAllText targeting ~/.pi/agent/models.json)
	// can mint a bounded dir_write grant when all other atoms are Stage-2 safe.
	if r2.rule == "rules.dotnet_file_write_external" {
		effectiveCwd := in.Cwd
		for _, a := range parsed.Atoms {
			ev := evalAtomAtCwd(a, in, effectiveCwd, pol, hasSecretTaint)
			if ev.outcome != "allow" {
				return nil
			}
			effectiveCwd = trackEffectiveCwd(a, effectiveCwd)
		}
		paths := extractLocalPathLiterals(parsed.Raw)
		if len(paths) == 0 {
			return nil
		}
		return buildDirGrantForPaths(paths, in, in.Cwd, pol)
	}
	if len(parsed.Atoms) == 0 {
		return nil
	}

	var ambigs []ambigAtom
	effectiveCwd := in.Cwd
	for _, a := range parsed.Atoms {
		ev := evalAtomAtCwd(a, in, effectiveCwd, pol, hasSecretTaint)
		if ev.outcome == "deny" || ev.outcome == "force_ask" {
			return nil
		}
		if ev.outcome == "ambiguous" {
			if a.HasDynamicExec || (a.InlineScript != nil && isInterpreterBinName(a.Binary)) {
				return nil
			}
			ambigs = append(ambigs, ambigAtom{atom: a, ev: ev, cwd: effectiveCwd})
		}
		effectiveCwd = trackEffectiveCwd(a, effectiveCwd)
	}
	if len(ambigs) == 0 {
		return nil
	}

	// Special case: read-only command(s) on an unconfigured (unknown) SSH host.
	// Outer ssh atom + all inner remote atoms on that host are ambiguous because the host is unknown.
	if g := tryBuildUnknownSSHReadOnlyGrant(ambigs, pol, hasSecretTaint); g != nil {
		return g
	}

	// Otherwise, every ambiguous atom must resolve to the exact same single safe grant candidate
	// so approving a compound command never silently widens into multiple unrelated mutations.
	var common *SessionGrant
	for _, item := range ambigs {
		cand := buildSingleAtomGrantCandidate(item.atom, item.ev, in, item.cwd, pol, hasSecretTaint)
		if cand == nil {
			return nil
		}
		if common == nil {
			common = cand
		} else if common.Key != cand.Key {
			return nil
		}
	}
	return common
}

func tryBuildUnknownSSHReadOnlyGrant(ambigs []ambigAtom, pol *config.Policy, hasSecretTaint bool) *SessionGrant {
	if hasSecretTaint {
		return nil
	}
	var host string
	hasOuterSSH := false
	hasRemoteReadOnly := false
	for _, item := range ambigs {
		a := item.atom
		if a.SSH != nil {
			if a.SSH.Tool != "ssh" || a.SSH.PortForward || a.SSH.RemoteCommand == "" {
				return nil
			}
			h := canonicalSSHHost(a.SSH.Host, pol)
			if h == "" {
				return nil
			}
			if host != "" && host != h {
				return nil
			}
			host = h
			hasOuterSSH = true
			continue
		}
		if a.HostContext == "local" {
			return nil
		}
		h := canonicalSSHHost(a.HostContext, pol)
		if h == "" || (host != "" && host != h) {
			return nil
		}
		host = h
		if hasWriteRedir(a) || a.Wrapper == "sudo" || !isRemoteReadOnlyAtom(a) {
			return nil
		}
		hasRemoteReadOnly = true
	}
	if !hasOuterSSH || !hasRemoteReadOnly || host == "" {
		return nil
	}
	return &SessionGrant{
		Kind:        GrantSSHReadOnly,
		Key:         "ssh_readonly|" + host,
		Description: fmt.Sprintf("Read-only commands on SSH host %s", host),
		Host:        host,
	}
}

func buildSingleAtomGrantCandidate(atom ast.Atom, ev ruleEval, in protocol.HookInput, effectiveCwd string, pol *config.Policy, hasSecretTaint bool) *SessionGrant {
	// Tainted outbound SSH/network never mints a grant.
	if hasSecretTaint && (atom.SSH != nil || atom.HostContext != "local") {
		return nil
	}

	// 1. Outer scp/rsync transfer on a known host (e.g. scp upload to prod).
	if atom.SSH != nil {
		if atom.SSH.Tool != "scp" && atom.SSH.Tool != "rsync" {
			return nil
		}
		if atom.SSH.Direction != "upload" && atom.SSH.Direction != "download" {
			return nil
		}
		_, hp, known := pol.LookupSSHHost(atom.SSH.Host)
		if !known || hp.Tier == config.SSHTierUnknown {
			return nil
		}
		host := canonicalSSHHost(atom.SSH.Host, pol)
		return &SessionGrant{
			Kind:        GrantSSHCmd,
			Key:         fmt.Sprintf("ssh_cmd|%s|%s|%s", host, atom.SSH.Tool, atom.SSH.Direction),
			Description: fmt.Sprintf("SSH %s %s on host %s", atom.SSH.Tool, atom.SSH.Direction, host),
			Host:        host,
			Binary:      atom.SSH.Tool,
			Subcmd:      atom.SSH.Direction,
		}
	}

	// 2. Remote command on a known host (non-destructive mutations only).
	if atom.HostContext != "local" {
		_, hp, known := pol.LookupSSHHost(atom.HostContext)
		if !known || hp.Tier == config.SSHTierUnknown {
			return nil
		}
		if hasWriteRedir(atom) || isDestructiveSSHGrantAtom(atom) {
			return nil
		}
		host := canonicalSSHHost(atom.HostContext, pol)
		bin := remoteGrantBinary(atom)
		sub := extractSubcmd(atom.Binary, atom.Args)
		desc := fmt.Sprintf("SSH `%s` on host %s", formatBinSub(bin, sub), host)
		return &SessionGrant{
			Kind:        GrantSSHCmd,
			Key:         fmt.Sprintf("ssh_cmd|%s|%s|%s", host, bin, sub),
			Description: desc,
			Host:        host,
			Binary:      bin,
			Subcmd:      sub,
		}
	}

	// 3. Local command cases.
	switch ev.rule {
	case "rules.local_redirect_outside_trusted":
		// Verify the command body without redirects is already safe, and all external redirect targets
		// share one grantable dir_write root.
		noRedir := atom
		noRedir.Redirects = nil
		bodyEv := evalLocalAtom(noRedir, in, effectiveCwd, pol, hasSecretTaint)
		if bodyEv.outcome != "allow" {
			return nil
		}
		return buildDirGrantForPaths(writeRedirTargets(atom), in, effectiveCwd, pol)

	case "rules.local_fs_outside_trusted":
		// Only non-destructive local FS mutations mint dir_write grants (never rm / remove-item).
		if atom.Binary == "rm" || atom.Binary == "remove-item" {
			return nil
		}
		if hasWriteRedir(atom) {
			return nil
		}
		return buildDirGrantForPaths(nonFlagArgs(atom.Args), in, effectiveCwd, pol)

	case "rules.git_push", "rules.git_push_protected":
		if hasSecretTaint {
			return nil
		}
		info := parseGitPush(atom.Args, effectiveCwd)
		if !info.isPush || info.force || info.deleteRef || info.broad {
			return nil
		}
		sub := gitPushGrantSubcmd(info.repoDir)
		desc := "Local non-force `git push`"
		if info.repoDir != "" {
			desc = fmt.Sprintf("Local non-force `git push` in %s", info.repoDir)
		}
		return &SessionGrant{
			Kind:        GrantLocalCmd,
			Key:         "local_cmd|git|" + sub,
			Description: desc,
			Binary:      "git",
			Subcmd:      sub,
		}

	case "rules.local_unclassified_command", "rules.local_docker_mutate":
		if hasWriteRedir(atom) || isDestructiveLocalGrantAtom(atom) {
			return nil
		}
		sub := extractSubcmd(atom.Binary, atom.Args)
		return &SessionGrant{
			Kind:        GrantLocalCmd,
			Key:         fmt.Sprintf("local_cmd|%s|%s", atom.Binary, sub),
			Description: fmt.Sprintf("Local command `%s`", formatBinSub(atom.Binary, sub)),
			Binary:      atom.Binary,
			Subcmd:      sub,
		}

	case "rules.local_network_request":
		if hasSecretTaint || isDestructiveHTTPDelete(atom) {
			return nil
		}
		hosts := extractHTTPHosts(atom, in.ToolCall.CommandLine())
		if len(hosts) != 1 {
			return nil
		}
		host := hosts[0]
		return &SessionGrant{
			Kind:        GrantHTTPHost,
			Key:         "http_host|" + host,
			Description: fmt.Sprintf("HTTP requests to %s", host),
			Host:        host,
		}
	}

	return nil
}

// matchSessionGrants checks whether an ambiguous tool call is completely covered
// by active session grants. For compound shell commands, EVERY non-Stage-2-safe
// atom must match an active grant so `approved && unapproved` can never slip through.
func matchSessionGrants(
	in protocol.HookInput,
	kind protocol.ToolKind,
	parsed *ast.ParseResult,
	grants []SessionGrant,
	taints []string,
	pol *config.Policy,
) ([]int, bool) {
	if len(grants) == 0 {
		return nil, false
	}
	hasSecretTaint := containsStr(taints, "read_secrets")

	switch kind {
	case protocol.ToolFileWrite, protocol.ToolFileEdit:
		rawPath := in.ToolCall.TargetPath()
		if rawPath == "" {
			return nil, false
		}
		zone, norm := pathzone.Classify(rawPath, in.Cwd, in.WorkspacePaths, pol)
		if !isGrantableDirZone(zone) {
			return nil, false
		}
		if idx := findMatchingDirGrant(norm, grants); idx >= 0 {
			return []int{idx}, true
		}
		return nil, false

	case protocol.ToolMCP:
		srv := strings.ToLower(strings.TrimSpace(in.ToolCall.ArgString("ServerName", "serverName")))
		tool := strings.ToLower(strings.TrimSpace(in.ToolCall.ArgString("ToolName", "toolName", "name")))
		if tool == "" {
			tool = strings.ToLower(strings.TrimSpace(in.ToolCall.Name))
		}
		for i, g := range grants {
			if g.Kind == GrantMCPTool && g.MCPServer == srv && g.MCPTool == tool {
				return []int{i}, true
			}
		}
		return nil, false

	case protocol.ToolShellExec:
		if parsed == nil || parsed.ParseError != "" {
			return nil, false
		}
		if parsed.HasObfuscation || parsed.HasPipeToShell || hasDangerousDotNetCall(parsed.DotNetCalls) {
			return nil, false
		}
		var matched []int
		if dnEv, ok := evalDotNetFileWrite(parsed, in, pol); ok {
			if dnEv.outcome == "deny" || dnEv.outcome == "force_ask" {
				return nil, false
			}
			if dnEv.outcome == "ambiguous" {
				paths := extractLocalPathLiterals(parsed.Raw)
				if len(paths) == 0 {
					return nil, false
				}
				for _, p := range paths {
					z, norm := pathzone.Classify(p, in.Cwd, in.WorkspacePaths, pol)
					if isStage2WritableZone(z, pol) {
						continue
					}
					if !isGrantableDirZone(z) {
						return nil, false
					}
					idx := findMatchingDirGrant(norm, grants)
					if idx < 0 {
						return nil, false
					}
					matched = append(matched, idx)
				}
			}
		} else if len(parsed.Atoms) == 0 {
			return nil, false
		}
		effectiveCwd := in.Cwd
		for _, atom := range parsed.Atoms {
			ev := evalAtomAtCwd(atom, in, effectiveCwd, pol, hasSecretTaint)
			if ev.outcome == "allow" {
				effectiveCwd = trackEffectiveCwd(atom, effectiveCwd)
				continue
			}
			if ev.outcome == "deny" || ev.outcome == "force_ask" {
				return nil, false
			}
			idxs, ok := matchAtomAgainstGrants(atom, ev, in, effectiveCwd, grants, hasSecretTaint, pol)
			if !ok {
				return nil, false
			}
			matched = append(matched, idxs...)
			effectiveCwd = trackEffectiveCwd(atom, effectiveCwd)
		}
		if len(matched) == 0 {
			return nil, false
		}
		return uniqueInts(matched), true
	}

	return nil, false
}

func matchAtomAgainstGrants(
	atom ast.Atom,
	ev ruleEval,
	in protocol.HookInput,
	effectiveCwd string,
	grants []SessionGrant,
	hasSecretTaint bool,
	pol *config.Policy,
) ([]int, bool) {
	if atom.HasDynamicExec || (atom.InlineScript != nil && isInterpreterBinName(atom.Binary)) {
		return nil, false
	}

	// Invariant 5: read_secrets taint suspends all SSH session grants.
	if hasSecretTaint && (atom.SSH != nil || atom.HostContext != "local") {
		return nil, false
	}

	// 1. Outer SSH / SCP / rsync atom.
	if atom.SSH != nil {
		host := canonicalSSHHost(atom.SSH.Host, pol)
		if atom.SSH.Tool == "ssh" {
			if atom.SSH.PortForward || atom.SSH.RemoteCommand == "" {
				return nil, false
			}
			for i, g := range grants {
				if g.Kind == GrantSSHReadOnly && g.Host == host {
					return []int{i}, true
				}
			}
			return nil, false
		}
		if atom.SSH.Tool == "scp" || atom.SSH.Tool == "rsync" {
			for i, g := range grants {
				if g.Kind == GrantSSHCmd && g.Host == host && g.Binary == atom.SSH.Tool && g.Subcmd == atom.SSH.Direction {
					return []int{i}, true
				}
			}
		}
		return nil, false
	}

	// 2. Remote atom inside an SSH session.
	if atom.HostContext != "local" {
		host := canonicalSSHHost(atom.HostContext, pol)
		if !hasWriteRedir(atom) && atom.Wrapper != "sudo" && isRemoteReadOnlyAtom(atom) {
			for i, g := range grants {
				if g.Kind == GrantSSHReadOnly && g.Host == host {
					return []int{i}, true
				}
			}
		}
		if !hasWriteRedir(atom) && !isDestructiveSSHGrantAtom(atom) {
			bin := remoteGrantBinary(atom)
			sub := extractSubcmd(atom.Binary, atom.Args)
			for i, g := range grants {
				if g.Kind == GrantSSHCmd && g.Host == host && g.Binary == bin && g.Subcmd == sub {
					return []int{i}, true
				}
			}
		}
		return nil, false
	}

	// 3. Local atom: check write redirects first so an arbitrary command can't smuggle under a redirect grant.
	var matched []int
	if hasWriteRedir(atom) {
		for _, target := range writeRedirTargets(atom) {
			z, norm := pathzone.Classify(target, effectiveCwd, in.WorkspacePaths, pol)
			if isStage2WritableZone(z, pol) {
				continue
			}
			if !isGrantableDirZone(z) {
				return nil, false
			}
			idx := findMatchingDirGrant(norm, grants)
			if idx < 0 {
				return nil, false
			}
			matched = append(matched, idx)
		}
		// Re-evaluate the command body without redirects to ensure the binary itself is also allowed or granted.
		noRedir := atom
		noRedir.Redirects = nil
		bodyEv := evalLocalAtom(noRedir, in, effectiveCwd, pol, hasSecretTaint)
		if bodyEv.outcome == "allow" {
			return matched, len(matched) > 0
		}
		if bodyEv.outcome != "ambiguous" {
			return nil, false
		}
		bodyIdxs, ok := matchLocalAtomBody(noRedir, bodyEv, in, effectiveCwd, grants, hasSecretTaint, pol)
		if !ok {
			return nil, false
		}
		return append(matched, bodyIdxs...), true
	}

	return matchLocalAtomBody(atom, ev, in, effectiveCwd, grants, hasSecretTaint, pol)
}

func matchLocalAtomBody(atom ast.Atom, ev ruleEval, in protocol.HookInput, effectiveCwd string, grants []SessionGrant, hasSecretTaint bool, pol *config.Policy) ([]int, bool) {
	switch ev.rule {
	case "rules.local_fs_outside_trusted":
		paths := nonFlagArgs(atom.Args)
		if len(paths) == 0 {
			return nil, false
		}
		isDelete := atom.Binary == "rm" || atom.Binary == "remove-item"
		hasRecurse := hasRecursiveFlag(atom.Args)
		var matched []int
		for _, p := range paths {
			z, norm := pathzone.Classify(p, effectiveCwd, in.WorkspacePaths, pol)
			if isStage2WritableZone(z, pol) {
				continue
			}
			if !isGrantableDirZone(z) {
				return nil, false
			}
			idx := findMatchingDirGrant(norm, grants)
			if idx < 0 {
				return nil, false
			}
			// Never auto-allow recursive deletion of the granted root itself.
			if isDelete && hasRecurse && strings.EqualFold(norm, grants[idx].RootPath) {
				return nil, false
			}
			matched = append(matched, idx)
		}
		return matched, len(matched) > 0

	case "rules.git_push", "rules.git_push_protected":
		if hasSecretTaint {
			return nil, false
		}
		info := parseGitPush(atom.Args, effectiveCwd)
		if !info.isPush || info.force || info.deleteRef || info.broad {
			return nil, false
		}
		wantSub := gitPushGrantSubcmd(info.repoDir)
		for i, g := range grants {
			if g.Kind == GrantLocalCmd && g.Binary == "git" && g.Subcmd == wantSub {
				return []int{i}, true
			}
		}

	case "rules.local_unclassified_command", "rules.local_docker_mutate":
		if isDestructiveLocalGrantAtom(atom) {
			return nil, false
		}
		sub := extractSubcmd(atom.Binary, atom.Args)
		for i, g := range grants {
			if g.Kind == GrantLocalCmd && g.Binary == atom.Binary && g.Subcmd == sub {
				return []int{i}, true
			}
		}

	case "rules.local_network_request":
		if hasSecretTaint || isDestructiveHTTPDelete(atom) {
			return nil, false
		}
		hosts := extractHTTPHosts(atom, in.ToolCall.CommandLine())
		if len(hosts) == 0 {
			return nil, false
		}
		// Every destination host referenced by the command must be covered by an active GrantHTTPHost.
		var matched []int
		for _, h := range hosts {
			idx := -1
			for i, g := range grants {
				if g.Kind == GrantHTTPHost && g.Host == h {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, false
			}
			matched = append(matched, idx)
		}
		return uniqueInts(matched), true
	}
	return nil, false
}

func isDestructiveHTTPDelete(atom ast.Atom) bool {
	joined := strings.ToLower(strings.Join(atom.Args, " "))
	return strings.Contains(joined, "-method delete") || strings.Contains(joined, "-method:delete") ||
		strings.Contains(joined, "-x delete") || strings.Contains(joined, "--request delete") ||
		strings.Contains(joined, "--request=delete") || strings.Contains(joined, "--method=delete")
}

func extractHTTPHosts(atom ast.Atom, rawCmd string) []string {
	seen := map[string]bool{}
	var hosts []string
	addFrom := func(s string) {
		for _, m := range httpURLRe.FindAllString(s, -1) {
			u, err := url.Parse(strings.TrimRight(m, ".,;"))
			if err != nil || u.Hostname() == "" {
				continue
			}
			h := strings.ToLower(u.Hostname())
			if !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	for _, a := range atom.Args {
		addFrom(a)
	}
	if len(hosts) == 0 {
		addFrom(rawCmd)
	}
	return hosts
}

func makeDirWriteGrant(norm string) *SessionGrant {
	root, exactFile := computeGrantRoot(norm)
	desc := fmt.Sprintf("Write access under %s", root)
	if exactFile {
		desc = fmt.Sprintf("Write access to file %s", root)
	}
	return &SessionGrant{
		Kind:        GrantDirWrite,
		Key:         fmt.Sprintf("dir_write|%t|%s", exactFile, strings.ToLower(root)),
		Description: desc,
		RootPath:    root,
		ExactFile:   exactFile,
	}
}

func gitPushGrantSubcmd(repoDir string) string {
	if repoDir == "" {
		return "push"
	}
	return "push:" + strings.ToLower(filepath.Clean(repoDir))
}

func buildDirGrantForPaths(paths []string, in protocol.HookInput, effectiveCwd string, pol *config.Policy) *SessionGrant {
	var common *SessionGrant
	for _, p := range paths {
		z, norm := pathzone.Classify(p, effectiveCwd, in.WorkspacePaths, pol)
		if isStage2WritableZone(z, pol) {
			continue
		}
		if !isGrantableDirZone(z) {
			return nil
		}
		cand := makeDirWriteGrant(norm)
		if common == nil {
			common = cand
		} else if common.Key != cand.Key {
			return nil
		}
	}
	return common
}

func findMatchingDirGrant(norm string, grants []SessionGrant) int {
	for i, g := range grants {
		if g.Kind != GrantDirWrite || g.RootPath == "" {
			continue
		}
		if g.ExactFile {
			if strings.EqualFold(filepath.Clean(norm), filepath.Clean(g.RootPath)) {
				return i
			}
		} else if pathzone.IsUnder(norm, g.RootPath) {
			return i
		}
	}
	return -1
}

func isGrantableDirZone(z pathzone.Zone) bool {
	return z == pathzone.ZoneExternal || z == pathzone.ZoneOtherGitRepo
}

func isStage2WritableZone(z pathzone.Zone, pol *config.Policy) bool {
	if z == pathzone.ZoneWorkspace || z == pathzone.ZoneTemp || z == pathzone.ZoneTrustedRW {
		return true
	}
	if z == pathzone.ZoneOtherGitRepo && pol != nil && pol.AllowGitRepoEdit {
		return true
	}
	return false
}

func canonicalSSHHost(host string, pol *config.Policy) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	if pol != nil {
		if alias, _, known := pol.LookupSSHHost(h); known && alias != "" {
			return strings.ToLower(alias)
		}
	}
	if at := strings.LastIndex(h, "@"); at >= 0 {
		h = h[at+1:]
	}
	if strings.Count(h, ":") == 1 {
		h = h[:strings.Index(h, ":")]
	}
	return h
}

func remoteGrantBinary(atom ast.Atom) string {
	if atom.Wrapper == "sudo" {
		return "sudo:" + atom.Binary
	}
	return atom.Binary
}

func isDestructiveSSHGrantAtom(atom ast.Atom) bool {
	switch atom.Binary {
	case "rm", "remove-item", "rmdir", "dd", "shred", "mkfs", "fdisk", "parted", "wipefs",
		"reboot", "shutdown", "poweroff", "halt", "init",
		"iptables", "ufw", "firewall-cmd",
		"useradd", "userdel", "usermod", "passwd", "crontab", "visudo",
		"kill", "pkill", "killall", "stop-service", "stop-computer", "stop-process",
		"su", "chmod", "chown", "mount", "umount":
		return true
	}
	sub := extractSubcmd(atom.Binary, atom.Args)
	switch atom.Binary {
	case "docker", "podman":
		switch sub {
		case "compose restart", "compose up", "compose pull", "compose build", "compose start",
			"restart", "start", "pull", "build":
			return false
		default:
			// Block down, rm, rmi, stop, kill, prune, system, exec, run, etc.
			return true
		}
	case "docker-compose":
		switch sub {
		case "restart", "up", "pull", "build", "start":
			return false
		default:
			return true
		}
	case "systemctl", "service":
		switch sub {
		case "restart", "reload", "try-restart", "reload-or-restart", "start", "daemon-reload":
			return false
		default:
			// Block stop, disable, mask, kill, etc.
			return true
		}
	}
	if hasDestructiveFlags(atom.Args) {
		return true
	}
	return false
}

func isDestructiveLocalGrantAtom(atom ast.Atom) bool {
	switch atom.Binary {
	case "sudo", "runas", "xargs", "curl", "wget", "invoke-webrequest", "invoke-restmethod",
		"reg", "sc", "net", "netsh", "schtasks", "wmic",
		"powershell", "pwsh", "cmd", "bash", "sh", "zsh", "wsl",
		"ssh", "scp", "rsync", "sftp", "agy-guard",
		"rm", "remove-item", "rmdir", "taskkill", "stop-process", "stop-service",
		"stop-computer", "restart-computer", "icacls", "takeown", "cipher",
		"vssadmin", "bcdedit", "diskpart", "format-volume", "clear-disk":
		return true
	case "docker", "podman", "docker-compose":
		return isDestructiveSSHGrantAtom(atom)
	}
	sub := extractSubcmd(atom.Binary, atom.Args)
	switch sub {
	case "delete", "destroy", "drop", "wipe", "purge", "uninstall", "remove", "rm", "down",
		"stop", "kill", "prune", "format", "reset", "publish", "unpublish", "clean":
		return true
	}
	return hasDestructiveFlags(atom.Args)
}

func isDestructiveMCPTool(tool string) bool {
	low := strings.ToLower(tool)
	for _, kw := range []string{"drop_database", "drop_table", "truncate", "wipe", "destroy_all", "delete_all"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func hasDestructiveFlags(args []string) bool {
	for _, a := range args {
		al := strings.ToLower(a)
		switch al {
		case "--force", "--delete", "--purge", "--hard", "--destroy", "-rf", "-fr", "--privileged":
			return true
		}
	}
	return false
}

func hasRecursiveFlag(args []string) bool {
	for _, a := range args {
		al := strings.ToLower(a)
		if al == "-r" || al == "-rf" || al == "-fr" || al == "-recurse" || al == "--recursive" || al == "/s" {
			return true
		}
	}
	return false
}

func hasWriteRedir(atom ast.Atom) bool {
	for _, r := range atom.Redirects {
		if r.Write && r.Target != "" && r.Target != "/dev/null" && !strings.EqualFold(r.Target, "nul") {
			return true
		}
	}
	return false
}

func writeRedirTargets(atom ast.Atom) []string {
	var out []string
	for _, r := range atom.Redirects {
		if r.Write && r.Target != "" && r.Target != "/dev/null" && !strings.EqualFold(r.Target, "nul") {
			out = append(out, r.Target)
		}
	}
	return out
}

func nonFlagArgs(args []string) []string {
	var out []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// extractSubcmd extracts the normalized subcommand (or 2-word subcommand for `docker compose <verb>`
// / `kubectl rollout <verb>`) while skipping common value-taking flags like `-f <file>` or `-C <dir>`.
func extractSubcmd(bin string, args []string) string {
	nextToken := func(start int, valueFlags map[string]bool) (string, int) {
		for i := start; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				return "", len(args)
			}
			if strings.HasPrefix(a, "-") {
				if valueFlags[a] && !strings.Contains(a, "=") {
					i++ // skip value arg
				}
				continue
			}
			return strings.ToLower(a), i + 1
		}
		return "", len(args)
	}

	switch bin {
	case "docker", "podman":
		topFlags := map[string]bool{"-H": true, "--host": true, "--context": true, "-c": true, "--config": true, "-l": true, "--log-level": true}
		sub1, next := nextToken(0, topFlags)
		if sub1 == "compose" {
			composeFlags := map[string]bool{
				"-f": true, "--file": true, "-p": true, "--project-name": true,
				"--project-directory": true, "--profile": true, "--env-file": true,
			}
			sub2, _ := nextToken(next, composeFlags)
			if sub2 != "" {
				return "compose " + sub2
			}
		}
		return sub1

	case "docker-compose":
		composeFlags := map[string]bool{
			"-f": true, "--file": true, "-p": true, "--project-name": true,
			"--project-directory": true, "--profile": true, "--env-file": true,
		}
		sub1, _ := nextToken(0, composeFlags)
		return sub1

	case "git":
		gitFlags := map[string]bool{"-C": true, "-c": true, "--git-dir": true, "--work-tree": true, "--namespace": true}
		sub1, _ := nextToken(0, gitFlags)
		return sub1

	case "systemctl":
		scFlags := map[string]bool{"-H": true, "--host": true, "-M": true, "--machine": true, "--root": true}
		sub1, _ := nextToken(0, scFlags)
		return sub1

	case "kubectl", "helm":
		kFlags := map[string]bool{"-n": true, "--namespace": true, "--context": true, "--kubeconfig": true, "-f": true, "--filename": true}
		sub1, next := nextToken(0, kFlags)
		if sub1 == "rollout" {
			sub2, _ := nextToken(next, kFlags)
			if sub2 != "" {
				return "rollout " + sub2
			}
		}
		return sub1

	default:
		sub1, _ := nextToken(0, map[string]bool{})
		if isLikelySubcommandToken(sub1) {
			return sub1
		}
		return ""
	}
}

func isLikelySubcommandToken(tok string) bool {
	if tok == "" || len(tok) > 32 {
		return false
	}
	if strings.ContainsAny(tok, `/\.:= `) {
		return false
	}
	for _, r := range tok {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func formatBinSub(bin, sub string) string {
	if sub == "" {
		return bin
	}
	return bin + " " + sub
}

func uniqueInts(in []int) []int {
	seen := make(map[int]bool, len(in))
	out := make([]int, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
