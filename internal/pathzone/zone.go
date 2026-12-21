package pathzone

import (
	"os"
	"path/filepath"
	"strings"

	"agy-guard/internal/config"
)

// Zone classifies where a local filesystem path lives.
type Zone string

const (
	ZoneMetaProtected Zone = "meta_protected" // hooks.json, agy-guard dir, AGY settings, ~/.ssh keys
	ZoneSensitive     Zone = "sensitive"      // .env, *.pem, *.key, credentials, browser profiles
	ZoneSystem        Zone = "system"         // C:\Windows, Program Files, /etc, /usr, /boot
	ZoneWorkspace     Zone = "workspace"      // active Antigravity workspace
	ZoneTrustedRW     Zone = "trusted_rw"     // explicitly configured read-write dir
	ZoneTrustedRO     Zone = "trusted_ro"     // explicitly configured read-only dir
	ZoneOtherGitRepo  Zone = "other_git_repo" // outside workspace, inside another git repository
	ZoneTemp          Zone = "temp"           // OS temp dir
	ZoneExternal      Zone = "external"       // arbitrary path outside trusted zones
)

// Normalize converts a path (relative to cwd if needed) to an absolute, cleaned,
// symlink-resolved (where existing), lowercase-normalized comparison form on Windows.
func Normalize(raw, cwd string) string {
	p := strings.TrimSpace(raw)
	p = strings.Trim(p, `"'`)
	if p == "" {
		return ""
	}
	// Expand leading ~
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				p = home
			} else {
				p = filepath.Join(home, p[2:])
			}
		}
	}
	// Strip Windows extended-length prefix \\?\
	p = strings.TrimPrefix(p, `\\?\`)
	// Convert forward slashes to OS separators
	p = filepath.FromSlash(p)
	if !filepath.IsAbs(p) && cwd != "" {
		p = filepath.Join(cwd, p)
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	// Resolve existing symlinks/junctions (or deepest existing ancestor) to defeat junction escapes.
	if resolved := evalDeepestSymlinks(p); resolved != "" {
		p = resolved
	}
	return p
}

func evalDeepestSymlinks(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	// Walk up until an existing parent is found, resolve it, and re-append tail.
	var tail []string
	cur := p
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(append([]string{r}, tail...)...)
		}
	}
}

// IsUnder checks whether target is equal to or inside root (case-insensitive on Windows).
func IsUnder(target, root string) bool {
	if target == "" || root == "" {
		return false
	}
	t := strings.ToLower(filepath.Clean(target))
	r := strings.ToLower(filepath.Clean(root))
	if t == r {
		return true
	}
	if !strings.HasSuffix(r, string(os.PathSeparator)) {
		r += string(os.PathSeparator)
	}
	return strings.HasPrefix(t, r)
}

// Classify determines the security zone of rawPath given policy, workspacePaths, and cwd.
func Classify(rawPath, cwd string, workspacePaths []string, pol *config.Policy) (Zone, string) {
	norm := Normalize(rawPath, cwd)
	if norm == "" {
		return ZoneExternal, ""
	}
	low := strings.ToLower(norm)
	base := strings.ToLower(filepath.Base(norm))

	// 1. Unconditional meta-protection (self-protection + AGY hooks/config + SSH keys).
	if isHardMetaProtected(norm, low, base) {
		return ZoneMetaProtected, norm
	}
	if pol != nil {
		for _, pp := range pol.ProtectedPaths {
			if IsUnder(norm, Normalize(pp, "")) {
				return ZoneMetaProtected, norm
			}
		}
	}

	// 2. Sensitive secret files anywhere on disk.
	if isSensitiveFile(low, base) {
		return ZoneSensitive, norm
	}

	// 3. OS System directories.
	if isSystemPath(low) {
		return ZoneSystem, norm
	}

	// 4. Active workspace(s).
	for _, ws := range workspacePaths {
		if ws != "" && IsUnder(norm, Normalize(ws, "")) {
			return ZoneWorkspace, norm
		}
	}

	// 5. Explicitly trusted directories (longest match wins so RO subdirs override RW parents).
	if pol != nil {
		bestLen := -1
		var bestZone Zone
		for _, td := range pol.TrustedDirs {
			tdNorm := Normalize(td.Path, "")
			if IsUnder(norm, tdNorm) && len(tdNorm) > bestLen {
				bestLen = len(tdNorm)
				if strings.EqualFold(td.Access, "ro") {
					bestZone = ZoneTrustedRO
				} else {
					bestZone = ZoneTrustedRW
				}
			}
		}
		if bestLen >= 0 {
			return bestZone, norm
		}
	}

	// 6. Temp directory.
	if tmp := os.TempDir(); tmp != "" && IsUnder(norm, Normalize(tmp, "")) {
		return ZoneTemp, norm
	}

	// 7. Inside another git repository.
	if pol != nil && pol.AllowGitRepoEdit && isInsideGitRepo(norm) {
		return ZoneOtherGitRepo, norm
	}

	return ZoneExternal, norm
}

func isHardMetaProtected(norm, low, base string) bool {
	home, _ := os.UserHomeDir()
	if home != "" {
		hardDirs := []string{
			filepath.Join(home, ".gemini", "config", "agy-guard"),
			filepath.Join(home, ".gemini", "config", "hooks.json"),
			filepath.Join(home, ".gemini", "config", "config.json"),
			filepath.Join(home, ".gemini", "config", "mcp_config.json"),
			filepath.Join(home, ".gemini", "antigravity-cli", "settings.json"),
			filepath.Join(home, ".ssh"),
			filepath.Join(home, ".codex", "auth.json"),
			filepath.Join(home, ".aws", "credentials"),
			filepath.Join(home, ".gnupg"),
		}
		for _, hd := range hardDirs {
			if IsUnder(norm, Normalize(hd, "")) {
				return true
			}
		}
	}
	// Any workspace .agents/hooks.json or .claude/settings.json
	if base == "hooks.json" && (strings.Contains(low, `\.agents\`) || strings.Contains(low, `\.agent\`) || strings.Contains(low, `\.gemini\`)) {
		return true
	}
	if base == "authorized_keys" || base == "id_rsa" || base == "id_ed25519" {
		return true
	}
	return false
}

func isSensitiveFile(low, base string) bool {
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		// Allow clearly example/template env files.
		if strings.HasSuffix(base, ".example") || strings.HasSuffix(base, ".sample") || strings.HasSuffix(base, ".template") {
			return false
		}
		return true
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	for _, needle := range []string{
		`\appdata\local\google\chrome\user data\`,
		`\appdata\local\microsoft\edge\user data\`,
		`\appdata\roaming\mozilla\firefox\profiles\`,
		`\.netrc`, `\_netrc`, `\.git-credentials`, `\.npmrc`, `\.pypirc`,
		`\credentials.json`, `\service-account`, `\secrets.json`, `\secrets.yaml`,
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func isSystemPath(low string) bool {
	for _, prefix := range []string{
		`c:\windows`, `c:\program files`, `c:\program files (x86)`, `c:\programdata\microsoft`,
		`c:\system volume information`, `c:\$recycle.bin`,
	} {
		if low == prefix || strings.HasPrefix(low, prefix+`\`) {
			return true
		}
	}
	return false
}

func isInsideGitRepo(norm string) bool {
	cur := norm
	if st, err := os.Stat(cur); err == nil && !st.IsDir() {
		cur = filepath.Dir(cur)
	}
	for i := 0; i < 12; i++ {
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return false
}
