package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Mode controls whether agy-guard enforces decisions or only logs what it would do.
type Mode string

const (
	ModeEnforce Mode = "enforce"
	ModeShadow  Mode = "shadow"
)

// SSHTier classifies how permissive agy-guard is toward commands targeting an SSH host.
type SSHTier string

const (
	SSHTierCompute SSHTier = "compute" // dev/compute/GPU boxes: reads, builds, scripts, job runs auto-allow; destructive asks/denies
	SSHTierDev     SSHTier = "dev"     // staging/trading/dev servers: reads, builds, deploys auto-allow; destructive/service-stop/prod-sensitive asks
	SSHTierProd    SSHTier = "prod"    // production/infra hosts: read-only diagnostics auto-allow; any mutation/restart/config edit escalates to classifier or force_ask
	SSHTierUnknown SSHTier = "unknown" // unrecognized SSH hosts: always escalate to classifier/force_ask
)

// RemoteShell identifies which shell AST parser to use for a remote SSH host's commands.
type RemoteShell string

const (
	ShellBash       RemoteShell = "bash"
	ShellPowerShell RemoteShell = "powershell"
)

// TrustedDir grants out-of-workspace read-write or read-only trust for a directory tree.
type TrustedDir struct {
	Path   string `yaml:"path"`
	Access string `yaml:"access"` // "rw" or "ro"
	Notes  string `yaml:"notes,omitempty"`
}

// DenyWritePath unconditionally denies direct file or shell writes into a tool-managed directory
// (for example, a CLI-managed memory/database store) with a custom corrective message.
type DenyWritePath struct {
	Path   string `yaml:"path"`
	Reason string `yaml:"reason,omitempty"`
}

// SSHHostPolicy configures trust tier and shell dialect for one SSH host or wildcard pattern.
type SSHHostPolicy struct {
	Tier         SSHTier     `yaml:"tier"`
	Shell        RemoteShell `yaml:"shell"`
	HostName     string      `yaml:"hostname,omitempty"`
	User         string      `yaml:"user,omitempty"`
	Notes        string      `yaml:"notes,omitempty"`
	AllowMutate  []string    `yaml:"allow_mutate,omitempty"`  // extra command prefixes allowed on this host
	ForceAskCmds []string    `yaml:"force_ask_cmds,omitempty"` // extra command prefixes that always force_ask on this host
}

// ClassifierConfig configures Stage 4 (Codex app-server / Ollama).
type ClassifierConfig struct {
	Enabled             bool   `yaml:"enabled"`
	Provider            string `yaml:"provider"`               // "codex" | "ollama" | "none"
	CodexPath           string `yaml:"codex_path,omitempty"`   // empty = auto-discover via Windows AppModel registry / PATH
	FastModel           string `yaml:"fast_model"`             // Stage 4a fast judge (e.g. gpt-6.1-terra)
	FastEffort          string `yaml:"fast_effort"`            // "low" | "minimal" | "medium"
	FastServiceTier     string `yaml:"fast_service_tier,omitempty"`
	TieBreakerEnabled   bool   `yaml:"tie_breaker_enabled"`    // Stage 4b CoT false-positive check on medium-risk soft-denies
	TieBreakerModel     string `yaml:"tie_breaker_model"`      // e.g. gpt-6.2-sol
	TieBreakerEffort    string `yaml:"tie_breaker_effort"`     // "low" | "medium"
	TimeoutSeconds      int    `yaml:"timeout_seconds"`        // hard internal ceiling (must be < hooks.json timeout)
	OllamaURL           string `yaml:"ollama_url,omitempty"`
	OllamaModel         string `yaml:"ollama_model,omitempty"`
	MaxUserTurns        int    `yaml:"max_user_turns"`         // reasoning-blind transcript window
	MaxPriorToolCalls   int    `yaml:"max_prior_tool_calls"`   // compact action trajectory window
}

// CircuitBreakerConfig implements Claude-style consecutive/session block backstops.
type CircuitBreakerConfig struct {
	MaxConsecutiveBlocks int `yaml:"max_consecutive_blocks"` // default 3
	MaxSessionBlocks     int `yaml:"max_session_blocks"`     // default 20
}

// SessionGrantsConfig controls Codex-style per-conversation permission grants
// minted automatically when the user approves a force_ask prompt (observed via PostToolUse).
type SessionGrantsConfig struct {
	Enabled             bool `yaml:"enabled"`
	TTLMinutes          int  `yaml:"ttl_minutes"`            // default 240
	MaxGrantsPerSession int  `yaml:"max_grants_per_session"` // default 32
}

// Policy is the root ~/.gemini/config/agy-guard/policy.yaml configuration.
type Policy struct {
	Version          int                      `yaml:"version"`
	Mode             Mode                     `yaml:"mode"`
	DefaultSSHTier   SSHTier                  `yaml:"default_ssh_tier"`
	AllowGitRepoEdit bool                     `yaml:"allow_other_git_repo_writes"`
	TrustedDirs      []TrustedDir             `yaml:"trusted_dirs"`
	SSHHosts         map[string]SSHHostPolicy `yaml:"ssh_hosts"`
	ProtectedPaths    []string                 `yaml:"protected_paths"`
	DenyWritePaths    []DenyWritePath          `yaml:"deny_write_paths,omitempty"`
	ProtectedBranches []string                 `yaml:"protected_branches,omitempty"`
	GitAutoPushMain   []string                 `yaml:"git_auto_push_main,omitempty"`
	SafeCommands      []string                 `yaml:"safe_commands"`
	HardDenyPatterns []string                 `yaml:"hard_deny_patterns"`
	ForceAskPatterns []string                 `yaml:"force_ask_patterns"`
	Classifier       ClassifierConfig         `yaml:"classifier"`
	CircuitBreaker   CircuitBreakerConfig     `yaml:"circuit_breaker"`
	SessionGrants    SessionGrantsConfig      `yaml:"session_grants"`
}

// DefaultInstallDir returns ~/.gemini/config/agy-guard.
func DefaultInstallDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return filepath.Join(home, ".gemini", "config", "agy-guard")
}

// DefaultPolicyPath returns ~/.gemini/config/agy-guard/policy.yaml.
func DefaultPolicyPath() string {
	if p := os.Getenv("AGY_GUARD_POLICY"); p != "" {
		return p
	}
	return filepath.Join(DefaultInstallDir(), "policy.yaml")
}

// DefaultAuditPath returns ~/.gemini/config/agy-guard/audit.jsonl.
func DefaultAuditPath() string {
	if p := os.Getenv("AGY_GUARD_AUDIT"); p != "" {
		return p
	}
	return filepath.Join(DefaultInstallDir(), "audit.jsonl")
}

// DefaultPolicy returns a generic, public-safe baseline for Windows + SSH workflows.
// Personal directories, SSH host tiers, and custom deny_write_paths live only in your local
// ~/.gemini/config/agy-guard/policy.yaml (populated via `agy-guard init --sync-ssh`, `ssh add`, `dir add`).
func DefaultPolicy() *Policy {
	home, _ := os.UserHomeDir()
	return &Policy{
		Version:          1,
		Mode:             ModeEnforce,
		DefaultSSHTier:   SSHTierUnknown,
		AllowGitRepoEdit: true,
		TrustedDirs: []TrustedDir{
			{Path: filepath.Join(home, ".gemini", "antigravity", "scratch"), Access: "rw", Notes: "Antigravity scratch workspace"},
			{Path: filepath.Join(home, ".gemini", "antigravity", "brain"), Access: "rw", Notes: "Antigravity artifacts and scratch"},
		},
		SSHHosts: map[string]SSHHostPolicy{},
		ProtectedPaths: []string{
			filepath.Join(home, ".ssh"),
			filepath.Join(home, ".gemini", "config", "hooks.json"),
			filepath.Join(home, ".gemini", "config", "config.json"),
			filepath.Join(home, ".gemini", "config", "mcp_config.json"),
			filepath.Join(home, ".gemini", "config", "agy-guard"),
			filepath.Join(home, ".codex", "auth.json"),
		},
		DenyWritePaths: []DenyWritePath{},
		ProtectedBranches: []string{
			"main",
			"master",
			"prod",
			"production",
		},
		GitAutoPushMain: []string{},
		SafeCommands: []string{
			"rg",
			"fd",
			"jq",
			"gh",
			"go",
			"python",
			"py",
			"pytest",
			"uv",
			"ruff",
			"node",
			"npm",
			"pnpm",
			"npx",
			"tsc",
			"tsx",
			"eslint",
			"vitest",
			"jest",
			"cmake",
			"ninja",
			"ctest",
			"cargo",
			"rustc",
			"make",
			"dotnet",
		},
		HardDenyPatterns: []string{},
		ForceAskPatterns: []string{},
		Classifier: ClassifierConfig{
			Enabled:           true,
			Provider:          "codex",
			FastModel:         "gpt-6.1-terra",
			FastEffort:        "low",
			FastServiceTier:   "priority",
			TieBreakerEnabled: true,
			TieBreakerModel:   "gpt-6.2-sol",
			TieBreakerEffort:  "low",
			TimeoutSeconds:    12,
			OllamaURL:         "http://127.0.0.1:11434",
			OllamaModel:       "qwen2.5:7b",
			MaxUserTurns:      6,
			MaxPriorToolCalls: 12,
		},
		CircuitBreaker: CircuitBreakerConfig{
			MaxConsecutiveBlocks: 3,
			MaxSessionBlocks:     20,
		},
		SessionGrants: SessionGrantsConfig{
			Enabled:             true,
			TTLMinutes:          240,
			MaxGrantsPerSession: 32,
		},
	}
}

// LoadPolicy loads YAML from path, filling missing defaults cleanly.
func LoadPolicy(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := DefaultPolicy()
	// Pre-populate SessionGrants defaults so older policy.yaml files without a session_grants
	// block inherit Enabled: true, while an explicit `enabled: false` in YAML still overrides it.
	raw := Policy{
		SessionGrants: p.SessionGrants,
	}
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("parse policy yaml %s: %w", path, err)
	}
	if raw.Version == 0 {
		raw.Version = 1
	}
	if raw.Mode == "" {
		raw.Mode = ModeEnforce
	}
	if raw.DefaultSSHTier == "" {
		raw.DefaultSSHTier = SSHTierUnknown
	}
	if raw.SSHHosts == nil {
		raw.SSHHosts = map[string]SSHHostPolicy{}
	}
	if raw.Classifier.Provider == "" {
		raw.Classifier = p.Classifier
	}
	if raw.Classifier.TimeoutSeconds <= 0 {
		raw.Classifier.TimeoutSeconds = 10
	}
	if raw.Classifier.MaxUserTurns <= 0 {
		raw.Classifier.MaxUserTurns = 6
	}
	if raw.Classifier.MaxPriorToolCalls <= 0 {
		raw.Classifier.MaxPriorToolCalls = 12
	}
	if raw.CircuitBreaker.MaxConsecutiveBlocks <= 0 {
		raw.CircuitBreaker.MaxConsecutiveBlocks = 3
	}
	if raw.CircuitBreaker.MaxSessionBlocks <= 0 {
		raw.CircuitBreaker.MaxSessionBlocks = 20
	}
	if raw.SessionGrants.TTLMinutes <= 0 {
		raw.SessionGrants.TTLMinutes = 240
	}
	if raw.SessionGrants.MaxGrantsPerSession <= 0 {
		raw.SessionGrants.MaxGrantsPerSession = 32
	}
	if len(raw.ProtectedBranches) == 0 {
		raw.ProtectedBranches = append([]string(nil), p.ProtectedBranches...)
	}
	return &raw, nil
}

// EffectiveProtectedBranches returns configured protected branch patterns (or built-in defaults).
func (p *Policy) EffectiveProtectedBranches() []string {
	if p != nil && len(p.ProtectedBranches) > 0 {
		return p.ProtectedBranches
	}
	return []string{"main", "master", "prod", "production"}
}

// SavePolicy writes policy atomically to path.
func SavePolicy(path string, p *Policy) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := yaml.Marshal(p)
	if err != nil {
		return err
	}
	header := "# agy-guard policy configuration (hot-reloaded automatically by agy-guard daemon)\n" +
		"# Manage easily via CLI:\n" +
		"#   agy-guard ssh sync | add <host> --tier compute|dev|prod --shell bash|powershell\n" +
		"#   agy-guard dir add <path> --access rw|ro\n" +
		"#   agy-guard mode shadow|enforce\n\n"
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(header), b...), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LookupSSHHost matches an SSH host alias or IP/hostname against exact keys,
// glob patterns (e.g. `dev-*`, `*.internal`), or configured HostName fields.
func (p *Policy) LookupSSHHost(host string) (string, SSHHostPolicy, bool) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "", SSHHostPolicy{Tier: p.DefaultSSHTier, Shell: ShellBash}, false
	}
	// Strip user@ prefix if caller passed user@host.
	if at := strings.LastIndex(h, "@"); at >= 0 {
		h = h[at+1:]
	}
	// Strip :port suffix if present (not IPv6).
	if strings.Count(h, ":") == 1 {
		h = h[:strings.Index(h, ":")]
	}

	// 1. Exact alias match (case-insensitive).
	for k, v := range p.SSHHosts {
		if strings.ToLower(k) == h {
			if v.Shell == "" {
				v.Shell = ShellBash
			}
			return k, v, true
		}
	}
	// 2. HostName / IP match.
	for k, v := range p.SSHHosts {
		if v.HostName != "" && strings.ToLower(v.HostName) == h {
			if v.Shell == "" {
				v.Shell = ShellBash
			}
			return k, v, true
		}
	}
	// 3. Glob match (deterministic sorted order, longest pattern first).
	keys := make([]string, 0, len(p.SSHHosts))
	for k := range p.SSHHosts {
		if strings.ContainsAny(k, "*?[") {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		if ok, _ := filepath.Match(strings.ToLower(k), h); ok {
			v := p.SSHHosts[k]
			if v.Shell == "" {
				v.Shell = ShellBash
			}
			return k, v, true
		}
	}
	return h, SSHHostPolicy{Tier: p.DefaultSSHTier, Shell: ShellBash}, false
}

// SyncSSHHosts imports any new Host entries from ~/.ssh/config into policy.SSHHosts
// using defaultTier for newly discovered hosts without overwriting existing entries.
func (p *Policy) SyncSSHHosts(sshConfigPath string, defaultTier SSHTier) ([]string, error) {
	hosts, err := ParseSSHConfig(sshConfigPath)
	if err != nil {
		return nil, err
	}
	if p.SSHHosts == nil {
		p.SSHHosts = map[string]SSHHostPolicy{}
	}
	if defaultTier == "" {
		defaultTier = SSHTierDev
	}
	var added []string
	for _, h := range hosts {
		if _, exists := p.SSHHosts[h.Alias]; exists {
			// Refresh hostname/user if blank.
			cur := p.SSHHosts[h.Alias]
			if cur.HostName == "" && h.HostName != "" {
				cur.HostName = h.HostName
			}
			if cur.User == "" && h.User != "" {
				cur.User = h.User
			}
			p.SSHHosts[h.Alias] = cur
			continue
		}
		shell := ShellBash
		low := strings.ToLower(h.Alias + " " + h.User)
		if strings.Contains(low, "win") || strings.Contains(low, "windows") {
			shell = ShellPowerShell
		}
		p.SSHHosts[h.Alias] = SSHHostPolicy{
			Tier:     defaultTier,
			Shell:    shell,
			HostName: h.HostName,
			User:     h.User,
			Notes:    "Synced from ~/.ssh/config",
		}
		added = append(added, h.Alias)
	}
	return added, nil
}

// Watcher hot-reloads policy.yaml whenever its mtime changes.
type Watcher struct {
	mu      sync.RWMutex
	path    string
	policy  *Policy
	modTime time.Time
}

func NewWatcher(path string) (*Watcher, error) {
	p, err := LoadPolicy(path)
	if err != nil {
		if os.IsNotExist(err) {
			p = DefaultPolicy()
			return &Watcher{path: path, policy: p}, nil
		}
		return nil, err
	}
	st, _ := os.Stat(path)
	var mt time.Time
	if st != nil {
		mt = st.ModTime()
	}
	return &Watcher{path: path, policy: p, modTime: mt}, nil
}

func (w *Watcher) Get() *Policy {
	w.mu.RLock()
	path := w.path
	mt := w.modTime
	cur := w.policy
	w.mu.RUnlock()

	st, err := os.Stat(path)
	if err != nil || st.ModTime().Equal(mt) {
		return cur
	}
	if next, err := LoadPolicy(path); err == nil {
		w.mu.Lock()
		w.policy = next
		w.modTime = st.ModTime()
		w.mu.Unlock()
		return next
	}
	return cur
}
