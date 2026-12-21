package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSSHHostLookupExactHostnameAndGlob(t *testing.T) {
	pol := DefaultPolicy()
	pol.SSHHosts["prod-box"] = SSHHostPolicy{Tier: SSHTierProd, Shell: ShellBash, HostName: "192.0.2.10", User: "admin"}
	pol.SSHHosts["dev-vm"] = SSHHostPolicy{Tier: SSHTierDev, Shell: ShellBash, HostName: "198.51.100.20", User: "ubuntu"}
	pol.SSHHosts["dev-*"] = SSHHostPolicy{Tier: SSHTierDev, Shell: ShellBash}
	pol.SSHHosts["gpu-node-*"] = SSHHostPolicy{Tier: SSHTierCompute, Shell: ShellBash}

	// 1. Exact match
	k, hp, ok := pol.LookupSSHHost("admin@prod-box")
	if !ok || k != "prod-box" || hp.Tier != SSHTierProd {
		t.Fatalf("expected prod-box prod, got k=%s hp=%+v ok=%v", k, hp, ok)
	}

	// 2. HostName / IP match
	k, hp, ok = pol.LookupSSHHost("198.51.100.20")
	if !ok || k != "dev-vm" || hp.Tier != SSHTierDev {
		t.Fatalf("expected IP match dev-vm, got k=%s hp=%+v ok=%v", k, hp, ok)
	}

	// 3. Glob match
	k, hp, ok = pol.LookupSSHHost("ubuntu@gpu-node-04")
	if !ok || k != "gpu-node-*" || hp.Tier != SSHTierCompute {
		t.Fatalf("expected glob match gpu-node-*, got k=%s hp=%+v ok=%v", k, hp, ok)
	}

	// 4. Unknown host
	_, hp, ok = pol.LookupSSHHost("random-box")
	if ok || hp.Tier != SSHTierUnknown {
		t.Fatalf("expected unknown host, got hp=%+v ok=%v", hp, ok)
	}
}

func TestSyncSSHConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "ssh_config")
	content := `
Host *
  ServerAliveInterval 30

Host prod-box
  HostName 192.0.2.10
  User admin

Host brand-new-gpu
  HostName 203.0.113.9
  User ubuntu

Host win-build-01
  HostName 203.0.113.10
  User Admin
`
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy()
	pol.SSHHosts["prod-box"] = SSHHostPolicy{Tier: SSHTierProd, Shell: ShellBash}

	added, err := pol.SyncSSHHosts(cfg, SSHTierDev)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 2 {
		t.Fatalf("expected 2 new hosts imported, got %v", added)
	}
	if pol.SSHHosts["prod-box"].Tier != SSHTierProd {
		t.Fatalf("sync must not overwrite existing host tier")
	}
	if pol.SSHHosts["brand-new-gpu"].Shell != ShellBash {
		t.Fatalf("expected bash shell for brand-new-gpu")
	}
	if pol.SSHHosts["win-build-01"].Shell != ShellPowerShell {
		t.Fatalf("expected powershell heuristic for win-build-01, got %s", pol.SSHHosts["win-build-01"].Shell)
	}
}

func TestLoadPolicySessionGrantsDefaultsAndExplicitDisable(t *testing.T) {
	dir := t.TempDir()

	// Legacy policy.yaml without a session_grants section must inherit Enabled=true and default TTL/cap.
	legacyPath := filepath.Join(dir, "legacy.yaml")
	legacyYAML := "version: 1\nmode: enforce\n"
	if err := os.WriteFile(legacyPath, []byte(legacyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyPol, err := LoadPolicy(legacyPath)
	if err != nil {
		t.Fatalf("LoadPolicy legacy failed: %v", err)
	}
	if !legacyPol.SessionGrants.Enabled || legacyPol.SessionGrants.TTLMinutes != 240 || legacyPol.SessionGrants.MaxGrantsPerSession != 32 {
		t.Fatalf("expected legacy policy to inherit default session_grants, got %+v", legacyPol.SessionGrants)
	}

	// Explicit enabled: false must be respected.
	disabledPath := filepath.Join(dir, "disabled.yaml")
	disabledYAML := "version: 1\nmode: enforce\nsession_grants:\n  enabled: false\n  ttl_minutes: 60\n"
	if err := os.WriteFile(disabledPath, []byte(disabledYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	disabledPol, err := LoadPolicy(disabledPath)
	if err != nil {
		t.Fatalf("LoadPolicy disabled failed: %v", err)
	}
	if disabledPol.SessionGrants.Enabled || disabledPol.SessionGrants.TTLMinutes != 60 || disabledPol.SessionGrants.MaxGrantsPerSession != 32 {
		t.Fatalf("unexpected disabled session_grants: %+v", disabledPol.SessionGrants)
	}
}
