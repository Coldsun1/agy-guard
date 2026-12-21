package pathzone

import (
	"os"
	"path/filepath"
	"testing"

	"agy-guard/internal/config"
)

func TestPathZoneClassificationAndTraversal(t *testing.T) {
	base := t.TempDir()
	wsDir := filepath.Join(base, "workspace")
	trustedRW := filepath.Join(base, "trusted-rw")
	trustedRO := filepath.Join(base, "trusted-ro")
	protectedSub := filepath.Join(trustedRO, "managed-store")

	pol := config.DefaultPolicy()
	pol.TrustedDirs = append(pol.TrustedDirs,
		config.TrustedDir{Path: trustedRW, Access: "rw"},
		config.TrustedDir{Path: trustedRO, Access: "ro"},
	)
	pol.ProtectedPaths = append(pol.ProtectedPaths, protectedSub)
	ws := []string{wsDir}
	home, _ := os.UserHomeDir()

	// 1. Path traversal attempting to reach ~/.ssh/id_rsa must classify as meta_protected
	trav := filepath.Join(home, "Desktop", "..", ".ssh", "id_rsa")
	z, _ := Classify(trav, wsDir, ws, pol)
	if z != ZoneMetaProtected {
		t.Fatalf("expected traversal to ~/.ssh/id_rsa to be meta_protected, got %s", z)
	}

	// 2. Trusted RO directory vs protected subdir
	zSub, _ := Classify(filepath.Join(protectedSub, "notes.txt"), wsDir, ws, pol)
	if zSub != ZoneMetaProtected {
		t.Fatalf("expected protected subdir to be meta_protected, got %s", zSub)
	}
	zRoot, _ := Classify(filepath.Join(trustedRO, "tool.cmd"), wsDir, ws, pol)
	if zRoot != ZoneTrustedRO {
		t.Fatalf("expected trusted RO dir to be trusted_ro, got %s", zRoot)
	}

	// 3. Trusted RW out-of-workspace project
	zProj, _ := Classify(filepath.Join(trustedRW, "foo", "main.go"), wsDir, ws, pol)
	if zProj != ZoneTrustedRW {
		t.Fatalf("expected trusted RW dir to be trusted_rw, got %s", zProj)
	}

	// 4. .env vs .env.example
	zEnv, _ := Classify(filepath.Join(trustedRW, "foo", ".env"), wsDir, ws, pol)
	if zEnv != ZoneSensitive {
		t.Fatalf("expected .env to be sensitive, got %s", zEnv)
	}
	zEnvEx, _ := Classify(filepath.Join(trustedRW, "foo", ".env.example"), wsDir, ws, pol)
	if zEnvEx != ZoneTrustedRW {
		t.Fatalf("expected .env.example to NOT be sensitive, got %s", zEnvEx)
	}
}
