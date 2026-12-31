package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLogRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	l := NewLogger(logPath)
	l.maxBytes = 512 // small threshold for deterministic rotation test

	for i := 0; i < 8; i++ {
		l.Log(Entry{
			Event:   "pre_tool_use",
			Summary: strings.Repeat("x", 100),
			Rule:    "rules.test",
		})
	}

	backupPath := logPath + ".1"
	stBackup, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("expected rotated backup file %s to exist: %v", backupPath, err)
	}
	if stBackup.Size() < 512 {
		t.Fatalf("expected rotated backup size >= 512 bytes, got %d", stBackup.Size())
	}

	stActive, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("expected active audit log %s to exist: %v", logPath, err)
	}
	if stActive.Size() == 0 {
		t.Fatalf("expected active audit log to be non-empty after rotation")
	}

	entries, err := ReadTail(logPath, 50)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected valid JSONL entries in rotated active log, got len=%d err=%v", len(entries), err)
	}
}
