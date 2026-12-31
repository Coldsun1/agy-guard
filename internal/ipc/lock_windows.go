//go:build windows

package ipc

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"agy-guard/internal/config"
)

func daemonMutexName(suffix string) string {
	dir := strings.ToLower(config.DefaultInstallDir())
	sum := sha256.Sum256([]byte(dir))
	return `Local\agy-guard-` + suffix + `-` + hex.EncodeToString(sum[:8])
}

// AcquireStartupLock serializes EnsureDaemon across concurrent hooks so a burst of
// parallel subagents spawns strictly ONE daemon instead of racing to spawn dozens.
func AcquireStartupLock(timeout time.Duration) (func(), bool) {
	ptr, err := windows.UTF16PtrFromString(daemonMutexName("init"))
	if err != nil {
		return func() {}, false
	}
	h, err := windows.CreateMutex(nil, false, ptr)
	if h == 0 {
		return func() {}, false
	}
	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 5000
	}
	ev, waitErr := windows.WaitForSingleObject(h, ms)
	if waitErr != nil || (ev != windows.WAIT_OBJECT_0 && ev != windows.WAIT_ABANDONED) {
		_ = windows.CloseHandle(h)
		return func() {}, false
	}
	return func() {
		_ = windows.ReleaseMutex(h)
		_ = windows.CloseHandle(h)
	}, true
}

// AcquireDaemonSingleton ensures strictly ONE `agy-guard daemon` runs per install dir.
// If another daemon already holds the kernel mutex, returns (nil, false).
func AcquireDaemonSingleton() (func(), bool) {
	ptr, err := windows.UTF16PtrFromString(daemonMutexName("live"))
	if err != nil {
		return func() {}, true
	}
	h, err := windows.CreateMutex(nil, false, ptr)
	if h == 0 {
		return func() {}, true
	}
	if err == windows.ERROR_ALREADY_EXISTS {
		_ = windows.CloseHandle(h)
		return nil, false
	}
	return func() {
		_ = windows.CloseHandle(h)
	}, true
}
