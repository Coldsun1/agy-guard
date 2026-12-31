package ipc

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"agy-guard/internal/config"
	"agy-guard/internal/engine"
	"agy-guard/internal/protocol"
)

// DaemonInfo is written atomically to ~/.gemini/config/agy-guard/daemon.json with 0600 perms.
type DaemonInfo struct {
	Addr      string `json:"addr"`
	Token     string `json:"token"`
	PID       int    `json:"pid"`
	StartedAt string `json:"started_at"`
}

// RPCRequest is sent over localhost TCP from the thin agy-guard CLI shim to agy-guard daemon.
type RPCRequest struct {
	Token          string              `json:"token"`
	Action         string              `json:"action"` // ping | pre | post | status | shutdown | grants | grants_clear
	HookInput      *protocol.HookInput `json:"hook_input,omitempty"`
	ConversationID string              `json:"conversation_id,omitempty"`
}

// RPCResponse is returned by agy-guard daemon.
type RPCResponse struct {
	OK      bool                        `json:"ok"`
	Error   string                      `json:"error,omitempty"`
	Report  *engine.EvalReport          `json:"report,omitempty"`
	Status  *DaemonStatus               `json:"status,omitempty"`
	Grants  []engine.ConversationGrants `json:"grants,omitempty"`
	Cleared int                         `json:"cleared,omitempty"`
}

// DaemonStatus reports runtime health for `agy-guard status`.
type DaemonStatus struct {
	PID             int    `json:"pid"`
	Addr            string `json:"addr"`
	UptimeSec       int64  `json:"uptime_sec"`
	Mode            string `json:"mode"`
	PolicyPath      string `json:"policy_path"`
	ClassifierState string `json:"classifier_state"`
	FastModel       string `json:"fast_model"`
	SSHHostCount    int    `json:"ssh_host_count"`
	TrustedDirCount int    `json:"trusted_dir_count"`
	ActiveGrants    int    `json:"active_grants"`
}

func DaemonInfoPath() string {
	return filepath.Join(config.DefaultInstallDir(), "daemon.json")
}

func LoadDaemonInfo() (*DaemonInfo, error) {
	b, err := os.ReadFile(DaemonInfoPath())
	if err != nil {
		return nil, err
	}
	var info DaemonInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

func SaveDaemonInfo(info DaemonInfo) error {
	p := DaemonInfoPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func GenerateToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Call sends one JSON line RPC request to the running daemon.
func Call(info *DaemonInfo, req RPCRequest, timeout time.Duration) (RPCResponse, error) {
	if info == nil || info.Addr == "" {
		return RPCResponse{}, fmt.Errorf("daemon not running")
	}
	req.Token = info.Token
	conn, err := net.DialTimeout("tcp", info.Addr, 400*time.Millisecond)
	if err != nil {
		return RPCResponse{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	b, err := json.Marshal(req)
	if err != nil {
		return RPCResponse{}, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return RPCResponse{}, err
	}
	rd := bufio.NewReaderSize(conn, 256*1024)
	line, err := rd.ReadBytes('\n')
	if err != nil {
		return RPCResponse{}, err
	}
	var resp RPCResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return RPCResponse{}, err
	}
	return resp, nil
}

// PingDaemon performs a fast, lock-free liveness check against the running daemon.
func PingDaemon(info *DaemonInfo, timeout time.Duration) bool {
	if info == nil || info.Addr == "" {
		return false
	}
	resp, err := Call(info, RPCRequest{Action: "ping"}, timeout)
	return err == nil && resp.OK
}

// EnsureDaemon connects to an existing daemon using a lock-free ping; if unavailable,
// acquires a per-user startup mutex so concurrent subagent hooks spawn strictly ONE
// detached `agy-guard daemon` instead of racing and leaking orphan processes.
func EnsureDaemon(policyPath string) (*DaemonInfo, error) {
	if info, err := LoadDaemonInfo(); err == nil {
		if PingDaemon(info, 500*time.Millisecond) {
			return info, nil
		}
	}

	unlock, _ := AcquireStartupLock(5 * time.Second)
	defer unlock()

	// Double-check inside the startup lock in case a sibling hook just started the daemon.
	if info, err := LoadDaemonInfo(); err == nil {
		if PingDaemon(info, 500*time.Millisecond) {
			return info, nil
		}
	}

	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{"daemon"}
	if policyPath != "" {
		args = append(args, "--policy", policyPath)
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000 | 0x00000008, // CREATE_NO_WINDOW | DETACHED_PROCESS
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	_ = cmd.Process.Release()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(60 * time.Millisecond)
		if info, err := LoadDaemonInfo(); err == nil {
			if PingDaemon(info, 400*time.Millisecond) {
				return info, nil
			}
		}
	}
	return nil, fmt.Errorf("daemon did not become ready within 3s")
}
