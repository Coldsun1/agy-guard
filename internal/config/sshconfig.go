package config

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// SSHConfigHost holds parsed metadata for a Host block from ~/.ssh/config.
type SSHConfigHost struct {
	Alias     string
	HostName  string
	User      string
	Port      string
	ProxyJump string
}

// ParseSSHConfig reads ~/.ssh/config (or custom path) and extracts concrete Host entries
// (skipping wildcard-only entries like `Host *`).
func ParseSSHConfig(path string) ([]SSHConfigHost, error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(home, ".ssh", "config")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var hosts []SSHConfigHost
	var active []int

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline comments only outside quotes.
		key, val := splitSSHDirective(line)
		if key == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "host":
			active = active[:0]
			for _, tok := range strings.Fields(val) {
				if tok == "*" || strings.HasPrefix(tok, "!") {
					continue
				}
				hosts = append(hosts, SSHConfigHost{Alias: tok})
				active = append(active, len(hosts)-1)
			}
		case "hostname":
			for _, idx := range active {
				if hosts[idx].HostName == "" {
					hosts[idx].HostName = trimQuotes(val)
				}
			}
		case "user":
			for _, idx := range active {
				if hosts[idx].User == "" {
					hosts[idx].User = trimQuotes(val)
				}
			}
		case "port":
			for _, idx := range active {
				if hosts[idx].Port == "" {
					hosts[idx].Port = trimQuotes(val)
				}
			}
		case "proxyjump":
			for _, idx := range active {
				if hosts[idx].ProxyJump == "" {
					hosts[idx].ProxyJump = trimQuotes(val)
				}
			}
		}
	}
	return hosts, scanner.Err()
}

func splitSSHDirective(line string) (string, string) {
	// SSH config supports both `Key Value` and `Key=Value`.
	idx := strings.IndexAny(line, " \t=")
	if idx <= 0 {
		return "", ""
	}
	key := strings.TrimSpace(line[:idx])
	val := strings.TrimSpace(line[idx+1:])
	val = strings.TrimLeft(val, "= \t")
	return key, val
}

func trimQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
