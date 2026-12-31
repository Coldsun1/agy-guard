package ast

import (
	"strings"

	"agy-guard/internal/config"
)

const maxUnwrapDepth = 4

// Analyzer combines the warm PowerShell 5.1 worker, Bash AST parser, and recursive wrapper/SSH unwrapper.
type Analyzer struct {
	ps *PowerShellWorker
}

func NewAnalyzer() *Analyzer {
	return &Analyzer{ps: NewPowerShellWorker()}
}

func (a *Analyzer) Close() {
	if a.ps != nil {
		a.ps.Close()
	}
}

// Analyze parses a shell command in the given dialect and recursively unwraps ssh, scp/rsync,
// nested shells (bash -c, cmd /c, powershell -c/-enc, wsl, docker exec), wrapper binaries,
// and inline scripts (python -c, node -e).
func (a *Analyzer) Analyze(raw string, dialect ShellDialect, pol *config.Policy) ParseResult {
	return a.analyzeAt(raw, dialect, "local", 0, pol)
}

func (a *Analyzer) analyzeAt(raw string, dialect ShellDialect, hostContext string, depth int, pol *config.Policy) ParseResult {
	var res ParseResult
	switch dialect {
	case DialectBash:
		res = ParseBash(raw, hostContext, depth)
	default:
		res = a.ps.Parse(raw, hostContext, depth)
	}
	if depth >= maxUnwrapDepth {
		return res
	}

	var expanded []Atom
	for i := range res.Atoms {
		atom := res.Atoms[i]
		children, obf, sub, pipeShell, parseErr := a.unwrapAtom(&atom, pol)
		expanded = append(expanded, atom)
		expanded = append(expanded, children...)
		if obf {
			res.HasObfuscation = true
		}
		if sub {
			res.HasSubshell = true
		}
		if pipeShell {
			res.HasPipeToShell = true
		}
		if parseErr != "" && res.ParseError == "" {
			res.ParseError = parseErr
		}
	}
	res.Atoms = expanded
	return res
}

func (a *Analyzer) unwrapAtom(atom *Atom, pol *config.Policy) ([]Atom, bool, bool, bool, string) {
	bin := atom.Binary
	args := atom.Args
	var children []Atom
	var obf, sub, pipeShell bool
	var parseErr string

	mergeChild := func(child ParseResult, wrapper string) {
		if child.HasObfuscation {
			obf = true
		}
		if child.HasSubshell {
			sub = true
		}
		if child.HasPipeToShell {
			pipeShell = true
		}
		if child.ParseError != "" && parseErr == "" {
			parseErr = child.ParseError
		}
		for _, ca := range child.Atoms {
			if wrapper != "" && ca.Wrapper == "" {
				ca.Wrapper = wrapper
			}
			children = append(children, ca)
		}
	}

	switch bin {
	case "ssh":
		sshCall := parseSSHArgs(args)
		atom.SSH = sshCall
		if sshCall != nil && sshCall.RemoteCommand != "" {
			// Determine remote shell dialect from policy.yaml for this SSH host.
			remoteDialect := DialectBash
			if pol != nil && sshCall.Host != "" {
				_, hp, _ := pol.LookupSSHHost(sshCall.Host)
				if hp.Shell == config.ShellPowerShell {
					remoteDialect = DialectPowerShell
				}
			}
			child := a.analyzeAt(sshCall.RemoteCommand, remoteDialect, sshCall.Host, atom.Depth+1, pol)
			mergeChild(child, "ssh")
		}

	case "scp", "rsync", "sftp":
		atom.SSH = parseTransferArgs(bin, args)

	case "bash", "sh", "zsh", "dash", "ksh":
		if script := extractFlagValue(args, "-c", "-lc", "-ic", "-ec", "-xc"); script != "" {
			atom.InlineScript = &InlineScript{Interpreter: bin, Code: script}
			child := a.analyzeAt(script, DialectBash, atom.HostContext, atom.Depth+1, pol)
			mergeChild(child, bin)
		}

	case "powershell", "pwsh":
		if enc := extractPSFlagValue(args, "-encodedcommand", "-enc", "-ec", "-e"); enc != "" {
			obf = true
			decoded, err := DecodePSUTF16LE(enc)
			if err != nil {
				parseErr = "failed to decode PowerShell -EncodedCommand"
			} else {
				atom.InlineScript = &InlineScript{Interpreter: bin, Code: decoded, Encoded: true}
				child := a.analyzeAt(decoded, DialectPowerShell, atom.HostContext, atom.Depth+1, pol)
				mergeChild(child, bin+"-enc")
			}
		} else if script := extractPSFlagValue(args, "-command", "-c"); script != "" && script != "-" {
			atom.InlineScript = &InlineScript{Interpreter: bin, Code: script}
			child := a.analyzeAt(script, DialectPowerShell, atom.HostContext, atom.Depth+1, pol)
			mergeChild(child, bin)
		}

	case "cmd":
		if script := extractCmdSlashC(args); script != "" {
			atom.InlineScript = &InlineScript{Interpreter: "cmd", Code: script}
			// Parse simple cmd payloads using bash tokenizer as structural approximation + keep raw script.
			child := a.analyzeAt(script, DialectBash, atom.HostContext, atom.Depth+1, pol)
			mergeChild(child, "cmd")
		}

	case "wsl":
		if inner := extractWSLInner(args); inner != "" {
			child := a.analyzeAt(inner, DialectBash, atom.HostContext, atom.Depth+1, pol)
			mergeChild(child, "wsl")
		}

	case "docker", "podman":
		if len(args) >= 3 && strings.ToLower(args[0]) == "exec" {
			if inner := extractDockerExecInner(args[1:]); inner != "" {
				child := a.analyzeAt(inner, DialectBash, atom.HostContext, atom.Depth+1, pol)
				mergeChild(child, bin+"_exec")
			}
		}

	case "sudo", "env", "nohup", "nice", "timeout", "command", "time":
		if inner := unwrapPrefixBinary(bin, args); inner != "" {
			child := a.analyzeAt(inner, atom.Dialect, atom.HostContext, atom.Depth+1, pol)
			mergeChild(child, bin)
		}

	case "python", "python3", "py", "node", "bun", "deno", "perl", "ruby", "php":
		flags := []string{"-c"}
		if bin == "node" || bin == "bun" || bin == "perl" || bin == "ruby" {
			flags = []string{"-e", "-p"}
		} else if bin == "php" {
			flags = []string{"-r"}
		}
		if code := extractFlagValue(args, flags...); code != "" {
			atom.InlineScript = &InlineScript{Interpreter: bin, Code: code}
		}
	}

	return children, obf, sub, pipeShell, parseErr
}

// OpenSSH option flags that consume a following argument.
var sshValueFlags = map[string]bool{
	"-b": true, "-c": true, "-D": true, "-E": true, "-e": true, "-F": true,
	"-I": true, "-i": true, "-J": true, "-L": true, "-l": true, "-m": true,
	"-O": true, "-o": true, "-p": true, "-Q": true, "-R": true, "-S": true,
	"-W": true, "-w": true,
}

func parseSSHArgs(args []string) *SSHCall {
	call := &SSHCall{Tool: "ssh", Direction: "exec"}
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if strings.HasPrefix(a, "-") && len(a) >= 2 {
			flag := a[:2]
			if flag == "-L" || flag == "-R" || flag == "-D" || flag == "-W" {
				call.PortForward = true
			}
			if flag == "-o" {
				var optVal string
				if len(a) > 2 {
					optVal = a[2:]
				} else if i+1 < len(args) {
					optVal = args[i+1]
				}
				low := strings.ToLower(optVal)
				if strings.Contains(low, "proxycommand") || strings.Contains(low, "localcommand") {
					call.ProxyCommand = true
				}
			}
			if flag == "-l" {
				if len(a) > 2 {
					call.User = a[2:]
				} else if i+1 < len(args) {
					call.User = args[i+1]
				}
			}
			if sshValueFlags[flag] {
				if len(a) == 2 {
					i += 2
				} else {
					i++
				}
				continue
			}
			i++
			continue
		}
		// First non-flag token is [user@]destination.
		dest := strings.Trim(a, `"'`)
		if at := strings.LastIndex(dest, "@"); at >= 0 {
			call.User = dest[:at]
			call.Host = dest[at+1:]
		} else {
			call.Host = dest
		}
		i++
		if i < len(args) {
			call.RemoteCommand = strings.TrimSpace(strings.Join(args[i:], " "))
		}
		break
	}
	return call
}

func parseTransferArgs(tool string, args []string) *SSHCall {
	call := &SSHCall{Tool: tool}
	var positionals []string
	skipNext := false
	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(a, "-") {
			if a == "-P" || a == "-p" || a == "-i" || a == "-F" || a == "-o" || a == "-e" || a == "-J" || a == "-c" || a == "-l" {
				skipNext = true
			}
			continue
		}
		positionals = append(positionals, strings.Trim(a, `"'`))
	}
	var remoteSides []int
	for idx, p := range positionals {
		// Distinguish Windows drive letter (C:\...) from remote host:path.
		if isRemoteSpec(p) {
			remoteSides = append(remoteSides, idx)
			colon := strings.Index(p, ":")
			hostPart := p[:colon]
			pathPart := p[colon+1:]
			if at := strings.LastIndex(hostPart, "@"); at >= 0 {
				call.User = hostPart[:at]
				call.Host = hostPart[at+1:]
			} else {
				call.Host = hostPart
			}
			call.RemotePaths = append(call.RemotePaths, pathPart)
		} else {
			call.LocalPaths = append(call.LocalPaths, p)
		}
	}
	if len(remoteSides) >= 2 {
		call.Direction = "remote_copy"
	} else if len(remoteSides) == 1 && len(positionals) >= 2 {
		if remoteSides[0] == len(positionals)-1 {
			call.Direction = "upload"
		} else {
			call.Direction = "download"
		}
	}
	return call
}

func isRemoteSpec(p string) bool {
	colon := strings.Index(p, ":")
	if colon <= 1 {
		// index 1 is a Windows drive letter like C:\foo
		return false
	}
	host := p[:colon]
	if strings.ContainsAny(host, `/\`) {
		return false
	}
	return true
}

func extractFlagValue(args []string, flags ...string) string {
	for i := 0; i < len(args); i++ {
		for _, f := range flags {
			if args[i] == f && i+1 < len(args) {
				return args[i+1]
			}
		}
	}
	return ""
}

func extractPSFlagValue(args []string, flags ...string) string {
	for i := 0; i < len(args); i++ {
		al := strings.ToLower(args[i])
		for _, f := range flags {
			if al == f && i+1 < len(args) {
				// For -Command, PowerShell joins remaining tokens if unquoted.
				if f == "-command" || f == "-c" {
					return strings.Join(args[i+1:], " ")
				}
				return args[i+1]
			}
			if strings.HasPrefix(al, f+":") {
				return args[i][len(f)+1:]
			}
		}
	}
	return ""
}

func extractCmdSlashC(args []string) string {
	for i := 0; i < len(args); i++ {
		al := strings.ToLower(args[i])
		if al == "/c" || al == "/k" {
			if i+1 < len(args) {
				return strings.Join(args[i+1:], " ")
			}
		}
	}
	return ""
}

func extractWSLInner(args []string) string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" || a == "-e" || a == "--exec" {
			if i+1 < len(args) {
				return strings.Join(args[i+1:], " ")
			}
			return ""
		}
		if a == "-d" || a == "--distribution" || a == "-u" || a == "--user" || a == "--cd" {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") {
			i++
			continue
		}
		return strings.Join(args[i:], " ")
	}
	return ""
}

func extractDockerExecInner(args []string) string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "-e" || a == "--env" || a == "-u" || a == "--user" || a == "-w" || a == "--workdir" || a == "--env-file" {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") {
			i++
			continue
		}
		// args[i] is container name; args[i+1:] is the command executed inside the container.
		if i+1 < len(args) {
			return strings.Join(args[i+1:], " ")
		}
		return ""
	}
	return ""
}

func unwrapPrefixBinary(bin string, args []string) string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if strings.HasPrefix(a, "-") {
			// Skip flag values for common wrappers (sudo -u user, timeout -s SIG 10, env -u VAR).
			if (bin == "sudo" && (a == "-u" || a == "-g" || a == "-C" || a == "-h")) ||
				(bin == "env" && (a == "-u" || a == "-C")) ||
				(bin == "timeout" && (a == "-k" || a == "-s")) ||
				(bin == "nice" && a == "-n") {
				i += 2
				continue
			}
			i++
			continue
		}
		if bin == "env" && strings.Contains(a, "=") {
			i++
			continue
		}
		if bin == "timeout" && i == 0 {
			// First positional of timeout is duration.
			i++
			continue
		}
		break
	}
	if i < len(args) {
		return strings.Join(args[i:], " ")
	}
	return ""
}
