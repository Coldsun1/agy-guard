package ast

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
)

// PowerShellWorker maintains a warm persistent Windows PowerShell 5.1 child process
// that parses commands with .NET's native [System.Management.Automation.Language.Parser]::ParseInput()
// in ~2-5ms with CREATE_NO_WINDOW (zero console flashes).
type PowerShellWorker struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
}

type psWorkerResponse struct {
	Errors      []string     `json:"errors"`
	Commands    []psCommand  `json:"commands"`
	DotNetCalls []string     `json:"dotnet_calls"`
	HasSubexpr  bool         `json:"has_subexpr"`
	HasDynamic  bool         `json:"has_dynamic"`
	PipeToShell bool         `json:"pipe_to_shell"`
}

type psCommand struct {
	Raw       string       `json:"raw"`
	Name      string       `json:"name"`
	Args      []string     `json:"args"`
	Dynamic   bool         `json:"dynamic"`
	Redirects []psRedirect `json:"redirects"`
}

type psRedirect struct {
	Op     string `json:"op"`
	Target string `json:"target"`
}

// Embedded PowerShell 5.1 AST inspection loop.
// Security invariant: Parser::ParseInput ONLY parses syntax; it NEVER executes input code!
const psWorkerScript = `
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
while (($line = [Console]::In.ReadLine()) -ne $null) {
    if ($line -eq '__EXIT__') { break }
    try {
        $bytes = [Convert]::FromBase64String($line)
        $code = [System.Text.Encoding]::UTF8.GetString($bytes)
        $tokens = $null
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$parseErrors)

        $errList = @()
        if ($parseErrors) {
            foreach ($e in $parseErrors) { $errList += $e.Message }
        }

        $hasSubexpr = ($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.SubExpressionAst] -or $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }, $true).Count -gt 0)
        $hasDynamic = $false
        $pipeToShell = $false

        # Detect pipelines feeding into Invoke-Expression / iex / powershell / pwsh / cmd
        $pipes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.PipelineAst] }, $true)
        foreach ($p in $pipes) {
            if ($p.PipelineElements.Count -ge 2) {
                for ($idx = 1; $idx -lt $p.PipelineElements.Count; $idx++) {
                    $el = $p.PipelineElements[$idx]
                    if ($el -is [System.Management.Automation.Language.CommandAst]) {
                        $cn = $el.GetCommandName()
                        if ($cn -and ($cn.ToLower() -in @('iex','invoke-expression','powershell','powershell.exe','pwsh','pwsh.exe','cmd','cmd.exe','sh','bash'))) {
                            $pipeToShell = $true
                        }
                    }
                }
            }
        }

        # Detect .NET static/instance method invocations (e.g. [System.IO.File]::Delete, Net.WebClient)
        $dotNet = @()
        $invokes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)
        foreach ($inv in $invokes) {
            $t = $inv.Expression.Extent.Text
            $m = $inv.Member.Extent.Text
            $dotNet += "$t::$m"
        }

        $cmds = @()
        $cmdAsts = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
        foreach ($c in $cmdAsts) {
            $name = $c.GetCommandName()
            $isDyn = $false
            if ([string]::IsNullOrEmpty($name)) {
                $isDyn = $true
                $hasDynamic = $true
                if ($c.CommandElements.Count -gt 0) {
                    $name = $c.CommandElements[0].Extent.Text
                }
            }
            if ($c.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Ampersand -or $c.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot) {
                if ($c.CommandElements.Count -gt 0 -and -not ($c.CommandElements[0] -is [System.Management.Automation.Language.StringConstantExpressionAst])) {
                    $isDyn = $true
                    $hasDynamic = $true
                }
            }
            $argsList = @()
            for ($i = 1; $i -lt $c.CommandElements.Count; $i++) {
                $el = $c.CommandElements[$i]
                if ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    $argsList += [string]$el.Value
                } elseif ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
                    $pTxt = '-' + $el.ParameterName
                    if ($el.Argument -ne $null) {
                        $argsList += ($pTxt + ':' + $el.Argument.Extent.Text)
                    } else {
                        $argsList += $pTxt
                    }
                } else {
                    $argsList += $el.Extent.Text
                }
            }
            $redirs = @()
            foreach ($r in $c.Redirections) {
                if ($r -is [System.Management.Automation.Language.FileRedirectionAst]) {
                    $op = if ($r.Append) { '>>' } else { '>' }
                    $redirs += @{ op = $op; target = $r.Location.Extent.Text }
                }
            }
            $cmds += @{
                raw = $c.Extent.Text
                name = [string]$name
                args = $argsList
                dynamic = $isDyn
                redirects = $redirs
            }
        }

        $resp = @{
            errors = $errList
            commands = $cmds
            dotnet_calls = $dotNet
            has_subexpr = $hasSubexpr
            has_dynamic = $hasDynamic
            pipe_to_shell = $pipeToShell
        }
        $json = $resp | ConvertTo-Json -Depth 6 -Compress
        [Console]::Out.WriteLine($json)
        [Console]::Out.Flush()
    } catch {
        $errResp = @{ errors = @($_.Exception.Message); commands = @(); dotnet_calls = @(); has_subexpr = $false; has_dynamic = $true; pipe_to_shell = $false } | ConvertTo-Json -Compress
        [Console]::Out.WriteLine($errResp)
        [Console]::Out.Flush()
    }
}
`

// NewPowerShellWorker allocates a lazy-started PowerShell AST worker.
func NewPowerShellWorker() *PowerShellWorker {
	return &PowerShellWorker{}
}

func (w *PowerShellWorker) ensureStarted() error {
	if w.cmd != nil && w.cmd.Process != nil && w.cmd.ProcessState == nil {
		return nil
	}
	encoded := encodePSUTF16LE(psWorkerScript)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-NoLogo", "-EncodedCommand", encoded)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	w.cmd = cmd
	w.stdin = stdin
	w.stdout = bufio.NewReaderSize(stdout, 256*1024)
	return nil
}

// Close shuts down the persistent PowerShell parser worker cleanly.
func (w *PowerShellWorker) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.resetLocked()
}

func (w *PowerShellWorker) resetLocked() {
	if w.stdin != nil {
		_, _ = io.WriteString(w.stdin, "__EXIT__\n")
		_ = w.stdin.Close()
		w.stdin = nil
	}
	if w.cmd != nil && w.cmd.Process != nil {
		_ = w.cmd.Process.Kill()
		_, _ = w.cmd.Process.Wait()
	}
	w.cmd = nil
	w.stdout = nil
}

// Parse uses the persistent PowerShell 5.1 AST parser to decompose a PowerShell command string.
func (w *PowerShellWorker) Parse(raw, hostContext string, depth int) ParseResult {
	res := ParseResult{
		Raw:     raw,
		Dialect: DialectPowerShell,
	}
	if hostContext == "" {
		hostContext = "local"
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return res
	}

	// Quick obfuscation detectors (backtick-obfuscated cmdlet names like `r`m, char-join, -enc).
	if hasPSBacktickObfuscation(trimmed) {
		res.HasObfuscation = true
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if err := w.ensureStarted(); err != nil {
		res.ParseError = fmt.Sprintf("powershell ast worker start failed: %v", err)
		return res
	}

	payload := base64.StdEncoding.EncodeToString([]byte(trimmed)) + "\n"
	if _, err := io.WriteString(w.stdin, payload); err != nil {
		w.resetLocked()
		if err2 := w.ensureStarted(); err2 != nil {
			res.ParseError = fmt.Sprintf("powershell ast worker restart failed: %v", err2)
			return res
		}
		if _, err3 := io.WriteString(w.stdin, payload); err3 != nil {
			w.resetLocked()
			res.ParseError = fmt.Sprintf("powershell ast write failed: %v", err3)
			return res
		}
	}

	// Read response with a strict deadline so a wedged worker can never stall the hook.
	type readResult struct {
		line string
		err  error
	}
	ch := make(chan readResult, 1)
	go func() {
		l, e := w.stdout.ReadString('\n')
		ch <- readResult{l, e}
	}()

	var line string
	select {
	case rr := <-ch:
		if rr.err != nil {
			w.resetLocked()
			res.ParseError = fmt.Sprintf("powershell ast read failed: %v", rr.err)
			return res
		}
		line = strings.TrimSpace(rr.line)
	case <-time.After(3 * time.Second):
		w.resetLocked()
		res.ParseError = "powershell ast worker timed out"
		return res
	}

	var parsed psWorkerResponse
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		res.ParseError = fmt.Sprintf("powershell ast json decode failed: %v", err)
		return res
	}
	if len(parsed.Errors) > 0 {
		res.ParseError = strings.Join(parsed.Errors, "; ")
	}
	res.HasSubshell = parsed.HasSubexpr
	res.HasPipeToShell = parsed.PipeToShell
	res.DotNetCalls = parsed.DotNetCalls

	for _, c := range parsed.Commands {
		orig := strings.TrimSpace(c.Name)
		norm := normalizePSCommand(orig)
		var redirs []Redirect
		for _, r := range c.Redirects {
			redirs = append(redirs, Redirect{
				Op:     r.Op,
				Target: strings.Trim(r.Target, `"'`),
				Write:  true,
			})
		}
		isDyn := c.Dynamic || norm == "invoke-expression" || norm == "invoke-command"
		atom := Atom{
			Raw:            c.Raw,
			Dialect:        DialectPowerShell,
			Binary:         norm,
			OrigBinary:     orig,
			Args:           c.Args,
			Redirects:      redirs,
			HasDynamicExec: isDyn,
			HostContext:    hostContext,
			Depth:          depth,
			DotNetCalls:    parsed.DotNetCalls,
		}
		if norm == "invoke-expression" {
			res.HasObfuscation = true
		}
		res.Atoms = append(res.Atoms, atom)
	}

	return res
}

func encodePSUTF16LE(s string) string {
	u16 := utf16.Encode([]rune(s))
	b := make([]byte, len(u16)*2)
	for i, v := range u16 {
		b[i*2] = byte(v)
		b[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// DecodePSUTF16LE decodes PowerShell -EncodedCommand Base64 strings back into UTF-8 text.
func DecodePSUTF16LE(b64 string) (string, error) {
	b64 = strings.TrimSpace(strings.Trim(b64, `"'`))
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	if len(raw)%2 != 0 {
		return string(raw), nil
	}
	u16 := make([]uint16, len(raw)/2)
	for i := 0; i < len(u16); i++ {
		u16[i] = uint16(raw[i*2]) | uint16(raw[i*2+1])<<8
	}
	return string(utf16.Decode(u16)), nil
}

func hasPSBacktickObfuscation(s string) bool {
	// Detect inline backtick inside identifiers (e.g. i`ex, r`m, Re`move-Item), ignoring standard escapes (`n `r `t `0 `" `' ``).
	for i := 0; i < len(s)-1; i++ {
		if s[i] == '`' {
			nxt := s[i+1]
			switch nxt {
			case 'n', 'r', 't', '0', 'a', 'b', 'f', 'v', '"', '\'', '`', '$', ' ', '\n', '\r':
				continue
			default:
				if (nxt >= 'a' && nxt <= 'z') || (nxt >= 'A' && nxt <= 'Z') {
					return true
				}
			}
		}
	}
	return false
}

// Canonical PowerShell 5.1 alias map so `ri`, `del`, `iex`, `irm`, `sc`, `gc`, etc.
// can NEVER sneak past command checks.
var psAliases = map[string]string{
	"ri": "remove-item", "rm": "remove-item", "del": "remove-item",
	"erase": "remove-item", "rd": "remove-item", "rmdir": "remove-item",
	"iex": "invoke-expression",
	"icm": "invoke-command",
	"irm": "invoke-restmethod",
	"iwr": "invoke-webrequest", "curl": "invoke-webrequest", "wget": "invoke-webrequest",
	"sc": "set-content", "ac": "add-content", "clc": "clear-content",
	"gc": "get-content", "cat": "get-content", "type": "get-content",
	"gci": "get-childitem", "ls": "get-childitem", "dir": "get-childitem",
	"sl": "set-location", "cd": "set-location", "chdir": "set-location",
	"gl": "get-location", "pwd": "get-location",
	"cpi": "copy-item", "cp": "copy-item", "copy": "copy-item",
	"mi": "move-item", "mv": "move-item", "move": "move-item",
	"rni": "rename-item", "ren": "rename-item",
	"ni": "new-item", "md": "mkdir",
	"spps": "stop-process", "kill": "stop-process",
	"saps": "start-process", "start": "start-process",
	"gps": "get-process", "ps": "get-process",
	"gsv": "get-service", "sasv": "start-service", "spsv": "stop-service",
	"sls": "select-string",
	"select": "select-object", "where": "where-object", "?": "where-object",
	"foreach": "foreach-object", "%": "foreach-object",
	"sort": "sort-object", "measure": "measure-object", "ft": "format-table", "fl": "format-list",
	"echo": "write-output", "write": "write-output",
	"gv": "get-variable", "sv": "set-variable", "rv": "remove-variable",
	"sal": "set-alias", "gal": "get-alias", "ipmo": "import-module",
	"tee": "tee-object",
}

func normalizePSCommand(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	if s == "" {
		return ""
	}
	if strings.ContainsAny(s, `/\`) {
		s = filepath.Base(strings.ReplaceAll(s, `\`, `/`))
	}
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".exe")
	s = strings.TrimSuffix(s, ".cmd")
	s = strings.TrimSuffix(s, ".bat")
	s = strings.TrimSuffix(s, ".ps1")
	if canon, ok := psAliases[s]; ok {
		return canon
	}
	return s
}
