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

	"agy-guard/internal/procgroup"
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
	Errors            []string    `json:"errors"`
	Commands          []psCommand `json:"commands"`
	DotNetCalls       []string    `json:"dotnet_calls"`
	HasSubexpr        bool        `json:"has_subexpr"`
	HasDynamic        bool        `json:"has_dynamic"`
	PipeToShell       bool        `json:"pipe_to_shell"`
	HasCmdObfuscation bool        `json:"has_cmd_obfuscation"`
}

type psCommand struct {
	Raw         string       `json:"raw"`
	Name        string       `json:"name"`
	Args        []string     `json:"args"`
	Dynamic     bool         `json:"dynamic"`
	Redirects   []psRedirect `json:"redirects"`
	PipedScript string       `json:"piped_script,omitempty"`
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
        $hasCmdObf = $false
        $pipedScripts = @{}
        $interpBins = @('node','node.exe','python','python.exe','python3','python3.exe','py','py.exe','bun','bun.exe','deno','deno.exe','perl','perl.exe','ruby','ruby.exe','php','php.exe','lua','lua.exe')

        # Detect pipelines feeding into shells (iex/powershell/bash) AND string/here-string scripts piped into interpreters (e.g. @'...'@ | node)
        $pipes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.PipelineAst] }, $true)
        foreach ($p in $pipes) {
            if ($p.PipelineElements.Count -ge 2) {
                for ($idx = 1; $idx -lt $p.PipelineElements.Count; $idx++) {
                    $el = $p.PipelineElements[$idx]
                    if ($el -is [System.Management.Automation.Language.CommandAst]) {
                        $cn = $el.GetCommandName()
                        if ($cn) {
                            $cnLow = [System.IO.Path]::GetFileName($cn.Replace('\', '/')).ToLower()
                            if ($cnLow -in @('iex','invoke-expression','powershell','powershell.exe','pwsh','pwsh.exe','cmd','cmd.exe','sh','bash')) {
                                $pipeToShell = $true
                            }
                            if ($cnLow -in $interpBins) {
                                $prev = $p.PipelineElements[$idx - 1]
                                if ($prev -is [System.Management.Automation.Language.CommandExpressionAst]) {
                                    if ($prev.Expression -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                                        $pipedScripts[$el.Extent.StartOffset] = [string]$prev.Expression.Value
                                    } elseif ($prev.Expression -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                                        $pipedScripts[$el.Extent.StartOffset] = [string]$prev.Expression.Extent.Text
                                    }
                                }
                            }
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
            if ($c.CommandElements.Count -gt 0) {
                $e0 = $c.CommandElements[0]
                $e0Txt = $e0.Extent.Text
                if ($e0Txt -match '\x60[A-Za-z]') {
                    $isSingleLit = ($e0 -is [System.Management.Automation.Language.StringConstantExpressionAst]) -and ($e0.StringConstantType -in @([System.Management.Automation.Language.StringConstantType]::SingleQuoted, [System.Management.Automation.Language.StringConstantType]::SingleQuotedHereString))
                    if (-not $isSingleLit) {
                        $hasCmdObf = $true
                    }
                }
            }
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
                    if ($el.Extent.Text -match '\x60[A-Za-z]') {
                        $hasCmdObf = $true
                    }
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
            $pScript = ''
            if ($pipedScripts.ContainsKey($c.Extent.StartOffset)) {
                $pScript = [string]$pipedScripts[$c.Extent.StartOffset]
            }
            $cmds += @{
                raw = $c.Extent.Text
                name = [string]$name
                args = $argsList
                dynamic = $isDyn
                redirects = $redirs
                piped_script = $pScript
            }
        }

        $resp = @{
            errors = $errList
            commands = $cmds
            dotnet_calls = $dotNet
            has_subexpr = $hasSubexpr
            has_dynamic = $hasDynamic
            pipe_to_shell = $pipeToShell
            has_cmd_obfuscation = $hasCmdObf
        }
        $json = $resp | ConvertTo-Json -Depth 6 -Compress
        [Console]::Out.WriteLine($json)
        [Console]::Out.Flush()
    } catch {
        $errResp = @{ errors = @($_.Exception.Message); commands = @(); dotnet_calls = @(); has_subexpr = $false; has_dynamic = $true; pipe_to_shell = $false; has_cmd_obfuscation = $false } | ConvertTo-Json -Compress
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
	procgroup.AssignChild(cmd.Process)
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

	// Fast path: plain single commands with zero PowerShell metacharacters (e.g. `python "path" arg1 arg2`,
	// `git status`, `go test ./...`) parse in pure Go in <0.05ms without contending on powershell.exe.
	if !res.HasObfuscation {
		if fast, ok := tryParseSimplePSCommand(trimmed, hostContext, depth); ok {
			return fast
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	payload := base64.StdEncoding.EncodeToString([]byte(trimmed)) + "\n"
	var line string
	var lastErr string

	// Retry once cleanly if the persistent powershell.exe worker died between calls (EOF / broken pipe).
	for attempt := 0; attempt < 2; attempt++ {
		if err := w.ensureStarted(); err != nil {
			lastErr = fmt.Sprintf("powershell ast worker start failed: %v", err)
			break
		}
		if _, err := io.WriteString(w.stdin, payload); err != nil {
			w.resetLocked()
			lastErr = fmt.Sprintf("powershell ast write failed: %v", err)
			continue
		}

		// Read response with a strict deadline so a wedged worker can never stall the hook.
		type readResult struct {
			line string
			err  error
		}
		ch := make(chan readResult, 1)
		rd := w.stdout
		go func() {
			l, e := rd.ReadString('\n')
			ch <- readResult{l, e}
		}()

		select {
		case rr := <-ch:
			if rr.err != nil {
				w.resetLocked()
				lastErr = fmt.Sprintf("powershell ast read failed: %v", rr.err)
				continue
			}
			line = strings.TrimSpace(rr.line)
			lastErr = ""
		case <-time.After(6 * time.Second):
			w.resetLocked()
			lastErr = "powershell ast worker timed out"
			// Do not burn another 6s retrying a live timeout.
			attempt = 2
		}
		if lastErr == "" {
			break
		}
	}
	if lastErr != "" {
		res.ParseError = lastErr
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
	if parsed.HasCmdObfuscation {
		res.HasObfuscation = true
	}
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
		if c.PipedScript != "" && isInterpreterBin(norm) {
			atom.InlineScript = &InlineScript{
				Interpreter: norm,
				Code:        c.PipedScript,
				FromStdin:   true,
			}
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

// hasPSBacktickObfuscation detects PowerShell backtick-obfuscated tokens outside string
// literals (e.g. unquoted i`ex, r`m, Re`move-Item, -E`ncodedCommand, C:\W`indows).
// It properly skips PowerShell single-quoted strings ('...'), here-strings (@'...'@, @"..."@),
// double-quoted data strings ("..."), and # comments so JS template literals, Markdown
// backticks, or SQL identifiers inside inline scripts never false-positive.
// Double-quoted command obfuscation (e.g. `& "Re`move-Item"`) is additionally caught by
// .NET Parser::ParseInput via psWorkerResponse.HasCmdObfuscation.
func hasPSBacktickObfuscation(s string) bool {
	n := len(s)
	for i := 0; i < n; i++ {
		ch := s[i]

		// Skip PowerShell single-quoted (@'...'@) and double-quoted (@"..."@) here-strings.
		if ch == '@' && i+1 < n && (s[i+1] == '\'' || s[i+1] == '"') {
			q := s[i+1]
			j := i + 2
			for j < n && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			if j < n && (s[j] == '\n' || s[j] == '\r') {
				if s[j] == '\r' && j+1 < n && s[j+1] == '\n' {
					j += 2
				} else {
					j++
				}
				closed := false
				for j < n {
					// Closing delimiter must appear at start of a line: '<@ or "@
					if j+1 < n && s[j] == q && s[j+1] == '@' {
						i = j + 1
						closed = true
						break
					}
					nl := strings.IndexByte(s[j:], '\n')
					if nl < 0 {
						break
					}
					j += nl + 1
				}
				if closed {
					continue
				}
				// Unterminated here-string: stop scanning here and let PS parser report syntax error.
				return false
			}
		}

		// Skip PowerShell single-quoted string literals ('...'; '' is an escaped quote).
		// PowerShell NEVER interprets backticks inside single quotes.
		if ch == '\'' {
			i++
			for i < n {
				if s[i] == '\'' {
					if i+1 < n && s[i+1] == '\'' {
						i += 2
						continue
					}
					break
				}
				i++
			}
			continue
		}

		// Skip PowerShell double-quoted strings ("..."; `" and "" are escaped quotes).
		if ch == '"' {
			i++
			for i < n {
				if s[i] == '`' && i+1 < n {
					i += 2
					continue
				}
				if s[i] == '"' {
					if i+1 < n && s[i+1] == '"' {
						i += 2
						continue
					}
					break
				}
				i++
			}
			continue
		}

		// Skip PowerShell # line comments when at start of line or preceded by whitespace/operator.
		if ch == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '\n' || s[i-1] == '\r' || s[i-1] == ';') {
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}

		// Unquoted backtick followed by an ASCII letter (outside standard PS escapes / line continuation).
		if ch == '`' && i+1 < n {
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
	hadExt := strings.HasSuffix(s, ".exe") || strings.HasSuffix(s, ".cmd") || strings.HasSuffix(s, ".bat") || strings.HasSuffix(s, ".ps1")
	s = strings.TrimSuffix(s, ".exe")
	s = strings.TrimSuffix(s, ".cmd")
	s = strings.TrimSuffix(s, ".bat")
	s = strings.TrimSuffix(s, ".ps1")
	if !hadExt {
		if canon, ok := psAliases[s]; ok {
			return canon
		}
	}
	return s
}

// tryParseSimplePSCommand parses a single plain command containing ZERO PowerShell
// metacharacters directly in Go (<0.05ms) without hitting the powershell.exe worker.
// Any syntax feature (variables, pipes, chains, redirects, subexpressions, .NET calls,
// backticks, comments, splatting, or ambiguous quoting) conservatively returns false
// so the real .NET Parser::ParseInput handles it.
func tryParseSimplePSCommand(trimmed, hostContext string, depth int) (ParseResult, bool) {
	if trimmed == "" || strings.Contains(trimmed, "::") {
		return ParseResult{}, false
	}
	for i := 0; i < len(trimmed); i++ {
		switch trimmed[i] {
		case '$', '`', ';', '|', '&', '>', '<', '(', ')', '{', '}', '[', ']', '#', '@', '\r', '\n':
			return ParseResult{}, false
		}
	}

	// Tokenize whitespace-separated plain arguments and cleanly delimited "..." / '...' literals.
	var tokens []string
	i := 0
	n := len(trimmed)
	for i < n {
		for i < n && (trimmed[i] == ' ' || trimmed[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		if trimmed[i] == '"' || trimmed[i] == '\'' {
			q := trimmed[i]
			i++
			start := i
			for i < n && trimmed[i] != q {
				// Reject backslash-escaped quotes so PS vs POSIX quote rules never diverge.
				if trimmed[i] == '\\' && i+1 < n && trimmed[i+1] == q {
					return ParseResult{}, false
				}
				i++
			}
			if i >= n {
				// Unclosed quote -> let full PS parser report syntax error.
				return ParseResult{}, false
			}
			tok := trimmed[start:i]
			i++ // consume closing quote
			// Adjacent quote or glued chars like `"foo""bar"` or `"foo"bar` -> fall back.
			if i < n && trimmed[i] != ' ' && trimmed[i] != '\t' {
				return ParseResult{}, false
			}
			tokens = append(tokens, tok)
			continue
		}
		start := i
		for i < n && trimmed[i] != ' ' && trimmed[i] != '\t' {
			if trimmed[i] == '"' || trimmed[i] == '\'' {
				// Mid-token quote like `--flag="val"` -> fall back to full PS parser.
				return ParseResult{}, false
			}
			i++
		}
		tokens = append(tokens, trimmed[start:i])
	}

	if len(tokens) == 0 {
		return ParseResult{}, false
	}
	orig := tokens[0]
	// Reject dot-sourcing (`. script.ps1`), relative call ambiguity, or assignments (`a=b`).
	if orig == "" || orig == "." || strings.Contains(orig, "=") {
		return ParseResult{}, false
	}
	if idx := strings.IndexByte(orig, ':'); idx >= 0 {
		// Allow Windows drive-letter paths like C:\tools\foo.exe; reject PS drive/scope syntax like env:foo.
		if !(idx == 1 && len(orig) >= 3 && (orig[2] == '\\' || orig[2] == '/')) {
			return ParseResult{}, false
		}
	}

	norm := normalizePSCommand(orig)
	if norm == "" || norm == "invoke-expression" || norm == "invoke-command" {
		return ParseResult{}, false
	}

	return ParseResult{
		Raw:     trimmed,
		Dialect: DialectPowerShell,
		Atoms: []Atom{
			{
				Raw:         trimmed,
				Dialect:     DialectPowerShell,
				Binary:      norm,
				OrigBinary:  orig,
				Args:        tokens[1:],
				HostContext: hostContext,
				Depth:       depth,
			},
		},
	}, true
}
