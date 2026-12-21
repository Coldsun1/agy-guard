package ast

import (
	"bytes"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// ParseBash parses a POSIX/Bash command string using mvdan.cc/sh/v3/syntax into structured Atoms.
func ParseBash(raw string, hostContext string, depth int) ParseResult {
	res := ParseResult{
		Raw:     raw,
		Dialect: DialectBash,
	}
	if hostContext == "" {
		hostContext = "local"
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return res
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash), syntax.KeepComments(false))
	file, err := parser.Parse(strings.NewReader(trimmed), "")
	if err != nil {
		res.ParseError = err.Error()
		return res
	}

	printer := syntax.NewPrinter()
	renderNode := func(n syntax.Node) string {
		var buf bytes.Buffer
		_ = printer.Print(&buf, n)
		return strings.TrimSpace(buf.String())
	}

	// Detect suspicious obfuscation tokens in raw AST (ANSI-C hex escapes, $IFS tricks).
	if strings.Contains(trimmed, "$'\\x") || strings.Contains(trimmed, "${IFS}") || strings.Contains(trimmed, "$IFS") {
		res.HasObfuscation = true
	}

	// Track piped-to-shell patterns (`curl ... | sh`, `base64 -d | bash`, etc.).
	syntax.Walk(file, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			res.HasSubshell = true
		case *syntax.BinaryCmd:
			if node.Op == syntax.Pipe || node.Op == syntax.PipeAll {
				if rightIsShellSink(node.Y, renderNode) {
					res.HasPipeToShell = true
				}
			}
		case *syntax.Stmt:
			call, ok := node.Cmd.(*syntax.CallExpr)
			if !ok {
				return true
			}
			atom := extractBashCall(call, node.Redirs, renderNode, hostContext, depth, &res)
			if atom != nil {
				res.Atoms = append(res.Atoms, *atom)
			}
		}
		return true
	})

	return res
}

func rightIsShellSink(stmt *syntax.Stmt, render func(syntax.Node) string) bool {
	if stmt == nil {
		return false
	}
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
		first := normalizeBashBin(extractLiteralWord(call.Args[0], render))
		switch first {
		case "sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd", "eval", "source", ".":
			return true
		case "sudo", "env":
			for _, a := range call.Args[1:] {
				w := normalizeBashBin(extractLiteralWord(a, render))
				if w == "sh" || w == "bash" || w == "zsh" || w == "dash" {
					return true
				}
			}
		}
	}
	return false
}

func extractBashCall(call *syntax.CallExpr, redirs []*syntax.Redirect, render func(syntax.Node) string, hostContext string, depth int, res *ParseResult) *Atom {
	if len(call.Args) == 0 {
		// Pure variable assignment (e.g. FOO=bar) — still inspect redirects if any.
		if len(redirs) == 0 {
			return nil
		}
		atom := Atom{
			Raw:         render(call),
			Dialect:     DialectBash,
			Binary:      "<assign>",
			OrigBinary:  "<assign>",
			HostContext: hostContext,
			Depth:       depth,
		}
		atom.Redirects = extractBashRedirs(redirs, render)
		return &atom
	}

	words := make([]string, 0, len(call.Args))
	firstDynamic := wordHasDynamicExpansion(call.Args[0])
	for _, w := range call.Args {
		if wordHasEncodingObfuscation(w) {
			res.HasObfuscation = true
		}
		words = append(words, extractLiteralWord(w, render))
	}

	origBin := words[0]
	bin := normalizeBashBin(origBin)
	atom := Atom{
		Raw:            render(call),
		Dialect:        DialectBash,
		Binary:         bin,
		OrigBinary:     origBin,
		Args:           words[1:],
		Redirects:      extractBashRedirs(redirs, render),
		HasDynamicExec: firstDynamic || bin == "eval" || bin == "source" || bin == ".",
		HostContext:    hostContext,
		Depth:          depth,
	}

	// Capture heredoc bodies passed to shell/interpreter commands as InlineScript.
	for _, r := range redirs {
		if r.Hdoc != nil {
			hdocText := render(r.Hdoc)
			if isInterpreterBin(bin) || bin == "sh" || bin == "bash" || bin == "zsh" {
				atom.InlineScript = &InlineScript{
					Interpreter: bin,
					Code:        hdocText,
				}
			}
		}
	}

	return &atom
}

func extractBashRedirs(redirs []*syntax.Redirect, render func(syntax.Node) string) []Redirect {
	if len(redirs) == 0 {
		return nil
	}
	out := make([]Redirect, 0, len(redirs))
	for _, r := range redirs {
		op := r.Op.String()
		target := ""
		if r.Word != nil {
			target = extractLiteralWord(r.Word, render)
		}
		isWrite := r.Op == syntax.RdrOut || r.Op == syntax.AppOut || r.Op == syntax.ClbOut ||
			r.Op == syntax.RdrAll || r.Op == syntax.AppAll || r.Op == syntax.RdrInOut
		out = append(out, Redirect{Op: op, Target: target, Write: isWrite})
	}
	return out
}

func wordHasDynamicExpansion(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, p := range w.Parts {
		switch pt := p.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst:
			return true
		case *syntax.DblQuoted:
			for _, dp := range pt.Parts {
				switch dp.(type) {
				case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp:
					return true
				}
			}
		}
	}
	return false
}

func wordHasEncodingObfuscation(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, p := range w.Parts {
		if sq, ok := p.(*syntax.SglQuoted); ok && sq.Dollar {
			if strings.Contains(sq.Value, `\x`) || strings.Contains(sq.Value, `\0`) || strings.Contains(sq.Value, `\u`) {
				return true
			}
		}
	}
	return false
}

// extractLiteralWord unquotes simple single/double quoted words cleanly while preserving expansions verbatim.
func extractLiteralWord(w *syntax.Word, render func(syntax.Node) string) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch pt := p.(type) {
		case *syntax.Lit:
			b.WriteString(pt.Value)
		case *syntax.SglQuoted:
			b.WriteString(pt.Value)
		case *syntax.DblQuoted:
			for _, dp := range pt.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				} else {
					b.WriteString(render(dp))
				}
			}
		default:
			b.WriteString(render(pt))
		}
	}
	return b.String()
}

func normalizeBashBin(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	if s == "" {
		return ""
	}
	// Strip leading backslash alias bypass (\rm -> rm).
	s = strings.TrimPrefix(s, `\`)
	// Extract basename if path-qualified (/bin/rm -> rm, C:\Windows\System32\cmd.exe -> cmd).
	if strings.ContainsAny(s, `/\`) {
		s = filepath.Base(strings.ReplaceAll(s, `\`, `/`))
	}
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".exe")
	s = strings.TrimSuffix(s, ".cmd")
	s = strings.TrimSuffix(s, ".bat")
	return s
}

func isInterpreterBin(bin string) bool {
	switch bin {
	case "python", "python3", "py", "node", "bun", "deno", "perl", "ruby", "php", "lua":
		return true
	}
	return false
}
