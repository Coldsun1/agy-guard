package engine

import (
	"os"
	"path/filepath"
	"strings"

	"agy-guard/internal/ast"
	"agy-guard/internal/config"
	"agy-guard/internal/pathzone"
)

// gitPushInfo captures parsed git push target branches, repo directory, and risk flags
// so Stage 0, Stage 2, and Stage 3 session grants all evaluate identical semantics.
type gitPushInfo struct {
	isPush        bool
	repoDir       string
	remote        string
	destBranches  []string
	force         bool
	deleteRef     bool
	broad         bool
	branchUnknown bool
}

// trackEffectiveCwd advances a local working directory tracker across `cd` / `set-location` atoms
// in a compound shell command (e.g. `Set-Location C:\repo; git push origin main`).
// Returns empty string (unknown) if a dynamic/variable `cd` is encountered so checks fail closed.
func trackEffectiveCwd(atom ast.Atom, curCwd string) string {
	if atom.HostContext != "local" {
		return curCwd
	}
	if atom.Binary != "cd" && atom.Binary != "set-location" && atom.Binary != "pushd" {
		return curCwd
	}
	if atom.HasDynamicExec {
		return ""
	}
	for _, a := range atom.Args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if strings.ContainsAny(a, "$`") {
			return ""
		}
		return pathzone.Normalize(a, curCwd)
	}
	return ""
}

func parseGitPush(args []string, effectiveCwd string) gitPushInfo {
	repoDir := ""
	if effectiveCwd != "" {
		repoDir = pathzone.Normalize(effectiveCwd, "")
	}

	// Skip git global flags before subcommand, honoring `-C <dir>`.
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "-C" && i+1 < len(args) {
			repoDir = pathzone.Normalize(args[i+1], repoDir)
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-C") && len(a) > 2 {
			repoDir = pathzone.Normalize(a[2:], repoDir)
			i++
			continue
		}
		if a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") {
			i++
			continue
		}
		break
	}
	if i >= len(args) || !strings.EqualFold(args[i], "push") {
		return gitPushInfo{}
	}

	info := gitPushInfo{
		isPush:  true,
		repoDir: repoDir,
	}

	var positionals []string
	endOfFlags := false
	for j := i + 1; j < len(args); j++ {
		a := args[j]
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") {
			al := strings.ToLower(a)
			switch {
			case al == "-f" || al == "--force" || al == "--force-with-lease" ||
				strings.HasPrefix(al, "--force-with-lease=") || al == "--force-if-includes":
				info.force = true
			case al == "--mirror":
				info.force = true
				info.broad = true
			case al == "-d" || al == "--delete":
				info.deleteRef = true
			case al == "--all" || al == "--branches" || al == "--prune":
				info.broad = true
			case al == "--repo" || al == "--receive-pack" || al == "--exec" ||
				al == "-o" || al == "--push-option" || al == "--signed" || al == "--recurse-submodules":
				// Consume following flag value when not using `--flag=val`.
				j++
			}
			continue
		}
		positionals = append(positionals, a)
	}

	if len(positionals) > 0 {
		info.remote = positionals[0]
	}

	if len(positionals) > 1 {
		for _, rs := range positionals[1:] {
			spec := strings.TrimSpace(rs)
			if strings.HasPrefix(spec, "+") {
				info.force = true
				spec = spec[1:]
			}
			dest := spec
			if strings.HasPrefix(spec, ":") {
				info.deleteRef = true
				dest = spec[1:]
			} else if colon := strings.IndexByte(spec, ':'); colon >= 0 {
				dest = spec[colon+1:]
			}
			dest = stripRefsHeads(dest)
			if strings.EqualFold(dest, "head") {
				if cur := readGitCurrentBranch(info.repoDir); cur != "" {
					dest = cur
				} else {
					info.branchUnknown = true
					continue
				}
			}
			if dest != "" {
				info.destBranches = append(info.destBranches, dest)
			}
		}
	} else if !info.broad {
		// Bare `git push` or `git push origin`: target is the repo's current branch.
		if cur := readGitCurrentBranch(info.repoDir); cur != "" {
			info.destBranches = append(info.destBranches, cur)
		} else {
			info.branchUnknown = true
		}
	}

	return info
}

func stripRefsHeads(ref string) string {
	low := strings.ToLower(ref)
	if strings.HasPrefix(low, "refs/heads/") {
		return ref[len("refs/heads/"):]
	}
	return ref
}

// readGitCurrentBranch reads .git/HEAD directly (zero subprocess cost) to resolve the checked-out branch.
func readGitCurrentBranch(dir string) string {
	if dir == "" {
		return ""
	}
	cur := filepath.Clean(dir)
	for depth := 0; depth < 12; depth++ {
		gitPath := filepath.Join(cur, ".git")
		st, err := os.Stat(gitPath)
		if err == nil {
			headPath := ""
			if st.IsDir() {
				headPath = filepath.Join(gitPath, "HEAD")
			} else if b, err := os.ReadFile(gitPath); err == nil {
				line := strings.TrimSpace(string(b))
				if strings.HasPrefix(strings.ToLower(line), "gitdir:") {
					target := strings.TrimSpace(line[len("gitdir:"):])
					if !filepath.IsAbs(target) {
						target = filepath.Join(cur, target)
					}
					headPath = filepath.Join(filepath.Clean(target), "HEAD")
				}
			}
			if headPath != "" {
				if hb, err := os.ReadFile(headPath); err == nil {
					hline := strings.TrimSpace(string(hb))
					if strings.HasPrefix(strings.ToLower(hline), "ref: refs/heads/") {
						return strings.TrimSpace(hline[len("ref: refs/heads/"):])
					}
				}
			}
			return ""
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

func isProtectedBranchName(branch string, patterns []string) bool {
	b := strings.ToLower(strings.TrimSpace(stripRefsHeads(branch)))
	if b == "" {
		return false
	}
	for _, pat := range patterns {
		pl := strings.ToLower(strings.TrimSpace(pat))
		if pl == "" {
			continue
		}
		if b == pl {
			return true
		}
		if strings.ContainsAny(pl, "*?[") {
			if ok, _ := filepath.Match(pl, b); ok {
				return true
			}
		}
	}
	return false
}

func matchedProtectedBranches(info gitPushInfo, pol *config.Policy) []string {
	patterns := pol.EffectiveProtectedBranches()
	var matched []string
	for _, b := range info.destBranches {
		if isProtectedBranchName(b, patterns) {
			matched = append(matched, b)
		}
	}
	return matched
}

func isAutoPushMainRepo(repoDir string, pol *config.Policy) bool {
	if pol == nil || repoDir == "" || len(pol.GitAutoPushMain) == 0 {
		return false
	}
	normRepo := pathzone.Normalize(repoDir, "")
	if normRepo == "" {
		return false
	}
	for _, allowed := range pol.GitAutoPushMain {
		if strings.TrimSpace(allowed) == "" {
			continue
		}
		if pathzone.IsUnder(normRepo, pathzone.Normalize(allowed, "")) {
			return true
		}
	}
	return false
}
