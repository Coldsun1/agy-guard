# `agy-guard`

A fast, fail-closed `PreToolUse` / `PostToolUse` permission guard for **Google Antigravity** on Windows (with full Linux & Windows SSH support). Run Antigravity in **Turbo** mode by default while keeping Claude/Codex-grade intent-aware safety on out-of-workspace files, local shell commands, and remote SSH servers.

> **Public-safe design:** This repository contains zero personal hostnames, IPs, paths, or credentials. All machine-specific rules live outside the repo at `~/.gemini/config/agy-guard/policy.yaml` (see [examples/policy.example.yaml](examples/policy.example.yaml)).

## How It Works (5-Stage Pipeline)

1. **Stage 0 — Meta-Guard & Hard Denies (<1 ms):** Unconditional self-protection (`hooks.json`, `agy-guard/`, AGY settings, `~/.ssh` keys, browser credential stores, `agy-guard mode/stop` CLI tampering, and custom `deny_write_paths`) plus catastrophic irreversible blocks (`curl|sh`, `irm|iex`, `rm -rf /`, `ri -Recurse -Force C:\`, disk/registry wipes, `-EncodedCommand`, `.NET File::Delete`/`WebClient`, and force-pushes to `main`/`prod`).
2. **Stage 1 — Dual-Shell AST Decomposition (~2–5 ms warm):**
   - **Windows PowerShell 5.1:** Persistent warm background `powershell.exe` worker (`CREATE_NO_WINDOW`) using .NET's native `[System.Management.Automation.Language.Parser]::ParseInput()` (resolves aliases like `ri`/`iex`/`irm`, catches `.NET` calls and `-EncodedCommand`).
   - **POSIX / Bash:** Pure-Go `mvdan.cc/sh/v3/syntax` AST walker.
   - **Recursive unwrapping:** Unwraps `ssh <host> "<cmd>"` (selecting Bash or PowerShell AST per host), `scp`/`rsync`, `bash -c`, `powershell -c`/`-EncodedCommand`, `cmd /c`, `wsl`, `docker exec`, `sudo`/`env`/`timeout`, and scans inline `python -c`/`node -e`.
3. **Stage 2 — Deterministic Policy Engine (<1 ms):** Hot-reloaded `~/.gemini/config/agy-guard/policy.yaml` with `trusted_dirs`, tiered `ssh_hosts` (`compute`, `dev`, `prod`, plus globs like `staging-*`), and per-AST-node verification (~85–90% of calls resolve in <5 ms with zero LLM latency).
4. **Stage 3 — Session Taint Tracker & Circuit Breaker:** Tracks `read_secrets` and `untrusted_web` taints per conversation to block multi-step exfiltration chains, trips a 3-consecutive / 20-session block circuit breaker, and correlates `PostToolUse` approvals for `agy-guard review`.
5. **Stage 4 — Reasoning-Blind LLM Classifier (~2.4–3.6 s warm):** Only runs on the ~5–15% ambiguous calls (e.g. prod host mutations, unknown SSH hosts, external writes, tainted outbound traffic).
   - **Codex provider (default):** Auto-discovers local `codex.exe` (including the Microsoft Store `OpenAI.Codex` package via Windows AppModel registry) and runs a warm `codex app-server --listen stdio://` on your ChatGPT subscription with `ephemeral: true`, `sandbox: "read-only"`, strict JSON `outputSchema`, `gpt-6.1-terra` (`priority` speed tier) for Stage 4a, and `gpt-6.2-sol` as an optional Stage 4b tie-breaker.
   - **Ollama provider:** Optional offline/free local fallback (`provider: ollama`).
   - **Prompt-injection hardened:** Extracts only `USER_EXPLICIT` user messages and compact prior tool-call signatures from `transcript.jsonl`—never untrusted tool outputs or model reasoning.

## Fail-Closed Guarantee

Antigravity user `hooks.json` hooks fail **open** on crash, timeout, or invalid JSON. `agy-guard hook pre` wraps all execution in panic recovery, enforces a strict internal deadline (12 s vs 20 s hook timeout), validates protojson output, and **always exits `0`** emitting `{"decision":"force_ask","reason":"..."}` on any internal error.

## Quick Start (Windows)

Requires **Go 1.24+** (and optionally the OpenAI Codex app or Ollama for Stage 4).

```powershell
git clone https://github.com/Coldsun1/agy-guard.git ~/.agy-guard
cd ~/.agy-guard
.\scripts\install.ps1
```

`install.ps1` builds `agy-guard.exe` into `~/.gemini/config/agy-guard/`, imports your `~/.ssh/config` hosts into `~/.gemini/config/agy-guard/policy.yaml`, adds `agy-guard` to your User `PATH`, and wires `~/.gemini/config/hooks.json` globally.

### Making It Always-On by Default in Antigravity

Once installed with `mode: enforce` (the default):
1. In **Antigravity Settings > General > Global Permissions**, set **Permission preset** to **Turbo** once. Every new chat will show `Turbo (From settings)` automatically, while `agy-guard` runs underneath on every tool call via global `hooks.json` (and auto-starts its background daemon invisibly).
2. Test in a fresh chat by asking the agent to run `git push --force origin main`—verify Antigravity pauses with a `force_ask` prompt even in Turbo mode.

## CLI Reference

```powershell
# Manage SSH servers (hot-reloaded immediately)
agy-guard ssh list
agy-guard ssh sync                                           # import new hosts from ~/.ssh/config
agy-guard ssh add gpu-box-2 --tier compute --shell bash      # add a new server
agy-guard ssh add "staging-*" --tier dev --shell bash        # wildcard host pattern
agy-guard ssh add prod-db --tier prod --shell bash           # strict production tier

# Manage trusted out-of-workspace directories
agy-guard dir list
agy-guard dir add "D:\Projects" --access rw
agy-guard dir add "D:\Docs" --access ro

# Inspect, test, and toggle mode
agy-guard status
agy-guard test "ssh prod-web 'docker ps && df -h'"
agy-guard tail -f
agy-guard review
agy-guard mode shadow    # log-only dry run
agy-guard mode enforce   # live enforcement
```
