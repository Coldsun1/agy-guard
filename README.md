# agy-guard

`agy-guard` is a Go `PreToolUse` and `PostToolUse` hook for Google Antigravity on Windows. It parses local Windows PowerShell commands and remote SSH shell commands into syntax trees. It checks each command against a local YAML policy and sends ambiguous calls to a reasoning-blind LLM classifier. You can leave Antigravity in Turbo mode while `agy-guard` gates destructive operations, out-of-policy writes, and unrequested production server changes.

This repository contains no personal hostnames, IP addresses, usernames, or private paths. All machine-specific rules live outside git in `~/.gemini/config/agy-guard/policy.yaml`. See [examples/policy.example.yaml](examples/policy.example.yaml) for a complete template.

## Requirements

- Windows 10 or Windows 11 with Windows PowerShell 5.1.
- Go 1.24 or newer on `PATH`.
- Google Antigravity Desktop App or `agy` CLI.
- Stage 4 classification is optional. Use either the OpenAI Codex Windows app signed into a ChatGPT subscription, `codex.exe` on `PATH`, or local Ollama at `http://127.0.0.1:11434`. Set `classifier.enabled: false` in `policy.yaml` to run deterministic rules without an LLM.

macOS and Linux are not supported yet. The PowerShell parser worker, the Windows Store Codex lookup, and the installer script target Windows.

## How it works

`agy-guard` compiles to one binary at `~/.gemini/config/agy-guard/agy-guard.exe`. On the first hook call, `agy-guard hook pre` starts a detached background daemon (`agy-guard daemon`) on loopback TCP. The daemon authenticates requests with a per-user 256-bit token stored in `~/.gemini/config/agy-guard/daemon.json`. Subsequent hook calls talk to that daemon in 5 to 60 milliseconds.

Every tool call passes through five stages:

1. **Stage 0, meta-guard and hard denies.** Blocks direct writes and secret reads on `~/.gemini/config/hooks.json`, `~/.gemini/config/agy-guard/`, Antigravity settings, `~/.ssh` keys, and browser credential stores. Blocks agents from disabling the guard through `agy-guard mode` or `agy-guard stop`. Hard-denies writes to any path in `deny_write_paths`. Hard-denies pipe-to-shell commands (`curl | bash`, `irm | iex`), catastrophic recursive deletes (`rm -rf /`, `ri -Recurse -Force C:\`), disk and registry wipes, PowerShell `-EncodedCommand`, direct .NET destructive calls (`[System.IO.File]::Delete`, `[IO.File]::WriteAllText`), and force-pushes or remote deletes on any branch matching `protected_branches` (`main`, `master`, `prod`, `production` by default).
2. **Stage 1, dual-shell AST parsing.** Plain local commands with no PowerShell metacharacters parse in pure Go in under 1 millisecond. Complex Windows PowerShell 5.1 commands run through a warm background `powershell.exe` worker calling .NET `Parser::ParseInput`, resolving aliases such as `ri`, `iex`, and `irm`. Pure-Go `mvdan.cc/sh/v3/syntax` parses POSIX and Bash commands. The unwrapper walks nested `ssh`, `scp`, `rsync`, `bash -c`, `powershell -c`, `powershell -EncodedCommand`, `cmd /c`, `wsl`, `docker exec`, `sudo`, `env`, and `timeout` calls. It picks Bash or PowerShell parsing for each SSH host from `policy.yaml`. It also scans inline `python -c` and `node -e` code for file deletion, subprocess execution, network requests, and credential paths.
3. **Stage 2, deterministic policy engine.** Reads `~/.gemini/config/agy-guard/policy.yaml` and hot-reloads whenever the file changes. Checks every decomposed command atom against `trusted_dirs`, `ssh_hosts` tiers (`compute`, `dev`, `prod`), `protected_branches`, `git_auto_push_main`, and `safe_commands`. Non-force `git push` to feature or PR branches fast-allows when the session has no `read_secrets` taint; pushes to `protected_branches` escalate unless the repository is listed in `git_auto_push_main`. Blocks fragile multi-line `python -c` and PowerShell here-strings passed to Python with a fast lint deny that does not trip the circuit breaker. Resolves 85 to 90 percent of tool calls in under 60 milliseconds with zero LLM calls.
4. **Stage 3, session grants, taint tracking, and circuit breaker.** Tracks `read_secrets` and `untrusted_web` taints per conversation ID. After a conversation reads a `.env` or key file, later outbound SSH and HTTP calls escalate for exfiltration review even on hosts that normally fast-allow. Matches `PostToolUse` events against prior `force_ask` IDs to detect approvals and mint temporary conversation-scoped session grants so matching follow-up calls fast-allow without repeat prompts. Trips a `force_ask` circuit breaker after 3 consecutive blocks or 20 total blocks in one session.
5. **Stage 4, reasoning-blind LLM classifier.** Runs only on ambiguous calls such as production SSH mutations, unknown SSH hosts, external file writes, or tainted outbound traffic. Reads only `USER_EXPLICIT` messages, compact prior tool-call signatures, and active session grants for the current conversation from Antigravity's `transcript.jsonl` and daemon state. It drops tool outputs and model reasoning so untrusted text cannot inject instructions into the classifier. By default, a warm local `codex app-server --listen stdio://` runs `gpt-6.1-terra` on the `priority` speed tier for Stage 4a and `gpt-6.2-sol` as an optional Stage 4b tie-breaker on medium-risk soft blocks.

### Session grants

When you approve a `force_ask` prompt in Antigravity, `PostToolUse` notifies the `agy-guard` daemon with the same tool call ID. The daemon mints a narrow permission grant scoped to that conversation tree (shared across the parent chat and any subagents it spawns, while separate top-level chats stay isolated) and kept in memory only. Matching follow-up calls in the same session fast-allow in under 10 milliseconds with zero classifier calls.

Session grants cover six scopes:

- **External directory writes (`dir_write`).** Approving an edit or non-destructive file write outside your workspace grants write access to the enclosing skill or project folder if a marker file (`SKILL.md`, `.git`, `go.mod`, `package.json`, `pyproject.toml`, `Cargo.toml`, or `CMakeLists.txt`) exists within 3 parent levels, or to the immediate parent folder. Files directly inside a drive root, `$HOME`, `Desktop`, `Documents`, `Downloads`, or top-level skill containers narrow to that exact file path only.
- **Unknown SSH host reads (`ssh_readonly`).** Approving a read-only command on an unconfigured SSH host grants read-only diagnostics on that exact host. Mutations on that host still escalate.
- **Non-destructive SSH commands (`ssh_cmd`).** Approving a non-destructive remote command on a configured host, such as `docker compose restart`, `systemctl restart`, or `scp` upload, grants that `(host, binary, subcommand)` tuple. Destructive verbs such as `rm`, `down`, `stop`, `disable`, `reboot`, `shutdown`, `iptables`, and `dd` never mint grants.
- **Local commands (`local_cmd`).** Approving a non-force `git push` to a protected branch grants non-force pushes for that repository only. Approving a non-destructive unclassified local binary grants that `(binary, subcommand)` tuple. Force flags and destructive subcommands still escalate.
- **External HTTP host (`http_host`).** Approving a non-destructive external HTTP request that required review grants follow-up non-`DELETE` calls to that exact hostname unless `read_secrets` taint is active.
- **Mutating MCP tools (`mcp_tool`).** Approving a non-destructive MCP call grants that exact `(server, tool)` pair.

Five rules limit grant scope:

- Stage 0 meta-guard prompts, `deny_write_paths`, read-only trusted directories, sensitive files, OS system paths, and `critical` risk verdicts never mint grants.
- Compound shell commands fast-allow only when every non-safe command atom matches an active grant, so chaining an unapproved command still escalates.
- Active `read_secrets` taint suspends SSH session grants and routes the call back to Stage 4.
- Grants are isolated by conversation ID, expire after `session_grants.ttl_minutes` of idle time, 240 minutes by default, and clear automatically when the daemon stops.
- Configure `session_grants` in `policy.yaml` with `enabled`, `ttl_minutes`, and `max_grants_per_session`, or inspect and revoke grants live with `agy-guard grants` and `agy-guard grants clear`.

### Fail-closed behavior

Antigravity user hooks in `hooks.json` fail open when a hook crashes, times out, or prints invalid JSON. `agy-guard hook pre` catches panics, enforces a 12-second internal deadline below the 20-second `hooks.json` timeout, validates its JSON output, and always exits with code `0`. On any parse failure, daemon error, or classifier timeout, it prints `{"decision":"force_ask","reason":"..."}`. Antigravity then prompts you instead of letting the command run unchecked.

## Install and set up

### Manual setup in PowerShell

Run these commands in a standard PowerShell terminal:

```powershell
git clone https://github.com/Coldsun1/agy-guard.git "$env:USERPROFILE\.agy-guard"
cd "$env:USERPROFILE\.agy-guard"
go test ./...
.\scripts\install.ps1
```

`install.ps1` performs four steps:

1. Stops any running `agy-guard` daemon and builds `agy-guard.exe` into `~/.gemini/config/agy-guard/agy-guard.exe`.
2. Creates `~/.gemini/config/agy-guard/policy.yaml` if missing, imports hosts from `~/.ssh/config`, and sets `mode: enforce`. Pass `-Shadow` to start in log-only shadow mode instead.
3. Adds `~/.gemini/config/agy-guard` to your User `PATH`.
4. Merges the `agy-guard` `PreToolUse` and `PostToolUse` entries into `~/.gemini/config/hooks.json`.

### Configure your folders and servers

Open a new PowerShell window so `PATH` picks up `agy-guard`, then add your folders and server tiers:

```powershell
# Add out-of-workspace project folders you edit often
agy-guard dir add "D:\Projects" --access rw
agy-guard dir add "D:\ReferenceDocs" --access ro

# Review imported SSH hosts and assign tiers (compute, dev, or prod)
agy-guard ssh list
agy-guard ssh add prod-server --tier prod --shell bash
agy-guard ssh add dev-vm --tier dev --shell bash
agy-guard ssh add win-gpu --tier compute --shell powershell
agy-guard ssh add "staging-*" --tier dev --shell bash
```

If you have tool-managed directories that agents must never edit directly, such as a local memory store or database directory, add them under `deny_write_paths` in `~/.gemini/config/agy-guard/policy.yaml`:

```yaml
deny_write_paths:
  - path: D:\MyManagedStore\data
    reason: "Never edit this directory directly. Use its CLI instead."
```

Edits to `policy.yaml` hot-reload on the next tool call. You do not need to restart the daemon or Antigravity.

### Turn on Turbo mode by default in Antigravity

Antigravity does not let hooks or plugins add a fourth option to the Local Permissions menu. Set Turbo as your global default while `agy-guard` enforces permissions underneath:

1. Open Antigravity and go to **Settings > General > Global Permissions**.
2. Set **Permission preset** to **Turbo**. Every new chat will inherit `Turbo (From settings)` automatically, and `agy-guard` will run on every tool call via global `hooks.json`.
3. Open a fresh chat and ask the agent to run `git push --force origin main`. Antigravity must pause and show `Force-pushing or deleting main/master/prod branch requires explicit approval.`
4. Run `agy-guard tail -n 10` in a terminal to confirm live hook logs are arriving.

### Let an Antigravity agent install it

You can ask an Antigravity agent to clone, test, and install this repository. Two Antigravity boundaries apply before Turbo is enabled:

- Antigravity's terminal sandbox blocks outbound network access (`proxy.golang.org` during `go mod tidy`) and writes outside the active workspace (`~/.agy-guard`, `~/.gemini/config/agy-guard`, and `~/.gemini/config/hooks.json`). Approve the agent's unsandboxed requests for `go mod tidy` and `.\scripts\install.ps1`, or run `.\scripts\install.ps1` yourself in a regular PowerShell window.
- Antigravity blocks its file tools (`read_file` and `write_file`) from touching `~/.gemini/config/`. The agent cannot read or edit `hooks.json`, `policy.yaml`, or `audit.jsonl` with file tools. Use `agy-guard status`, `agy-guard tail`, `agy-guard ssh list`, and `agy-guard dir list` instead.

When an agent rebuilds or updates `agy-guard` later, Stage 0 meta-guard prompts on `agy-guard stop` and writes to `~/.gemini/config/agy-guard`. Approve those prompts during upgrades.

## Classifier backends

Edit the `classifier` block in `~/.gemini/config/agy-guard/policy.yaml` to select a Stage 4 provider:

- **Codex via ChatGPT subscription.** This is the default (`provider: codex`). `agy-guard` finds `codex.exe` on `PATH` or through the Windows AppModel registry (`OpenAI.Codex_*`). It strips `OPENAI_API_KEY` from the child process environment so requests use your ChatGPT subscription rather than API billing, and it disables Codex MCP servers and subagents. Warm Stage 4 calls take 2.3 to 3.6 seconds on `gpt-6.1-terra` with `fast_service_tier: priority`.
- **Local Ollama.** Set `provider: ollama`, `ollama_url: http://127.0.0.1:11434`, and `ollama_model: qwen2.5:7b` or another model from `ollama list`. Runs offline with no API cost.
- **Deterministic rules only.** Set `enabled: false` or `provider: none`. Ambiguous calls escalate directly to `force_ask` without calling a model.

## Daily CLI commands

```powershell
agy-guard status                                             # Print daemon, mode, grants, and classifier health
agy-guard tail -f                                            # Stream live decisions and latencies
agy-guard review                                             # List recent approved prompts and rule suggestions
agy-guard grants                                             # List active conversation-scoped session grants
agy-guard grants clear                                       # Revoke all active session grants immediately
agy-guard test "ssh prod-server 'docker ps && df -h'"        # Dry-run a command (see PowerShell quoting note)
agy-guard ssh sync                                           # Import new hosts from ~/.ssh/config
agy-guard ssh add new-box --tier dev --shell bash            # Register a new server
agy-guard dir add "D:\NewRepo" --access rw                   # Trust a new out-of-workspace folder
agy-guard mode shadow                                        # Pause enforcement and log only
agy-guard mode enforce                                       # Resume live enforcement
agy-guard stop                                               # Stop the background daemon
```

## Troubleshooting

### `agy-guard tail` shows no entries after installation

Antigravity may not reload `~/.gemini/config/hooks.json` inside an already-open chat. Open a fresh chat, run `git status`, and check `agy-guard tail -n 10`. If entries still do not appear, restart Antigravity and verify `~/.gemini/config/hooks.json` contains valid JSON with the exact path to `agy-guard.exe`.

### `go mod tidy` fails with `lookup proxy.golang.org: no such host`

The command ran inside Antigravity's terminal sandbox, which has no outbound network access. Run `go mod tidy` and `.\scripts\install.ps1` in a regular PowerShell window, or approve host execution when the agent asks.

### `install.ps1` fails with `Access to the path ... is denied`

Either `install.ps1` ran inside Antigravity's terminal sandbox, or an existing `agy-guard.exe` daemon still holds a file lock on the executable. Run `agy-guard stop` first, then run `.\scripts\install.ps1` in a normal PowerShell window. If the daemon does not exit, run `Stop-Process -Name agy-guard -Force`.

### Windows Defender flags `agy-guard.exe` after building

Windows Defender machine-learning signatures such as `Trojan:Win32/Bearfoos.A!ml` often flag locally compiled Go executables when symbols are stripped with `-ldflags="-s -w"`. `scripts/install.ps1` compiles with plain `go build` to preserve Go symbols and avoid this false positive. If Defender still quarantines a local build, rebuild with `.\scripts\install.ps1` or add `~/.gemini/config/agy-guard` as a local Windows Security exclusion.

### `read_file` or `write_file` fails on `policy.yaml`, `hooks.json`, or `audit.jsonl`

Antigravity blocks agent file tools from accessing `~/.gemini/config/`. This boundary protects `agy-guard` from tampering. Agents should inspect state with `agy-guard status`, `agy-guard tail -n 30`, `agy-guard ssh list`, and `agy-guard dir list`. Edit `policy.yaml` from your own editor or run `agy-guard ssh` and `agy-guard dir` in a terminal.

### Stage 4 fails with `codex.exe not found` or `failed to open state DB`

- **Binary not found.** Install the OpenAI Codex Windows app or put `codex.exe` on `PATH`. Windows denies directory listing on `C:\Program Files\WindowsApps`, so `agy-guard` resolves the package path through the Windows AppModel registry. If you placed `codex.exe` in a custom directory, set `classifier.codex_path` in `policy.yaml` to the full `.exe` path.
- **State database denied.** `failed to open state DB at ~/.codex/state_5.sqlite` happens when an agent runs `agy-guard test` inside Antigravity's terminal sandbox, which blocks writes to `~/.codex`. Real Antigravity hooks run on the host outside the sandbox and do not hit this error.
- **Not signed in.** Open Codex Desktop or run `codex login` and complete "Sign in with ChatGPT" once.

### `agy-guard test` reports `The token '&&' is not a valid statement separator`

Windows PowerShell 5.1 strips embedded double quotes before passing arguments to native `.exe` binaries. Running `agy-guard test 'ssh prod-server "docker ps && df -h"'` from PowerShell strips the inner quotes and hands PowerShell `&&` outside a string. Real Antigravity hooks send raw JSON over `stdin` and do not hit this issue. To dry-run quoted SSH commands from PowerShell, pipe JSON straight into `hook pre`:

```powershell
'{"conversationId":"t","cwd":"C:\\","toolCall":{"id":"1","name":"run_command","args":{"CommandLine":"ssh prod-server \"docker ps && df -h\""}}}' | agy-guard hook pre
```

### Classifier times out and returns `force_ask`

A cold `codex app-server` start plus the first model turn takes 4 to 8 seconds. Warm turns in the same conversation take 2.3 to 3.6 seconds. On slow networks or transient Codex delays, `agy-guard` fails closed to `force_ask` at `classifier.timeout_seconds`, which is 12 seconds by default, before Antigravity's 20-second hook timeout kills the process and fails open. Keep `classifier.timeout_seconds` at least 5 seconds lower than the `PreToolUse` `timeout` in `hooks.json`.

### Agent prompts too often on a safe server, folder, or command

Run `agy-guard review` to see recent escalated calls and the rule that fired:

- **Unknown SSH host.** Run `agy-guard ssh add <host> --tier dev --shell bash`, or pick `compute` or `prod`.
- **Out-of-workspace folder.** Run `agy-guard dir add <path> --access rw`.
- **Routine local binary.** Add the binary name to `safe_commands` in `policy.yaml`.
- **Dynamic PowerShell invocation.** Scripts that run `& $var` escalate to Stage 4 because the command target is dynamic. Call the literal command path or binary name when possible.

### Agent trips the circuit breaker

After 3 consecutive `deny` or `force_ask` results, or 20 total blocks in one conversation, Stage 3 stops calling the LLM and prompts you directly. Approving one call or running an allowed command resets the consecutive counter to 0. Adjust `circuit_breaker.max_consecutive_blocks` and `max_session_blocks` in `policy.yaml` if needed.

### Emergency bypass or uninstall

- **Temporary log-only mode.** Run `agy-guard mode shadow`.
- **Disable the hook.** Set `"enabled": false` under `"agy-guard"` in `~/.gemini/config/hooks.json` and run `agy-guard stop`.
- **Uninstall.** Remove `"agy-guard"` from `~/.gemini/config/hooks.json`, run `agy-guard stop`, and delete `~/.gemini/config/agy-guard` and `~/.agy-guard`.
