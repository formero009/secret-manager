---
name: sm
description: Secret broker, SSH/HTTP/file-transfer proxy, sandboxed multi-machine code workspaces, encrypted vault sync, and human-only terminal handoff via `sm`. Use when tasks involve stored credentials, `{"$secret":"..."}` config profiles, remote SSH commands or `scp`-style transfers, `{{secret:name}}` HTTP calls, managed machines or `via` intranet relay, authorized cross-machine workspaces, `--ttl` expiry, `--local` secrets, or handing sensitive `sm` admin/recovery commands to the user.
---

`sm` is a local-first secret broker: agents discover metadata and execute actions by reference while secrets stay inside the daemon. Plaintext retrieval, vault mutations, policy signing, cluster admission, and recovery belong to the user's physical terminal.

## 1. Entry & Discovery First

Prefer `sm` MCP tools whenever connected. Fall back to read-only or brokered `sm` CLI commands only when MCP is unavailable.

1. **Discover before acting** — inspect metadata and topology before invoking execution tools:
   - `secret_list` / `secret_describe(name)` (CLI: `sm secret ls [--json]`, `sm secret describe <name> [--json]`) — inspect `name`, `kind`, `labels`, `description`, `scope` (`sync` | `local`), and optional `expires_at` (expired items are hidden from lists and rejected on describe/use).
   - `profile_list(action?, query?)` / `profile_get(name)` (CLI: `sm profile ls [-a ssh|config]`, `sm profile show <name> [--json]`) — locate SSH templates (`host`, `user`, `jumps`, `description`, `via_machine`) or config packages (`data` keeps sensitive fields as `{"$secret":"<name>"}`, never expanded).
   - `machine_list` (CLI: `sm machine ls [--json]`) — inspect managed machines in the cluster (`name`, `machine_id`, `platform`, `description`, `hub_enabled`).
   - `sync_status` / `sync_now(peer?)` (CLI: `sm sync status [--json]`, `sm sync [-p <peer>] [--json]`) — check LAN/Hub sync connectivity (`lan_enabled`, `hub_enabled`, `auto_sync_on_change`, `hub_tunnel_connected`) or pull/push encrypted `SMSYNC1\0` updates across human-configured backends.
2. **Route by target type** — choose the right tool family before executing:
   - **External target** (ordinary servers, jump hosts, HTTP APIs without `sm`) → `use_ssh`, `use_transfer`, `use_http`, `use_run` (with optional `via` to relay through a managed machine).
   - **Managed machine** (own hosts joined to the `sm` cluster with authorized repos) → `workspace_*` for UTF-8 code reading, editing, searching, and sandboxed build/test execution.
   - **Archives / binaries vs source code** → use `use_transfer` for path-level file/directory transfer (no file body in tool output); use `workspace_*` for bounded UTF-8 source slices inside authorized workspaces.
3. **Use references directly** — pass secret names, profile names, or `{{secret:name}}` templates into broker tools; keep plaintext out of prompts, files, and shell arguments.

## 2. Agent Execution Matrix

### External Targets (Non-`sm` Servers & APIs)

| Goal | MCP Tool (preferred) | CLI Equivalent | Key Rules |
|------|----------------------|----------------|-----------|
| Remote command | `use_ssh` | `sm ssh <profile> [-t 2m] [--via <m>] -- <cmd...>` | Pass `profile` + `command` string array (argv boundary) or `script` for multi-line shell (`command` and `script` are mutually exclusive). Batch related checks into one `script` to reuse jump/auth. |
| File upload / download | `use_transfer` | `sm transfer put\|get [-r] -p <profile> [--via <m>] <src> <dst>` | Path-level transfer (`direction: put\|get`, `local_path`, `remote_path`, optional `recursive`). Returns transfer summary only; use this for archives/binaries instead of base64 over SSH. |
| Authenticated HTTP | `use_http` | `sm http <url> [-X POST] [-H "Authorization: Bearer {{secret:ref}}"] [-d <body>\|--data-stdin] [-p <profile>] [--via <m>]` | Place `{{secret:name}}` in URL/headers/body; daemon expands server-side and redacts response. Subject to host allowlist. |
| Local CLI with env secret | `use_run` | `sm run -w <name>[=ENV] [-t 1m] [-C <cwd>] -- <cmd...>` | Allowlisted local binaries only (e.g. `gh`, `curl`). Default policy blocks interpreters and env dumpers; use `use_ssh` for remote hosts and `use_http` for APIs. |

**Intranet relay (`via`)**: Pass `via: "<machine>"` on `use_ssh`, `use_transfer`, or `use_http` to route through a managed machine that can reach private targets (overrides `via_machine` on the profile; pass `via: "local"` to force local execution). Relay is single-hop (`max_hops = 1`), and `{{secret:...}}` expands only on the target managed machine.

### Authorized Code Workspaces (Managed Machines)

Operate only on directories explicitly authorized by the user via `sm workspace add`. Pass `machine: "<name-or-id>"` (CLI `-M <machine>`) for remote managed machines, or omit/`"local"` for the local machine.

| Goal | MCP Tool | CLI Equivalent | Notes |
|------|----------|----------------|-------|
| List workspaces | `workspace_list` | `sm workspace ls [-M <m>] [--json]` | Shows `name`, `mode` (`readonly` \| `workspace-dev` \| `full`), `description`. |
| List files | `workspace_ls` | `sm workspace files <ws> [path] [-M <m>]` | Bounded by `max_depth` / `max_entries`; flags sensitive files. |
| Search code | `workspace_search` | `sm workspace search <ws> <query> [-M <m>] [--subpath <d>] [--glob <g>]` | UTF-8 source only; skips sensitive/binary files and redacts output. |
| Read slice | `workspace_read` | `sm workspace read <ws> <path> [-M <m>] [--start-line N --end-line N]` | Bounded UTF-8 text (`max_bytes`); binaries are denied (use `use_transfer`). |
| Exact edit | `workspace_edit` | `sm workspace edit <ws> <path> --old <old> --new <new> [-M <m>] [--replace-all]` | Atomic replacement; requires writable mode (`workspace-dev` or `full`). |
| Create / overwrite | `workspace_write` | `sm workspace write <ws> <path> [-M <m>] [--create-dirs] [--no-overwrite]` | CLI reads content from stdin; MCP takes `content`. |
| Run build / tests | `workspace_exec` | `sm workspace exec <ws> [-M <m>] [--cwd <d>] [-t 2m] -- <cmd...>` | MCP accepts `command[]` or `script` (mutually exclusive; `script` denied in `readonly`). OS sandbox + static guard + redaction apply. |

**Hard workspace guardrails** (enforced across all modes): `.env` / `.env.*` (except `.env.example`, `.env.sample`, `.env.template`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.kdbx`, `*.smpkg`, `id_rsa*`/`id_ed25519*`/`id_ecdsa*`/`id_dsa*` (except `.pub`), `.git/hooks`, `.git/config`, `$SM_HOME`, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.config/gcloud`, `~/.docker`, and symlink escapes outside the workspace are denied.

## 3. Human-Only Terminal Handoff

When a task requires any operation below, give the user the exact copy-pasteable command to run in a real physical terminal (TTY), along with why it is needed:

### View Plaintext (Physical TTY + Hub Root Password Per Call)
```bash
sm get <name>
```

### Create / Update Secrets, Profiles & Workspaces
```bash
# Value read from stdin or hidden prompt; --ttl sets expiry, --persist clears it, --local skips cluster sync
sm set <name> -k <password|private-key|token|blob> [-d "<desc>"] [--ttl 2h | --persist] [--local | --sync]

# External SSH profile (optional --via for default intranet relay, --ttl/--persist, --local/--sync)
sm profile set <name> --host <host> --user <user> --auth-type <password|private-key> --secret <ref> [-d "<desc>"] [--via <machine>]

# Config profile (non-sensitive JSON with {"$secret":"<ref>"} placeholders)
sm profile set <name> -a config --data '{"base_url":"https://...","api_key":{"$secret":"<ref>"}}' [-d "<desc>"] [--local | --sync]

# Clone an existing SSH profile (reuses jump topology & auth secret ref) for a sibling host
sm profile clone <source> <new-name> --host <new-host>

# Authorize a code workspace on the target managed machine
sm workspace add <dir> -n <alias> -m <readonly|workspace-dev|full> [-d "<desc>"]
```

### Policy Changes (`vault/policy.sig` HMAC Re-sign, Physical TTY Required)
```bash
sm policy list
sm policy allow-run <binary> [--agent]
sm policy deny-run <binary> [--agent]
sm policy allow-host <host> [--agent]
sm policy deny-host <host> [--agent]
```

### Cluster Admission, Sync Config & Managed-Machine Direct Ops (Human-Only)
```bash
# On existing cluster machine: generate short-lived one-time pairing code (physical TTY)
sm machine invite [--ttl 5m]

# On new machine: join by code (LAN automatic; pass --hub <url> across networks)
sm machine join <name> --code <code> [--hub [<url>]]
# Offline fallback: `sm machine export ./join.smpkg` then `sm machine join <name> ./join.smpkg [--hub]`

# Configure sync channels (LAN encrypted auto-discovery + zero-trust sm hub)
sm sync config auto <on|off>
sm sync config lan <on|off>
sm sync config hub --enable --url <smhub://host:port> --token-secret <ref>
sm hub online

# Direct managed-machine command & 4 MiB E2EE streaming transfer (human-only, never exposed to Agent/MCP)
sm ssh <machine> [--machine] [--cwd <dir>] -- <cmd...>        # or: sm machine exec <machine> -- <cmd...>
sm transfer put [-r] <local> <machine>:<path>                 # or: sm transfer get [-r] <machine>:<path> <local>
```

### Three-Tier Recovery & Emergency Unlock (Physical TTY Required)
```bash
sm unlock                                                                     # resume online Hub unlock
sm offline-unlock --ttl 2h                                                    # offline emergency memory unlock (max 24h)
sm hub rebuild --hub <smhub://host:port> -k <0600-hub-token-file>             # re-register S_hub on a new Hub
sm disaster-recover --backup <vault-or-smpkg> --name <name> [-k <mig-key>] [--hub <url> --hub-token-file <f>]
```

## 4. Error Decision Table

| Error Code | Meaning | Next Step for Agent |
|------------|---------|---------------------|
| `locked` | Local or target managed machine vault is locked. | Identify which machine is locked (`sync_status` / target `machine`), then ask the user to run `sm unlock` (online) or `sm offline-unlock --ttl 2h` (offline) on that machine. |
| `expired` | Secret or profile TTL elapsed. | Confirm the item name via `secret_describe` / `profile_get`, then ask the user to refresh it (`sm set ... --ttl <dur>` or `--persist`). |
| `permission_denied` | Action requires human principal (plaintext read, vault/policy/sync/workspace admin, or `peer.exec`/`peer.transfer`). | Switch to the matching broker tool (`use_*` / `workspace_*`), or hand the exact terminal command from Section 3 to the user. |
| `policy_denied` | Blocked by binary/host/transfer policy or workspace sandbox/blacklist. | Route to the intended tool (`use_ssh`/`use_http`/`use_transfer` instead of `use_run`; avoid sensitive paths or `.git/hooks`). If legitimately needed, ask the user to update policy via `sm policy allow-run\|allow-host` or adjust workspace mode. |
| `peer_unreachable` | Target managed machine is offline, unreachable on LAN, or disconnected from Hub. | Inspect `machine_list` and `sync_status`; ask the user to verify the peer's `sm daemon status`, LAN reachability, or `sm hub online`, or use `via: "local"` if direct access exists. |
| `workspace_conflict` | `workspace_edit` target text matched zero/multiple times, or `workspace_write` hit `overwrite: false`. | Call `workspace_read` to refresh exact file lines, then retry with a unique `old_text`, `replace_all: true`, or `overwrite: true` as appropriate. |
| `sync_auth_failed` | Cluster key mismatch, invalid Hub token, or foreign vault `lineage_id`. | Stop retrying sync; ask the user to inspect `sm sync config show`, verify the Hub token secret, and confirm the peer joined the same cluster (`sm machine join`) rather than running a separate `sm init`. |

## 5. Keeping This Skill Current

Check or refresh the embedded skill after upgrading `sm` (runs locally without daemon or unlock):

```bash
sm skill status
sm skill install
```
