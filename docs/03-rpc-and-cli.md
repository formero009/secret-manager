# 本地 RPC 与 CLI（草案）

## 进程模型

```text
sm (CLI)  ──┐
            ├── JSON-RPC over Unix Domain Socket（macOS/Linux）
MCP adapter ┘         │
                      ▼
                    smd（daemon）
                      │
                      ▼
                   ~/.sm/vault
```

- Windows 后做：Named Pipe，**同一套 JSON-RPC 方法**
- CLI 无 daemon 时可 **one-shot 内嵌模式**（可选）：适合 `init`/`unlock` 冷启动；日常 agent 走 daemon
- 每个连接建立时绑定 `principal`：`human` | `agent`

### principal 如何确定

| 来源 | 规则 |
|------|------|
| 交互式 CLI 默认 | `human`（TTY + 本地 uid 校验） |
| `SM_PRINCIPAL=agent` 或 agent socket token | `agent` |
| MCP 适配器 | 固定以 `agent` 连接 |
| 策略 | `policy.json` 可拒绝提权；**agent 不能自封 human** |

## 权限矩阵

| 方法 | human | agent |
|------|-------|-------|
| `session.unlock` / `lock` / `status` | ✅ | status 有限 / unlock 否 |
| `secret.list` / `secret.describe` | ✅ | ✅ |
| `secret.get` | ⚠️ 废除 daemon 免密 RPC（人工仅物理 TTY + Hub 根密码单次交互核验） | ❌ |
| `secret.set` / `secret.delete` | ✅（支持 `--ttl`、`--local`） | ❌ |
| `profile.list` / `get` / `set` / `delete` | ✅ | list/get(meta) ✅；改 ❌ |
| `use.run` | ✅ 本机程序免逐项授权 | ✅ 仅限本机，免逐项授权 |
| `use.ssh` | ✅ | ✅ |
| `use.transfer` | ✅ | ✅（可更严：大小/路径） |
| `use.http` | ✅ | ✅ |
| `peer.exec` | ✅（跨机受控机直连 argv 执行，输出全量脱敏） | ❌（RPC 拒绝且 MCP 不暴露） |
| `peer.transfer` | ✅（跨机受控机 4 MiB 流式互传，强封敏感禁区，零正文回传） | ❌（RPC 拒绝且 MCP 不暴露） |
| `machine.invite` | ✅（仅物理 TTY + 根密码） | ❌（RPC 拒绝且 MCP 不暴露） |
| `policy.*` | ✅（只读 `list`；变更需物理 TTY + 根密码重签 `policy.sig`） | ❌（MCP 不暴露） |
| `audit.query` | ✅ | ❌ 或只读摘要 |
| 本地维护命令 `migrate export/import/convert-v1` | ✅ | ❌；RPC/MCP 不暴露 |

迁移、init、passwd 等本地维护命令可以直接调用 sm-core，但仍必须执行 human-only guard。Agent 集成只持有 agent token/MCP interface，不得通过 RPC 获得迁移能力。

## RPC 方法（v1）

传输：换行或 length-prefix JSON；下文只定语义。

### session

```json
{ "method": "session.unlock", "params": { "password": "..." } }
{ "method": "session.unlock", "params": { "recovery_key": "..." } }
{ "method": "session.lock", "params": {} }
{ "method": "session.status", "params": {} }
→ { "unlocked": true, "ttl_seconds": 1200, "principal": "human" }
```

### secret

```json
{ "method": "secret.list", "params": {} }
→ { "entries": [ { "name": "ssh/prod", "kind": "password", "labels": [] } ] }

{ "method": "secret.describe", "params": { "name": "ssh/prod" } }

{ "method": "secret.get", "params": { "name": "ssh/prod" } }
→ human: { "kind": "password", "value": "..." }
→ agent: error code = permission_denied

{ "method": "secret.set", "params": { "name": "ssh/prod", "kind": "password", "value": "..." } }
{ "method": "secret.delete", "params": { "name": "ssh/prod" } }
```

### profile

```json
{ "method": "profile.list", "params": { "action": "ssh|config" } }
{ "method": "profile.get", "params": { "name": "prod-jumper" } }
{ "method": "profile.set", "params": { /* ssh 或 config 对象，仅 secret 引用 */ } }
```

Config 示例：

```json
{
  "method": "profile.set",
  "params": {
    "name": "llm/openai",
    "action": "config",
    "data": {
      "base_url": "https://api.openai.com/v1",
      "model": "gpt-4o",
      "api_key": { "$secret": "llm/openai" }
    }
  }
}
```

Agent 可 get/list；`data` 中 `$secret` **不展开**。
### use.run

```json
{
  "method": "use.run",
  "params": {
    "with": [{ "secret": "api/github", "as_env": "GITHUB_TOKEN" }],
    "argv": ["gh", "api", "user"],
    "cwd": null,
    "timeout_ms": 60000
  }
}
→ {
  "exit_code": 0,
  "stdout": "...redacted...",
  "stderr": "...redacted...",
  "redacted": true
}
```

`stdin_secret` 指定通过标准输入传递的凭据名。`with_files` 与 `with` 的格式相同，传给程序的是临时文件路径。两者可与 `with` 同时使用。

本机执行前校验策略签名，旧程序名单不再生效。仅向受信程序注入凭据。返回前替换本次注入的完整原值。注入凭据时，标准输出或标准错误达到 256 KiB 的捕获上限会隐藏该路输出，避免截断的凭据片段外露。注入后若命令超时，两路已捕获的输出都会被隐藏。

### use.ssh

```json
{
  "method": "use.ssh",
  "params": {
    "profile": "prod-jumper",
    "command": ["uptime"],
    "allocate_tty": false,
    "timeout_ms": 120000
  }
}
```

或 ad-hoc（仍不返回密钥）：

```json
{
  "method": "use.ssh",
  "params": {
    "host": "10.0.0.5",
    "user": "deploy",
    "auth": { "type": "private_key", "secret": "ssh/prod-key" },
    "jumps": [
      {
        "host": "jumper.example.com",
        "user": "jump",
        "auth": { "type": "password", "secret": "ssh/jumper-pass" }
      }
    ],
    "command": ["hostname"]
  }
}
```

实现要点：

- 密码：进程内 askpass / 库，**禁止**拼进 argv
- 私钥：临时文件 0600 或 ssh-agent 注入，结束清理
- 跳板：按 `jumps` 链构造 ProxyJump 或等价多跳；**每跳 auth 独立**
- 返回：exit_code + 脱敏 stdout/stderr；无 secret 字段

### use.transfer

路径级文件传输（**Agent 必备**）。认证模型与 `use.ssh` 相同；**文件正文不得**出现在请求「内容字段」或响应中（请求只带路径）。

```json
{
  "method": "use.transfer",
  "params": {
    "direction": "put",
    "profile": "prod-jumper",
    "local_path": "/home/user/work/app.tgz",
    "remote_path": "/opt/app/app.tgz",
    "recursive": false,
    "timeout_ms": 300000
  }
}
→ {
  "exit_code": 0,
  "bytes": 1048576,
  "sha256": "optional-hex",
  "stderr_redacted": "",
  "duration_ms": 1200
}
```

`direction`: `put` | `get`。
ad-hoc host/user/auth/jumps 与 `use.ssh` 对齐（仍不返回密钥）。
实现：系统 `scp`（或等价）+ 现有 ASKPASS / IdentityFile / ProxyJump。
策略：本地路径 allowlist 或禁 `..`、大小上限；超限 → `policy_denied` / `invalid_params`。
**禁止**：响应或错误信息中的临时私钥路径、文件正文。

### use.http

```json
{
  "method": "use.http",
  "params": {
    "method": "GET",
    "url": "https://api.github.com/user",
    "headers": { "Authorization": "Bearer {{secret:api/github}}" },
    "body": null,
    "timeout_ms": 30000
  }
}
→ { "status": 200, "headers": {}, "body": "...", "redacted": true }
```

- host allowlist（全局或 profile）
- `{{secret:name}}` 仅服务端展开

## CLI 映射（人用）

```text
sm init [--name <name>] [--hub <url> -k <token-file>] [--password-stdin]
sm unlock | lock | status [--json]
sm offline-unlock [--ttl <duration>]                                                                 # 离线应急内存解锁（仅物理 TTY）
sm disaster-recover --backup <path> --name <name> [-k <key-file>] [--hub <url> --hub-token-file <f>] # 凭根密码 + RecoveryKey 灾备恢复（仅物理 TTY）
sm passwd [--password-stdin]
sm policy list [--json] | allow-host|deny-host <host> [--agent] # 变更需物理 TTY 根密码重签 policy.sig

sm secret set <name> -k password|private-key|token|blob [-d <text>] [--ttl <duration>] [--local]   # 顶层快捷: sm set
sm secret get <name>                                                                                 # 仅真实物理 TTY + Hub 根密码单次交互核验（顶层快捷: sm get）
sm secret list|ls [--json]                                                                           # 顶层快捷: sm list / sm ls
sm secret describe|info <name> [--json]                                                              # 顶层快捷: sm describe
sm secret rm|remove|delete [-y|--yes] <name>                                                         # 顶层快捷: sm rm

sm profile list|ls|show|set|clone|rm   # 外部 SSH / config profiles（-a/-f/-d/--via）
sm run [-w <name>[=ENV]] [--stdin-secret <name>] [--with-file <name>[=ENV]] [-t <duration>] [-C <cwd>] -- <cmd>...
sm ssh <profile|machine|--host ...> [--machine] [--cwd <dir>] [-t <duration>] [--via <machine>] -- <remote command...>
sm transfer put [-r] [-M <machine>|-p <profile>] [-t <duration>] [--via <machine>] <local> <remote|machine:path>
sm transfer get [-r] [-M <machine>|-p <profile>] [-t <duration>] [--via <machine>] <remote|machine:path> <local>
sm http <url> [-X <method>] [-H "Name: Value"] [-d <body>|--data-stdin] [-t <duration>] [-p <profile>] [--via <machine>]

sm workspace add <path> [-n <alias>] [-m readonly|workspace-dev|full] [-d <text>] [-f]
sm workspace list|ls|show|rm
sm workspace files <workspace> [path] [-M <machine>] [--max-depth N] [--max-entries N] [--json]
sm workspace read <workspace> <path> [-M <machine>] [--start-line N] [--end-line N] [--max-bytes N] [--json]
sm workspace write <workspace> <path> [-M <machine>] [--create-dirs] [--no-overwrite] [--json]      # 正文从 stdin 读取
sm workspace edit <workspace> <path> --old <text> --new <text> [-M <machine>] [--replace-all] [--json]
sm workspace search <workspace> <query> [-M <machine>] [--subpath <dir>] [--glob <pattern>] [--max-results N] [--context N] [--json]
sm workspace exec <workspace> [-M <machine>] [--cwd <dir>] [-t <duration>] [--json] -- <cmd...>

sm machine init <name> [--hub] [-d <text>] [--cluster-key-out <file>]
sm machine invite [--ttl <duration>] [--json]                          # 生成一次性配对码（仅物理 TTY + 根密码）
sm machine exec <machine> [-t <duration>] [--cwd <dir>] [--json] -- <cmd...> # 跨机受控机 argv 执行（仅人类，输出脱敏）
sm machine join <name> --code <code> [--hub] [-d <text>]               # 配对码免传文件入群（首选）
sm machine export <package.smpkg> [-k <mig-key-file>] [--include-audit]
sm machine join <name> [package.smpkg] [-k <mig-key-file>] [--cluster-key-file <file>] [--hub]
sm machine set <name> [--hub|--no-hub] [-d <text>]
sm machine list|ls|show|rm|keygen|export-key

sm sync [-p <peer>] [--json]
sm sync status [--json]
sm sync config [show] [--json]
sm sync config auto <on|off>
sm sync config lan <on|off>
sm sync config hub [--enable|--disable] [--url <url>] [--token-secret <ref>]

sm hub keygen <token-file>
sm hub init --data-dir <dir> [-k <token-file>] [--root-password-stdin]
sm hub rebuild --hub <url> -k <token-file>                             # 新 Hub 重建 S_hub（仅物理 TTY）
sm hub run -l <addr> --data-dir <dir> -k <token-file>
sm hub online [--json]

sm daemon run|start|stop|status
sm migrate keygen <private-key-file>
sm migrate export <package.smpkg> [-k <path>] [--include-audit]
sm migrate import <package.smpkg> [-k <path>]
sm migrate convert-v1 <old.tgz> <new.smpkg> [-k <path>] [--include-audit]
sm audit [-n <limit>] [--json]
sm completions <bash|zsh|fish|powershell>
sm skill install [--target agents|claude|codex|gemini] [--dir <skills-root>] [--force] [--json]  # 纯本地离线同步内嵌 Agent Skill（无需 daemon/vault）
sm skill status [--target agents|claude|codex|gemini] [--dir <skills-root>] [--json]
sm skill uninstall [--target agents|claude|codex|gemini] [--dir <skills-root>] [--json]
```

> 说明：CLI 层统一 `kebab-case`（如 `private-key`）与人性化时长（`-t 30s`/`2m`）；底层 Vault 磁盘存储与 JSON-RPC / MCP 协议字段仍保持 `snake_case`（如 `"private_key"`、`"timeout_ms"`）不变。已移除受控机器间的 `git` / `s3` / `direct SSH`（`sm peer-rpc`）同步与传输路径，统一使用 **LAN 加密自动发现直连（优先） + `sm hub`（异地穿透与离线盲存兜底）**；daemon 不再提供免密 `secret.get` RPC，人工查看明文必须经真实物理 TTY + Hub 根密码单次交互核验。

Agent **不提供** `sm get` 的 RPC 等价物；CLI 若检测为 agent 环境亦应拒绝。

## 错误码（建议）

| code | 含义 |
|------|------|
| `locked` | 未解锁 |
| `permission_denied` | principal 不够 |
| `not_found` | secret/profile 不存在 |
| `policy_denied` | allowlist/确认失败 |
| `exec_failed` | 子进程/SSH/HTTP 失败（可附 exit/status） |
| `invalid_params` | 参数错误 |
| `migration_key_invalid` | 迁移 key 错误或 package 认证失败 |
| `migration_key_required` | 非交互模式未提供 private key file |
| `migration_key_file_insecure` | key file 权限、owner、类型或 DACL 不安全 |
| `unsupported_package` | package/vault version 或算法不支持 |
| `legacy_package_requires_conversion` | v1 必须先显式转换 |
| `unsafe_migration_archive` | 归档路径、entry type、碰撞或大小检查失败 |
| `import_target_not_empty` | import 目标不是空目录 |

## 审计事件（无明文）

```json
{
  "ts": "...",
  "principal": "agent",
  "method": "use.ssh",
  "profile": "prod-jumper",
  "target": "10.0.0.5",
  "result": "ok",
  "exit_code": 0
}
```

transfer 审计另含 `direction`、`local_path`、`remote_path`、`bytes`（无正文）。
