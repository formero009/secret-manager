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
| `secret.get` | ✅ | ❌ |
| `secret.set` / `secret.delete` | ✅ | ❌ |
| `profile.list` / `get` / `set` / `delete` | ✅ | list/get(meta) ✅；改 ❌ |
| `use.run` | ✅ | ✅（更严策略） |
| `use.ssh` | ✅ | ✅ |
| `use.http` | ✅ | ✅ |
| `audit.query` | ✅ | ❌ 或只读摘要 |
| `migrate.export` | ✅ | ❌ |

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
{ "method": "profile.list", "params": { "action": "ssh" } }
{ "method": "profile.get", "params": { "name": "prod-jumper" } }
{ "method": "profile.set", "params": { /* ssh/http profile 对象 */ } }
```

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

策略：`policy.run.allowed_binaries`、`policy.run.agent_require_confirm` 等。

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
sm init
sm unlock | lock | status
sm set <name> [--kind password|private_key|token]
sm get <name>
sm list
sm rm <name>

sm profile list|show|edit   # SSH/HTTP profiles

sm run  --with <name>[=ENV] -- <cmd>...
sm ssh  <profile|--host ...> -- <remote command...>
sm http --url ... --header "Authorization: Bearer {{secret:api/x}}"

sm daemon start|stop|status
sm migrate export|import <path>
sm audit
```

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
