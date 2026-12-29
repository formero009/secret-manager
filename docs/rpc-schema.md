# RPC Schema（v1 契约）

本地能力内核：JSON-RPC 2.0 over Unix Domain Socket（换行分隔）。  
**MCP / 其他 agent 客户端只做适配，不复制 vault 业务逻辑。**

- Socket：`$SM_HOME/runtime/smd.sock`（默认 `~/.sm/runtime/smd.sock`）
- Human token：`$SM_HOME/runtime/human.token`（0600）
- Agent token：`$SM_HOME/runtime/agent.token`（0600）
- 连接后**必须先**调用 `rpc.hello` 绑定 principal；之后不可自封升级

相关规格：`SPEC.md` §4/§5/§8.6、`03-rpc-and-cli.md`。

---

## 1. 传输与帧

- 一行一个 JSON 对象，UTF-8，以 `\n` 结束
- Request：

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "secret.list",
  "params": {}
}
```

- Success：

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": { }
}
```

- Error（应用码在 `error.data.sm_code`）：

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32002,
    "message": "principal 'agent' is not allowed to call 'secret.get'",
    "data": { "sm_code": "permission_denied" }
  }
}
```

### 错误码 `sm_code`

| sm_code | 含义 |
|---------|------|
| `locked` | 未解锁 |
| `permission_denied` | principal 不够 |
| `not_found` | secret/profile 不存在 |
| `policy_denied` | allowlist / host 策略拒绝 |
| `exec_failed` | 子进程 / SSH / HTTP 执行失败 |
| `invalid_params` | 参数错误 |
| `unlock_failed` | 口令/恢复密钥错误 |
| `not_initialized` | 未 init |
| `already_initialized` | 已 init |
| `already_exists` | 名称冲突 |
| `unauthorized` | token 无效或未 hello |
| `method_not_found` | 未知方法 |
| `internal` | 内部错误 |

---

## 2. 鉴权：`rpc.hello`

每个连接首个业务调用前必须：

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "rpc.hello",
  "params": {
    "principal": "agent",
    "token": "<contents of agent.token>"
  }
}
```

→

```json
{
  "result": {
    "principal": "agent",
    "ok": true,
    "server": "sm-daemon/0.1.0"
  }
}
```

规则：

- token 必须与声明的 principal 匹配（human token ≠ agent）
- **agent 不能用 human token 变 human**；也不能在 hello 后改 principal
- 伪造 `SM_PRINCIPAL` 环境变量**不影响** daemon 侧权限（权限在服务端强制）

---

## 3. 权限矩阵

| 方法 | human | agent |
|------|:-----:|:-----:|
| `rpc.hello` | ✅ | ✅ |
| `session.status` | ✅ | ✅ |
| `session.unlock` | ✅ | ❌ |
| `session.lock` | ✅ | ❌ |
| `secret.list` | ✅ | ✅ |
| `secret.describe` | ✅ | ✅ |
| `secret.get` | ✅ | ❌ **恒失败** |
| `secret.set` | ✅ | ❌ |
| `secret.delete` | ✅ | ❌ |
| `profile.list` | ✅ | ✅ |
| `profile.get` | ✅ | ✅（仅元数据/refs） |
| `profile.set` | ✅ | ❌ |
| `profile.delete` | ✅ | ❌ |
| `use.run` | ✅ 本机程序免逐项授权 | ✅ 仅限本机，免逐项授权 |
| `use.ssh` | ✅ | ✅ |
| `use.http` | ✅ | ✅ |

原则：

1. **引用不传值**：agent 边界只传 name / ref / profile  
2. **Agent 无 get**：任何 agent principal 的 `secret.get` → `permission_denied`  
3. 响应不得包含 secret 明文字段（use.* 输出会脱敏）

---

## 4. 方法清单

### 4.1 session

#### `session.unlock`（human only）

```json
{ "method": "session.unlock", "params": { "password": "..." } }
// 或
{ "method": "session.unlock", "params": { "recovery_key": "..." } }
```

→ `{ "ok": true }`

#### `session.lock`（human only）

```json
{ "method": "session.lock", "params": {} }
```

→ `{ "ok": true }`

#### `session.status`

```json
{ "method": "session.status", "params": {} }
```

→

```json
{
  "unlocked": true,
  "ttl_seconds": 1200,
  "principal": "agent",
  "initialized": true,
  "home": "/Users/me/.sm",
  "entry_count": 3
}
```

### 4.2 secret

#### `secret.list`

```json
{ "method": "secret.list", "params": {} }
```

→

```json
{
  "entries": [
    { "name": "ssh/prod", "kind": "password", "labels": [] },
    { "name": "api/github", "kind": "token", "labels": [] }
  ]
}
```

#### `secret.describe`

```json
{ "method": "secret.describe", "params": { "name": "ssh/prod" } }
```

→ 元数据（无 value）

```json
{
  "name": "ssh/prod",
  "kind": "password",
  "labels": [],
  "id": "...",
  "created_at": "...",
  "updated_at": "..."
}
```

#### `secret.get`（human only）

```json
{ "method": "secret.get", "params": { "name": "ssh/prod" } }
```

- human → `{ "kind": "password", "value": "..." }`
- agent → `permission_denied`（响应体不得含明文）

#### `secret.set` / `secret.delete`（human only）

```json
{ "method": "secret.set", "params": { "name": "ssh/prod", "kind": "password", "value": "..." } }
{ "method": "secret.delete", "params": { "name": "ssh/prod" } }
```

### 4.3 profile

```json
{ "method": "profile.list", "params": { "action": "ssh|config" } }
{ "method": "profile.get", "params": { "name": "prod-jumper" } }
{ "method": "profile.set", "params": { /* 见下 */ } }
{ "method": "profile.delete", "params": { "name": "prod-jumper" } }
```

- `profile.list` / `profile.get`：**human 与 agent 均可**；只含元数据与 **secret 引用**，**永不含**密钥明文。
- `profile.set` / `profile.delete`：仅 human。

#### SSH profile.set

```json
{
  "method": "profile.set",
  "params": {
    "name": "prod-jumper",
    "action": "ssh",
    "host": "10.0.0.5",
    "port": 22,
    "user": "deploy",
    "auth": { "type": "password", "secret": "ssh/prod" },
    "jumps": []
  }
}
```

省略 `action` 时默认 `ssh`（兼容旧客户端）。

#### Config profile.set（整套非敏感配置 + `$secret` 引用）

```json
{
  "method": "profile.set",
  "params": {
    "name": "llm/openai",
    "action": "config",
    "labels": ["llm"],
    "data": {
      "base_url": "https://api.openai.com/v1",
      "model": "gpt-4o",
      "api_key": { "$secret": "llm/openai" }
    }
  }
}
```

`profile.get` 对 config 原样返回 `data`（含 `{"$secret":"…"}` 节点），**不 resolve**。Agent 应读取非敏感字段，并用 ref 调用 `use.*`。

### 4.4 `use.run`

可组合以下可选参数，所有凭据只传名称。

- `with` 将凭据值绑定到环境变量。
- `with_files` 与 `with` 使用相同的对象数组格式，环境变量指向临时文件。两组的 `as_env` 不能重名。
- `stdin_secret` 为单个凭据名，原样写入后关闭标准输入。省略时标准输入为空。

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
```

→

```json
{
  "exit_code": 0,
  "stdout": "...redacted...",
  "stderr": "...",
  "redacted": true,
  "timed_out": false
}
```

调用方和本机程序须可信。远端节点禁止转发此方法，旧策略中的程序名单不再生效。

### 4.5 `use.ssh`

推荐 profile；也可 ad-hoc（auth 只带 secret **名**）。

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

ad-hoc + 跳板：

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

→ `{ "exit_code", "stdout", "stderr", "redacted", "timed_out" }`  
**无** password / private_key / 临时路径字段。

### 4.6 `use.http`

服务端展开 `{{secret:name}}`：

```json
{
  "method": "use.http",
  "params": {
    "method": "GET",
    "url": "https://api.github.com/user",
    "headers": {
      "Authorization": "Bearer {{secret:api/github}}"
    },
    "body": null,
    "timeout_ms": 30000
  }
}
```

→ `{ "status", "headers", "body", "redacted", "timed_out" }`

---

## 5. Agent 接入示例（Python）

见仓库根目录 `examples/agent_client.py`：

```bash
export SM_HOME=~/.sm   # 或测试目录
# daemon 已启动且 vault 已 unlock
python3 examples/agent_client.py
```

行为：`rpc.hello(agent)` → `secret.list` 成功 → `secret.get` 失败（`permission_denied`）。

---

## 6. MCP 适配（`sm mcp`）

MCP **不是**第二套内核：stdio MCP 进程以 **agent** principal + `agent.token` 连接本地 socket，把 tool call 翻译成上表 RPC。

### 工具列表（无 get）

| MCP tool | RPC 方法 | 说明 |
|----------|----------|------|
| `secret_list` | `secret.list` | 列出元数据 |
| `secret_describe` | `secret.describe` | 单条元数据 |
| `use_run` | `use.run` | 环境变量、标准输入或私有临时文件注入 |
| `use_ssh` | `use.ssh` | SSH 远程命令 |
| `use_http` | `use.http` | HTTP + 模板展开 |

**禁止**暴露 `secret_get` / 任何返回明文 value 的 tool。

工具描述文案要求 agent：**不要索要或回显 secret 明文**；只传 name/ref/profile。

### Claude Code 配置示例

```json
{
  "mcpServers": {
    "sm": {
      "command": "sm",
      "args": ["mcp"],
      "env": {
        "SM_HOME": "/Users/you/.sm"
      }
    }
  }
}
```

或在项目 `.claude/settings.json` / 用户 MCP 配置中注册。  
前置：`sm daemon start`（或任意 CLI 命令自动拉起）、vault 已 `sm unlock`。

环境变量（可选覆盖）：

| 变量 | 含义 |
|------|------|
| `SM_HOME` | vault 根目录 |
| `SM_SOCKET` | socket 路径覆盖 |
| `SM_AGENT_TOKEN` | agent token 明文覆盖（默认读 `runtime/agent.token`） |

---

## 7. 契约测试要点

- [x] agent `secret.get` → `permission_denied`（daemon 侧）
- [x] agent `secret.list` / `secret.describe` 仅元数据
- [x] MCP `tools/list` 不含 get 类 tool
- [x] MCP / agent 示例不复制 vault 解密逻辑，只 RPC
