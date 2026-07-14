# sm — local secret manager

本地 Rust CLI + daemon：统一保管密码、Token、SSH 私钥等敏感数据。  
规格见 [`docs/SPEC.md`](docs/SPEC.md)。当前进度：**P0–P7**（vault、daemon、RPC、run/ssh/http、migrate、agent/MCP）。

## Build / Test

```bash
source "$HOME/.cargo/env"   # 若尚未配置 cargo
cargo build -p sm
cargo test
```

## 快速试用（临时目录）

```bash
export SM_HOME="$(mktemp -d)"
cargo run -p sm -- init          # 或 SM_PASSWORD=... cargo run -p sm -- init
echo 'my-password' | cargo run -p sm -- set ssh/prod --kind password
cargo run -p sm -- list
cargo run -p sm -- get ssh/prod
cargo run -p sm -- lock
cargo run -p sm -- unlock
cargo run -p sm -- status
cargo run -p sm -- daemon status
```

CLI 默认会 **自动拉起 daemon** 并走本地 RPC。仅用进程内会话（无 daemon）时：

```bash
export SM_NO_DAEMON=1
```

## 日常流程（人）

```bash
sm init
sm set ssh/prod --kind password          # 值走 stdin / 交互，不进 argv
sm profile set jumper --host bastion.example --user ops \
  --auth-type password --secret ssh/prod
sm ssh jumper -- uptime
sm run --with api/github=GITHUB_TOKEN -- gh api user
sm migrate export ./backup.tgz
# 另一台机器 / 新 SM_HOME：
sm migrate import ./backup.tgz && sm unlock
```

## Daemon / Agent / MCP

```bash
cargo run -p sm -- daemon start   # 或 CLI 自动 start
# socket: $SM_HOME/runtime/smd.sock
# human token: $SM_HOME/runtime/human.token
# agent token: $SM_HOME/runtime/agent.token
```

Agent 连接：先 `rpc.hello`（`principal=agent` + agent token），再 `secret.list` / `use.*`。  
**`secret.get` 对 agent 恒为 `permission_denied`。**

完整 RPC 契约见 [`docs/rpc-schema.md`](docs/rpc-schema.md)。

### 示例 agent 客户端（Python）

```bash
export SM_HOME=~/.sm
sm daemon start && sm unlock
python3 examples/agent_client.py
# list 成功；get → permission_denied
```

### MCP 适配（`sm mcp`）

MCP 仅为 agent 适配层：stdio JSON-RPC → 本地 RPC（固定 principal=agent）。  
工具：`secret_list`、`secret_describe`、`use_run`、`use_ssh`、`use_http`。**无 `secret_get`。**

Claude Code / Claude Desktop 配置示例：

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

开发时可用 cargo 路径：

```json
{
  "mcpServers": {
    "sm": {
      "command": "cargo",
      "args": ["run", "-q", "-p", "sm", "--", "mcp"],
      "env": { "SM_HOME": "/Users/you/.sm" }
    }
  }
}
```

前置：`sm daemon start`（或任意 CLI 自动拉起）、`sm unlock`。可选环境变量：`SM_SOCKET`、`SM_AGENT_TOKEN`。

## 命令

| 命令 | 说明 |
|------|------|
| `sm init` | 创建 vault，口令 + base32 恢复密钥 |
| `sm unlock` / `lock` / `status` | 会话 |
| `sm set` / `get` / `list` / `rm` | 人用 CRUD（get 仅 human） |
| `sm run --with NAME[=ENV] -- cmd…` | 注入 env 后执行（策略 allowlist） |
| `sm profile …` / `sm ssh` / `sm http` | profile 与 action |
| `sm migrate export\|import <path>` | 跨机打包密文 vault（**不含 runtime/**） |
| `sm passwd` | 改口令（**保留恢复密钥 slot**） |
| `sm audit [-n N]` | 查看最近审计行（元数据，无明文） |
| `sm daemon run\|start\|stop\|status` | 守护进程 |
| `sm mcp` | MCP stdio 适配（agent，无 get） |

## 迁移

```bash
# 机器 A
sm migrate export ./sm-backup.tgz

# 机器 B（空的 SM_HOME）
export SM_HOME=/path/to/new-home
sm migrate import ./sm-backup.tgz
sm unlock    # 原口令或恢复密钥
sm list
```

- 包内：`config.toml`、`vault/manifest.json`、`master.wrap`、`entries/`、`profiles/`、`policy.json`、可选 `audit.log`，以及 `sm-migrate.json` 标记。
- **排除** `runtime/`（session 解锁态、socket、token、pid）。
- 导入校验 `format_version`；导入后必须重新 `unlock`。
- 目标 `SM_HOME` 若已初始化会失败（避免覆盖）。

## 改口令

```bash
sm passwd
# 或
SM_PASSWORD=old sm passwd --new-password new
```

- 需要当前**登录口令**（不是恢复密钥）验证后重写 password slot。
- **恢复密钥 slot 保留**，旧恢复密钥仍可解锁；主密钥不变，条目无需重加密。

## 策略（`vault/policy.json`）

`sm init` 写入默认模板，主要字段：

| 字段 | 含义 |
|------|------|
| `run.human_allow_all` | human `sm run` 是否允许任意二进制（默认 true） |
| `run.human_allowed_binaries` | 当 `human_allow_all=false` 时的 basename 白名单 |
| `run.agent_allowed_binaries` | agent `use.run` 白名单（默认 `gh`, `curl`） |
| `http.human_allow_all` / `http.human_allowed_hosts` | human HTTP 主机策略 |
| `http.agent_allow_localhost` | agent 默认可访问 loopback |
| `http.agent_allowed_hosts` | agent 额外主机（支持 `*.example.com`） |
| `http.max_redirects` / `http.default_timeout_ms` | HTTP 客户端限制 |

## Workspace

```text
crates/sm-core/   # vault、crypto、session、migrate、policy
crates/sm-rpc/    # JSON-RPC 类型与权限矩阵
crates/sm-actions/# run / ssh / http 执行与脱敏
crates/sm/        # CLI + daemon
```

后续阶段见 [`docs/IMPLEMENTATION-PLAN.md`](docs/IMPLEMENTATION-PLAN.md)。
