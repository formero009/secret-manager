# sm — 本地密钥管理器

> **人可以取明文，Agent 只能凭引用代执行 —— 明文永不进入模型上下文。**
>
> *A local-first secret manager in Rust: humans retrieve plaintext, agents only use secrets by reference.*

`sm` 是一个本地 Rust CLI + daemon，把密码、API Token、SSH 私钥等敏感数据统一放进一个加密
vault。它为 AI Agent 时代而设计：**Agent 不需要知道明文也能完成任务** —— 通过 `sm` 调用本地代执行
（`run` / `ssh` / `http`），密钥在 daemon 内最后一刻解密，全程不进入 LLM 上下文，也不出现在
工具回传里。

## 为什么需要 sm

AI Agent 让一个老问题变成了新问题：**要让 Agent 干活，就得给它凭据；给了凭据，明文就到处泄漏。**

- 把 API Key 贴进配置文件或聊天窗口 → 明文进入日志、历史和模型上下文
- `.env` 文件散落各处，权限混乱，误提交防不胜防
- Agent 只是想「用一下」密钥，传统方案却只能把明文「给它看」

sm 的答案：**保管与使用分离，Agent 可用而不可见。**

| | 传统做法 | sm |
|---|---|---|
| 密钥存放 | `.env`、笔记、钥匙串散落各处 | 一个加密 vault |
| Agent 拿到什么 | 明文 | 引用（一个名字） |
| 密钥在哪使用 | 模型上下文 / 工具参数 | daemon 内部代执行 |
| 事后审计 | 无 | 元数据级审计（不含明文） |

## 核心能力

- 🔐 **加密保管** — 口令 + base32 恢复密钥解锁；Argon2id 密钥派生，XChaCha20-Poly1305 认证加密
- 🙅 **Agent 永远读不到明文** — human/agent 双通道，服务端权限矩阵；agent 调用 `secret.get` 恒为 `permission_denied`
- ▶️ **代执行，不交明文**
  - `run`：把 secret 注入子进程环境变量，本轮输出自动脱敏
  - `ssh`：密码 / 私钥 / 跳板链执行远程命令；密码不进 argv，私钥临时文件 0600 用完即删
  - `http`：`{{secret:name}}` 模板展开 + 主机白名单策略
- 👤 **Config profile** — 整套非敏感配置（如 LLM 的 base_url/model）统一托管，敏感字段只存
  `{"$secret":"…"}` 引用：Agent 可读、不可展开
- 🔌 **MCP 即插即用** — `sm mcp` 直接接入 Claude Code / Claude Desktop 等 MCP 客户端
- 📦 **跨机安全迁移** — 独立迁移密钥的 `.smpkg` 加密包，整目录原子导入；运行时状态不出本机
- 🖥️ **本地优先** — 数据与 daemon 全部在本机，零云依赖

**平台支持**：macOS 与 Linux；Windows 支持规划中。

## 使用场景

| 场景 | 做法 |
|------|------|
| AI Agent 调用付费 API | Key 存 vault，Agent 走 `use_http` 或 config profile，上下文无明文 |
| Agent SSH 远程运维 | 密码 / 私钥 / 跳板链代执行远程命令，可多命令合并复用连接 |
| CLI 工具鉴权 | `sm run --with api/github=GITHUB_TOKEN -- gh api user`，密钥只存在于该进程 |
| 个人密码管理 | `set` / `get` / `list`，值走 stdin，从不进入命令行参数 |
| 换机 / 备份 | `migrate export` / `import`，完整校验后原子安装，导入后仍保持上锁 |

## 快速开始

从源码构建（需要 Rust 工具链）：

```bash
git clone https://github.com/formero009/secret-manager.git
cd secret-manager
cargo build --release -p sm
# 将 target/release/sm 加入 PATH
```

30 秒上手：

```bash
sm init                                             # 创建 vault：口令 + 恢复密钥
echo 'my-token' | sm set api/github --kind token    # 值走 stdin，不进 argv
sm list
sm run --with api/github=GITHUB_TOKEN -- gh api user   # 代执行：明文不出现在输出
sm lock
```

接入 Claude Code / Claude Desktop（MCP）：

```json
{
  "mcpServers": {
    "sm": {
      "command": "sm",
      "args": ["mcp"],
      "env": { "SM_HOME": "/Users/you/.sm" }
    }
  }
}
```

Agent 侧只会看到 `secret_list` / `use_run` / `use_ssh` / `use_http` 这类工具 —— **没有
`secret_get`**。

---

# 技术细节

## 架构

```text
人类  ──CLI（human token）──▶ ┌─────────────┐ ── 取明文（仅 human）
Agent ──MCP/RPC（agent token）▶ │  sm daemon  │ ── run / ssh / http 代执行（不回传明文）
                              └─────────────┘
                                 ▲
                            加密 vault（~/.sm）
```

- **Broker 模型**：跨 Agent 边界只传 secret 引用 / profile 名，由 daemon 解密并执行
- **本地 RPC 是内核**：MCP 只是 client 适配层，不复制第二套权限逻辑
- **审计**：只记录元数据（谁、何时、做了什么），不含明文
- 数据目录默认 `~/.sm`，可用 `SM_HOME` 覆盖

## 命令一览

| 命令 | 说明 |
|------|------|
| `sm init` | 创建 vault，口令 + base32 恢复密钥 |
| `sm unlock` / `lock` / `status` | 会话管理 |
| `sm set` / `get` / `list` / `rm` | 人用 CRUD（get 仅 human） |
| `sm run --with NAME[=ENV] -- cmd…` | 注入 env 后执行（策略 allowlist） |
| `sm profile …` / `sm ssh` / `sm http` | profile 管理与 action 执行 |
| `sm migrate keygen\|export\|import\|convert-v1` | 安全迁移（`.smpkg`） |
| `sm passwd` | 改口令（保留恢复密钥 slot） |
| `sm audit [-n N]` | 最近审计行（仅元数据） |
| `sm daemon run\|start\|stop\|status` | 守护进程 |
| `sm mcp` | MCP stdio 适配（agent，无 get） |

日常示例：

```bash
sm set ssh/prod --kind password                     # 值走 stdin / 交互
sm profile set jumper --host bastion.example --user ops \
  --auth-type password --secret ssh/prod            # SSH profile（可含跳板链）
sm ssh jumper -- uptime

echo 'sk-...' | sm set llm/openai --kind token
sm profile set llm/openai --action config --labels llm \
  --data '{"base_url":"https://api.openai.com/v1","model":"gpt-4o","api_key":{"$secret":"llm/openai"}}'
sm profile show llm/openai --json                   # agent 同权可读；无明文 key
```

## Daemon 与 RPC

```bash
sm daemon start   # 或任意 CLI 自动拉起
# socket:      $SM_HOME/runtime/smd.sock
# human token: $SM_HOME/runtime/human.token
# agent token: $SM_HOME/runtime/agent.token
```

Agent 连接：先 `rpc.hello`（`principal=agent` + agent token），再 `secret.list` / `use.*`。
**`secret.get` 对 agent 恒为 `permission_denied`。** 完整 RPC 契约见
[`docs/rpc-schema.md`](docs/rpc-schema.md)。

MCP 工具集：`secret_list`、`secret_describe`、`profile_list`、`profile_get`、`use_run`、
`use_ssh`、`use_http`；`profile_get` 对 config 返回完整非敏感 JSON，敏感字段保持
`{"$secret":"name"}`。示例客户端：`python3 examples/agent_client.py`（list 成功；get →
permission_denied）。

可选环境变量：`SM_SOCKET`、`SM_AGENT_TOKEN`；仅用进程内会话（不启 daemon）：`SM_NO_DAEMON=1`。

## SSH 细节

- 支持密码（ASKPASS，密码不进 argv）、私钥（临时文件 0600，用后删除）、跳板链 `jumps`
- 只执行远程命令（非交互，无 TTY）；复用 `~/.ssh/known_hosts`
- Agent 运维建议：相邻检查合并为一次 `use_ssh` 的 `script`，复用跳板与认证开销；远端用
  `docker logs --since/--tail` 限制输出

## 迁移（.smpkg v2）

```bash
# 机器 A：key file 只创建一次，经安全渠道带到机器 B
sm migrate keygen /secure/path/migration.key
sm migrate export ./sm-backup.smpkg \
  --migration-key-file /secure/path/migration.key

# 机器 B（空的 SM_HOME）
sm migrate import ./sm-backup.smpkg \
  --migration-key-file /secure/path/migration.key
sm unlock    # 原口令或恢复密钥
```

- 外层 `SMMIGR2\0` + HKDF-SHA-256 + XChaCha20-Poly1305 认证流；业务负载压缩后加密
- 排除 `runtime/`（解锁态、socket、token、pid 等）与 `known_hosts`；`audit.log` 仅在显式
  `--include-audit` 时纳入
- 导入只接受不存在或安全的空 `SM_HOME`，完整验证后整目录原子安装；导入后 vault 保持 locked
- v1 `tar.gz` 不会被静默导入，需对可信来源显式执行 `sm migrate convert-v1`

## 改口令

```bash
sm passwd
# 或
SM_PASSWORD=old sm passwd --new-password new
```

需要当前登录口令验证后重写 password slot；**恢复密钥 slot 保留**，主密钥不变，条目无需重加密。

## 策略（`vault/policy.json`）

`sm init` 写入默认模板，主要字段：

| 字段 | 含义 |
|------|------|
| `run.human_allow_all` | human `sm run` 是否允许任意二进制（默认 true） |
| `run.human_allowed_binaries` | `human_allow_all=false` 时的 basename 白名单 |
| `run.agent_allowed_binaries` | agent `use.run` 白名单（默认 `gh`, `curl`） |
| `http.human_allow_all` / `http.human_allowed_hosts` | human HTTP 主机策略 |
| `http.agent_allow_localhost` | agent 默认可访问 loopback |
| `http.agent_allowed_hosts` | agent 额外主机（支持 `*.example.com`） |
| `http.max_redirects` / `http.default_timeout_ms` | HTTP 客户端限制 |

## 范围边界

- SSH 仅远程命令执行，无交互 TTY / 登录壳
- 脱敏聚焦本轮注入的 secret 值，非通用熵检测
- 非目标：多用户 RBAC、云 vault、生物识别唯一解锁、防本机 root 读内存

## 构建与测试

```bash
cargo build
cargo test
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

冒烟测试（临时 `SM_HOME`：init → set → list → run → migrate，不触碰真实 vault）：

```bash
./scripts/smoke.sh
```

本机安装 / 升级请统一使用 `./scripts/install-local.sh`：先 release 构建，停止现有
daemon（含 launchctl 任务），原子替换二进制，再启动并校验 RPC API、构建指纹与进程路径。
可选覆盖：`SM_INSTALL_PATH`、`SM_HOME`、`SM_LAUNCHD=auto|0|1`。

## 代码布局

```text
crates/sm-core/    # vault、crypto、session、migrate、policy
crates/sm-rpc/     # JSON-RPC 类型与权限矩阵
crates/sm-actions/ # run / ssh / http 执行与脱敏
crates/sm/         # CLI + daemon
tests/             # 集成测试（临时 SM_HOME）
scripts/           # 冒烟与安装脚本
docs/              # 规格与设计文档
```

## 文档

- [`docs/SPEC.md`](docs/SPEC.md) — 完整规格与安全原则
- [`docs/01-threat-model.md`](docs/01-threat-model.md) — 威胁模型
- [`docs/02-vault-layout.md`](docs/02-vault-layout.md) — vault 存储布局
- [`docs/03-rpc-and-cli.md`](docs/03-rpc-and-cli.md) — RPC 与 CLI
- [`docs/04-ssh-action.md`](docs/04-ssh-action.md) — SSH action
- [`docs/rpc-schema.md`](docs/rpc-schema.md) — RPC 契约

## License

[MIT](LICENSE)
