# sm — local secret manager

**Version: 0.1.0 (macOS MVP)**

> A local-first secret manager in Rust: humans can retrieve plaintext; agents can only
> use secrets by reference — plaintext never enters an LLM context.

本地 Rust CLI + daemon：统一保管密码、Token、SSH 私钥等敏感数据。  
规格见 [`docs/SPEC.md`](docs/SPEC.md)。验收记录见 [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md)。

人可以按需 `get` 明文；**Agent / LLM 默认只能 list + `use.*` 代执行，不能 `get`，RPC/MCP 不回传 secret。**

## 特性一览

- 🔐 加密 vault：口令 + base32 恢复密钥，Argon2id + XChaCha20-Poly1305
- 🧑‍💻 人用 CLI：`set` / `get` / `list` / `rm`，值走 stdin 不进 argv
- 🤖 Agent 安全通道：human / agent 双 principal，agent 端 `secret.get` 恒为 `permission_denied`
- ▶️ 代执行：`run`（env 注入 + 脱敏 + 审计）、`ssh`（密码 / 私钥 / 跳板链）、`http`（`{{secret:name}}` 展开）
- 📦 安全迁移：独立迁移密钥的 `.smpkg` 加密包，跨机器原子导入
- 🔌 MCP 适配：`sm mcp` 直接接入 Claude Code / Claude Desktop 等 MCP 客户端

## MVP 范围（0.1.0）

已交付（macOS）：

- Vault：`init` / 口令 + base32 恢复密钥 / unlock·lock / set·get·list·rm / `passwd`
- Daemon + 本地 JSON-RPC + human/agent principal（服务端权限矩阵）
- `run --with` 注入 env + 对本轮 secret 脱敏 + 审计（无明文）
- SSH：密码（ASKPASS，argv 无密码）、私钥（临时 0600 清理）、**jumps 跳板链**、`~/.ssh/known_hosts`
- HTTP：`{{secret:name}}` 展开 + host 策略
- 安全迁移 package v2：`migrate keygen|export|import|convert-v1`（`.smpkg`，排除 `runtime/`）
- Agent：RPC 示例 + `sm mcp` 适配（无 `secret_get`；含 `profile_list` / `profile_get`）
- **Config profile**：整套非敏感配置（如 LLM base_url/model）+ `{"$secret":"…"}` 引用；agent 可读、不展开
## 已知限制

- **无交互 TTY** / 完整交互式 SSH 登录壳（仅 remote command）
- macOS 与 Linux 非迁移业务能力已完成当前阶段验收；Windows 候选实现暂缓到真实
  Windows 环境，恢复清单见 [Windows 延期任务](docs/WINDOWS-DEFERRED.md)
- 安全迁移 package v2 已完成 macOS/Linux 的同平台安全路径；跨平台矩阵（PM4）和完整三平台
  发布仍等待 Windows 恢复验收
- **高熵脱敏有限**：优先 redact 本轮注入的 secret 值，非通用熵检测
- SSH 真实跳板/主机 **login success** 依赖可达环境；自动化覆盖规划、spawn、清理与无泄漏
- 非目标：多用户 RBAC、云 vault、生物识别唯一解锁、防本机 root 读内存

## Build / Test / Install

```bash
source "$HOME/.cargo/env"   # 若尚未配置 cargo
cargo build -p sm
cargo test
cargo clippy --workspace --all-targets -- -D warnings
./scripts/install-local.sh
```

`install-local.sh` 是本地升级的唯一推荐入口：先构建 release，再停止当前
daemon（包括已有的 `launchctl` 任务），原子替换 `~/.cargo/bin/sm`，最后启动
并校验 RPC API、构建指纹和实际进程路径。不要在 daemon 运行时直接执行
`cargo install`，否则磁盘上的 CLI 与内存中的旧 daemon 可能来自不同构建。

可选覆盖：`SM_INSTALL_PATH`、`SM_HOME`、`SM_LAUNCHD=auto|0|1`。

冒烟（临时 `SM_HOME`：init → set → list → run → migrate）：

```bash
./scripts/smoke.sh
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
# 模型/服务整套配置（敏感字段只写引用）
echo 'sk-...' | sm set llm/openai --kind token
sm profile set llm/openai --action config --labels llm \
  --data '{"base_url":"https://api.openai.com/v1","model":"gpt-4o","api_key":{"$secret":"llm/openai"}}'
sm profile show llm/openai --json        # agent 同权可读；无明文 key
sm ssh jumper -- uptime
sm run --with api/github=GITHUB_TOKEN -- gh api user
sm migrate export ./backup.smpkg --migration-key-file /secure/path/migration.key
# 另一台机器 / 新 SM_HOME：
sm migrate import ./backup.smpkg --migration-key-file /secure/path/migration.key && sm unlock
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
工具：`secret_list`、`secret_describe`、`profile_list`、`profile_get`、`use_run`、`use_ssh`、`use_http`。**无 `secret_get`。**
`profile_get` 对 config 返回完整非敏感 JSON，敏感字段保持 `{"$secret":"name"}`。

### Agent 远程运维的推荐路径

`use_run` 只运行本地 allowlist 内的程序，**不能**用来嵌套执行 `sm` 或 `ssh`。
需要远程执行时，agent 应直接调用 `use_ssh`；已知 profile 名时无需先列举 profile：

```json
{"profile":"smartit_239","command":["docker","ps","--format","table {{.Names}}\\t{{.Status}}"]}
```

不确定 profile 名时，先使用定向元数据查询，避免拉取整个 vault 的 profile 清单：

```json
{"action":"ssh","query":"239"}
```

同一轮排障应把相邻检查合并为一次 `use_ssh` 的 `script`，以复用单次跳板和认证开销：

```json
{
  "profile":"smartit_239",
  "script":"set -eu\ndocker ps --format 'table {{.Names}}\\t{{.Status}}'\ndocker logs --since 24h --tail 300 boss-scraper 2>&1 | grep -Ei 'error|exception|traceback|scrape' | tail -n 120 || true\n"
}
```

日志排查优先在远端使用 `docker logs --since` 与 `--tail` 缩小输出；不要先读取完整容器日志再在本地按行号筛选。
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
| `sm migrate keygen <path>` | 创建一次性 `.smpkg` 迁移密钥文件（不打印密钥） |
| `sm migrate export\|import <path>` | 使用独立迁移密钥打包/导入密文 vault（**不含 runtime/**） |
| `sm migrate convert-v1 <old.tgz> <new.smpkg>` | 显式验证并转换旧 v1 包 |
| `sm passwd` | 改口令（**保留恢复密钥 slot**） |
| `sm audit [-n N]` | 查看最近审计行（元数据，无明文） |
| `sm daemon run\|start\|stop\|status` | 守护进程 |
| `sm mcp` | MCP stdio 适配（agent，无 get） |

## 迁移

当前迁移格式是带独立 256-bit 迁移密钥的 package v2（`.smpkg`）。非交互脚本必须通过
`--migration-key-file` 提供私有 key file；key file 内容不进入 argv、环境变量或日志。

```bash
# 机器 A：key file 只创建一次，并通过安全渠道带到机器 B
sm migrate keygen /secure/path/migration.key
sm migrate export ./sm-backup.smpkg \
  --migration-key-file /secure/path/migration.key

# 机器 B（空的 SM_HOME）
export SM_HOME=/path/to/new-home
sm migrate import ./sm-backup.smpkg \
  --migration-key-file /secure/path/migration.key
sm unlock    # 原口令或恢复密钥
sm list
```

- v2 外层使用 `SMMIGR2\0`、HKDF-SHA-256 和 XChaCha20-Poly1305 authenticated stream；业务 payload
  压缩后加密，包含 `config.toml`、vault manifest、`master.wrap`、密文 entries、profiles 和 policy。
- `audit.log` 默认不迁移；human 显式指定 `--include-audit` 才纳入加密 payload。
- **排除** `runtime/`（session 解锁态、socket、token、pid、lock、endpoint descriptor）以及 `known_hosts`。
- 导入只接受不存在或安全的空 `SM_HOME`，完整验证后整目录原子安装；导入后 vault 保持 locked，token 在 staging
  中重新生成。
- v1 `tar.gz` 不会被静默导入；对可信来源的旧包使用隐藏输入的显式转换：

  ```bash
  sm migrate keygen /secure/path/new-migration.key
  sm migrate convert-v1 ./old.tgz ./converted.smpkg \
    --migration-key-file /secure/path/new-migration.key
  ```

  `convert-v1` 不修改原包，也不会先写入真实目标 `SM_HOME`；v1 缺少包级认证，只应转换可信来源。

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
scripts/smoke.sh  # 临时 SM_HOME 冒烟
docs/ACCEPTANCE.md
docs/SPEC.md
```

阶段规划见 [`docs/IMPLEMENTATION-PLAN.md`](docs/IMPLEMENTATION-PLAN.md)。  
安全原则与验收对照：[`docs/SPEC.md`](docs/SPEC.md) §7–§8、[`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md)。

## License

[MIT](LICENSE)
