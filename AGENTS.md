# sm（secret-manager）

本地 **Rust** CLI + 可选 daemon：统一保管密码、Token、SSH 私钥等敏感数据。  
**人**可 `get` 明文；**Agent / LLM** 默认只能通过引用 + 本地代执行（`run` / `ssh` / `http`）使用，**明文不得进入模型上下文或工具回传**。  
命令名：`sm`。数据目录默认 `~/.sm`（可用 `SM_HOME` 覆盖）。规格与验收以 `docs/SPEC.md` 为准。

## 项目结构 (Repository Structure)

单一 git 仓库。

| 路径 | 职责 |
|------|------|
| `docs/` | 规格与计划（**SPEC 优先**） |
| `crates/sm-core/` | vault、crypto、policy、types、redact（P0 起） |
| `crates/sm-rpc/` | 本地 JSON-RPC 协议与权限矩阵（P1 起） |
| `crates/sm-actions/` | run / ssh / http 执行器（P2 起） |
| `crates/sm/` | 二进制入口：CLI + `sm daemon` |
| `tests/` | 集成测试（`SM_HOME` 临时目录） |
| `scripts/` | 冒烟脚本 |

当前代码已完成 macOS 主能力和 PM1/Linux 对齐；后续按
`docs/IMPLEMENTATION-PLAN.md` 与平台里程碑推进，Windows 延期状态见专门恢复清单。

## 修改范围 (Scope)

⚠️ **可修改整个仓库**（源码、文档、测试、脚本、根配置）。

❌ **绝不修改：**

- `main` 分支 — 仅用户本人操作；所有改动在工作分支（当前：`claude-changes`）
- 用户本机真实 `~/.sm` — 测试与调试一律使用临时 `SM_HOME`
- 真实密钥、`.env`、`*.pem` 等凭据文件 — 不得写入仓库或日志
- 未经用户明确要求时的 `git push`

## Commands

仓库尚无完整代码时以计划为准；有 `Cargo.toml` 后：

```bash
# 构建 / 测试 / 静态检查
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check

# 使用临时 vault（示例）
export SM_HOME="$(mktemp -d)"
cargo run -p sm -- init
cargo run -p sm -- unlock
```

集成与冒烟（有脚本后）：

```bash
./scripts/smoke.sh
```

## 本机部署约束

- 修改代码并安装到本机后，**必须**使用 `./scripts/install-local.sh`，不得在 daemon
  运行时直接执行 `cargo install`、`cp` 或 `install` 覆盖 `sm` 二进制。
- 部署流程必须满足：release 构建成功 → 停止现有 daemon / `launchctl` 任务 →
  原子安装 → 启动新版 → 校验 RPC API、构建指纹、PID 和实际可执行文件路径。
- 部署结束前必须确认只有一个 `sm daemon run`，且 `sm daemon status` 中
  `alive: true`、`server` 与 `build` 均通过兼容性校验。
- 若安装目录需要管理员权限，不得索要或回显管理员密码；改用用户目录安装，或让
  用户自行完成系统授权操作。

## Architecture

- **Broker 模型**：跨 agent 边界只传 secret 引用 / profile 名；daemon 内解密并执行。
- **内核是本地 RPC**；MCP 只是 client 适配层，不得复制第二套业务权限逻辑。
- **principal**：`human` | `agent`；`secret.get` 对 agent **必须** `permission_denied`。
- **SSH MVP**：密码 + 私钥 + **跳板 `jumps`**；只跑 **remote command**（非交互 TTY）；`known_hosts` 复用 `~/.ssh/known_hosts`。
- **主密钥**：口令 + 一长串 base32 恢复密钥；vault 可 `migrate export/import`。
- 细节：`docs/SPEC.md`、`docs/02-vault-layout.md`、`docs/03-rpc-and-cli.md`、`docs/04-ssh-action.md`。

## Code Style

- Rust：标准 `rustfmt`；错误类型与 RPC 错误码与 SPEC 对齐。
- 日志（`tracing`）默认 **禁止** 输出 secret 明文。
- 中文用户文档与 commit message；代码标识符英文。

## Rules

1. **实现与 Review 以 `docs/SPEC.md` 为准**；与分册冲突时改代码或先修订 SPEC，禁止 silent 漂移。
2. **Agent 通道禁止 `get`**；禁止「调试方便」在 RPC 响应中回传 secret — 视为阻断缺陷。
3. 密码不得进入进程 argv；私钥临时文件须收紧权限并在用后删除。
4. 测试不得依赖或污染用户真实 `~/.sm`。
5. 每完成 **IMPLEMENTATION-PLAN 中一个阶段（P0/P1/…）** 做一次本地 commit；风格见 Git Workflow。
6. **绝不**在未要求时 `git push`；**绝不**直接改 `main`。
7. 范围膨胀前先改 SPEC/计划：交互 TTY SSH、生物识别、外部密码库、Windows 完整支持等属后置。
8. 引入依赖时优先计划中的选型基线；SSH 优先系统 OpenSSH + 安全注入，不轻易改对外语义。

## Windows 延期与恢复规则

- PM2 / P10 的 Windows 代码当前仅为候选实现，真实 Windows runtime、PowerShell、
  ACL、Named Pipe 多用户和真实 OpenSSH 验收均未完成；不得将 PM2 标记为完成。
- Windows 已知问题和恢复步骤统一记录在 `docs/WINDOWS-DEFERRED.md`，后续不得依赖
  聊天记忆替代该文档。
- 当用户说出 **“已经迁移到win了，继续之前的任务”** 时，视为明确恢复 PM2：
  先读取延期清单和当前实现，修复其中问题，再在真实 Windows 环境执行完整 DoD；
  不要求用户重新描述此前背景。
- 在恢复口令出现前，可以继续 PM3 的 macOS/Linux 安全迁移 v2，以及 PM4 的
  macOS/Linux 子矩阵；不得勾选完整 PM4 或宣称三平台完整支持。

## Git Workflow

- 当前工作分支：`claude-changes`
- 主分支：`main` — 仅用户本人操作
- Commit 风格：**中文单行**，不使用 Conventional Commit 前缀（如 `feat:`）
- 阶段节奏：P0、P1、… 各阶段 DoD 达成后 commit 一次（阶段内小步提交亦可，但阶段完成必须有清晰节点）
- ⚠️ 绝不 `git push`，除非用户明确要求
- ⚠️ 绝不 `git checkout main` 后在其上直接开发

## 实施阶段（摘要）

详见 `docs/IMPLEMENTATION-PLAN.md`。

| 阶段 | 内容 |
|------|------|
| P0 | Vault + 人用 CRUD |
| P1 | Daemon + RPC + principal |
| P2 | run + 脱敏 + 审计 |
| P3 | SSH 直连 |
| P4 | SSH 跳板 |
| P5 | http |
| P6 | migrate / 策略 |
| P7 | Agent / MCP 适配 |
| P8 | macOS MVP 验收（SPEC §8） |
| P9 | Linux 对齐（已完成） |
| P10 / PM2 | Windows 候选实现（延期，恢复规则见 `docs/WINDOWS-DEFERRED.md`） |
| P12 / PM3 | 安全迁移 package v2（下一阶段，先做 macOS/Linux） |
| P13 / PM4 | 三平台互操作（可先做 macOS/Linux 子矩阵） |

**完整可用**：P8 + SPEC §8 在 macOS 通过。
