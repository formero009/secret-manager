# 多机密文同步、工作区沙箱与借道触达里程碑

本文是 [FEATURE-MULTI-MACHINE.md](./FEATURE-MULTI-MACHINE.md) 与 [SPEC.md](./SPEC.md)（§5.5b、§5.10、§8.8）的执行看板。使用 `MM`（Multi-Machine）前缀，避免与 `IMPLEMENTATION-PLAN.md` 既有 `P0–P14`、`M0–M8` 以及 `MILESTONES-PLATFORM.md` 的 `PM0–PM5` 混淆。

每个 `MM` 阶段完成后单独提交；必须通过对应 DoD，才能进入依赖它的后续阶段；不允许为了推进后续阶段提前把未验收能力宣称为已支持。

---

## 路线图

```text
MM0 规格修订与架构文档冻结
  │
  ├──────────────► MM1 Core 底座：备注 / 机器与工作区模型 / 墓碑 / 密文同步引擎
  └──────────────► MM2 执行引擎：工作区文件原语与四层安全沙箱（Seatbelt / bwrap）
                          │
                          ▼
                   MM3 本地 RPC / CLI / MCP 接入与单机闭环
                          │
            ┌─────────────┴─────────────┐
            ▼                           ▼
     MM4 Direct SSH 互通与         MM5 Store（Git / S3 SigV4）与
         外部借道触达（via_machine）     内置 sm hub 零信任中控
            └─────────────┬─────────────┘
                          ▼
                   MM6 多机全链路验收（SPEC §8.8）与用户文档交付
```

> 说明：Windows 平台专属内核沙箱与 Windows 真机验收继续遵守 [WINDOWS-DEFERRED.md](./WINDOWS-DEFERRED.md) 延期策略；`MM0–MM6` 优先在 macOS / Linux 上完成全部真实验收闭环，不宣称 Windows 真机多机沙箱已完成。

---

## MM0：规格修订与架构文档冻结

目标：在编码与集成前冻结多机同步、跨机工作区沙箱与外部借道触达的产品规格、零信任安全边界、加密信封格式与阶段 DoD。

状态：**已完成（2026-12-20）**。

交付：

- 修订 [SPEC.md](./SPEC.md)：补充 `description` 非敏感备注、两层机器模型与 `via_machine` 借道触达（§5.10）、明确区分 `use.transfer` 与 `workspace.*` 及三级 OS 沙箱/敏感路径硬黑名单（§3、§5.5b）、三种同步与互联通道（`direct`/`store`/`hub`）、更新 §4 权限矩阵与 §5.9 MCP 契约、新增 §8.8 验收清单与 §12 修订记录；
- 新建 [FEATURE-MULTI-MACHINE.md](./FEATURE-MULTI-MACHINE.md)：完整定义威胁模型、本地状态 vs 集群共享状态目录分层、`SMSYNC1\0` 加密信封格式、三种后端协议细节、四层沙箱与高危命令拦截规范、借道中转清理与防环规则；
- 新建本执行看板 `MILESTONES-MULTI-MACHINE.md`，明确 `MM0–MM6` 交付项与 DoD；
- 更新 [README.md](./README.md) 导航索引。

DoD：

- [x] `SPEC.md` 同步多机同步、工作区沙箱与借道触达最终效果及 §8.8 验收标准；
- [x] `FEATURE-MULTI-MACHINE.md` 完整覆盖零信任边界、目录分层、Sync Envelope、三后端协议、工作区沙箱与 `via_machine` 规则；
- [x] `MILESTONES-MULTI-MACHINE.md` 明确 `MM0–MM6` 依赖、模块边界与逐项 DoD；
- [x] `use.transfer` 与 `workspace.*` 边界清晰、术语与现有 `SPEC.md` / `FEATURE-PLATFORM-MIGRATION.md` 一致；
- [x] 仅修改 `docs/` 文档，不混入代码改动。

---

## MM1：Core 底座——备注、机器/工作区模型、墓碑与密文增量同步引擎

目标：在 `crates/sm-core` 内完成 100% 向后兼容的数据模型扩展、本地/共享状态分离、软删除墓碑与条目级密文增量合并加解密引擎。

状态：**已完成（2026-12-21）**。

代码边界：`crates/sm-core/`。

交付：

- `EntryMeta`、`SshProfile`、`ConfigProfile`、`ProfileListEntry` 扩展可选 `description`、`revision`、`updated_by` 与 `via_machine`（serde 默认值平滑兼容旧 vault，且 `Vault::set` 更新值时保留原备注）；
- 软删除墓碑 `vault/tombstones.json`（`secret` / `profile` / `machine` 删除写递增墓碑，删除后同名重建 `revision > max_tombstone_rev`）；
- 本机身份 `$SM_HOME/machine.json`（`0600`，含 `cluster_key` 并 `ZeroizeOnDrop`）与集群共享名册 `vault/machines/<machine_id>.json`（`MachineStore`，`MachineSshEndpoint` 复用 `ProfileAuth`/`JumpHop`）；
- 本机工作区注册表 `$SM_HOME/workspaces.json`（`WorkspaceStore`，支持 `Readonly`/`WorkspaceDev`/`Full`，拒绝注册 `$SM_HOME`/`~/.ssh` 等敏感目录）；
- 本机同步配置 `$SM_HOME/sync.json`（`SyncConfig`，凭据仅存 secret ref）与条目级密文合并引擎（`export_sync_bundle` 支持 locked 态无明文导出、`merge_sync_bundle` 确定性 LWW + Tombstone 合并并清理同名冲突孤儿文件、`seal_sync_bundle`/`open_sync_bundle` 实现 `SMSYNC1\0` + HKDF-SHA256 + XChaCha20-Poly1305 + gzip 封装）；
- `migrate` package v2 归档 allowlist 兼容 `vault/tombstones.json` 与 `vault/machines/*.json`，且不纳入本机 `machine.json`/`workspaces.json`/`sync.json`。

DoD：

- [x] `cargo test -p sm-core`、`cargo clippy -p sm-core --all-targets -- -D warnings`、`cargo fmt --all -- --check` 全部通过；
- [x] 旧版 `manifest.json` / `profiles/*.json` 反序列化 100% 兼容，`Vault::set` 更新已有条目时保留原 `description`；
- [x] 单元测试覆盖：软删除防复活、删除后同名重建 `revision` 递增胜出、同名不同 ID 冲突清理无孤儿文件、双机双向 `export_sync_bundle` + `merge_sync_bundle` 确定性收敛；
- [x] 单元测试覆盖：`SMSYNC1\0` 信封正确密钥往返通过，错误密钥、头部/载荷篡改与截断全部拒绝；
- [x] `Vault::remove` 写入墓碑后，既有 `migrate::export_package` + `import_package` 单元测试全部绿灯。

---

## MM2：执行引擎——工作区文件原语与四层安全沙箱

目标：在 `crates/sm-actions` 内实现工作区路径守卫、5 个受限 UTF-8 文件原语及带 macOS Seatbelt / Linux Bubblewrap 内核隔离的 `workspace.exec` 沙箱执行器。

状态：**已完成（2026-12-21）**。

代码边界：`crates/sm-actions/`。

交付：

- `workspace_fs.rs`：路径规范化守卫（防 `..`/NUL/越界 symlink）、敏感路径硬黑名单（`$SM_HOME`、`~/.sm`、`~/.ssh`、`~/.aws`、`~/.kube`、`~/.gnupg`、`~/.config/gcloud`、`~/.docker`、`.git/hooks` & `.git/config` 禁写、`.env`/`.env.*` 豁免 `.env.example`/`.env.sample`/`.env.template`、`*.pem`/`*.key`/`*.p12`/`*.pfx`/`*.kdbx`/`*.smpkg`、`id_rsa*`/`id_ed25519*`/`id_ecdsa*`/`id_dsa*` 豁免 `.pub`）；
- 5 个文件操作原语：`workspace_ls`、`workspace_search`（优先 `rg` + 纯 Rust fallback）、`workspace_read`（字节/行数上限 + NUL 二进制拒绝）、`workspace_edit`（唯一匹配/replace_all + 保留权限原子替换）、`workspace_write`（防越界建父目录 + 原子写入），全部返回文本经 `redact_str` 脱敏；
- `sandbox.rs`：`SandboxExecSpec` 与 `workspace_exec` 四层防线——档位约束（`Readonly` 只读白名单且禁多行 `script`、`WorkspaceDev` 静态拦截高危提权/破坏性 Git/递归 `sm get`、`Full` 仅保留脱敏与基础过滤）、危险加载器环境变量过滤（`LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` 等）、独占 `0700` 临时目录 RAII 清理、macOS `sandbox-exec`（路径全量 `canonicalize` + 封锁写工作区外/`.git/hooks`/`.git/config` + 封锁读敏感目录）、Linux `bwrap`（`--ro-bind`/`--bind`/`--tmpfs` 遮蔽 + `require_os_sandbox` 策略）、异步超时强杀与输出脱敏。

DoD：

- [x] `cargo test -p sm-actions`、`cargo clippy -p sm-actions --all-targets -- -D warnings`、`cargo fmt --all -- --check` 全部通过；
- [x] 单测验证正常读写/编辑/搜索成功，且包含已知 secret 明文的内容或命令输出均被替换为 `***REDACTED***`；
- [x] 单测验证 `.env`、`id_rsa`、`*.pem`、`$SM_HOME`、工作区外路径、指向工作区外软链接全部返回 `PolicyDenied`（而 `.env.example` 允许正常读取），二进制文件读取返回 `InvalidParams`；
- [x] macOS 真实 `sandbox-exec` 集成测试通过：`WorkspaceDev` 下写入工作区外失败、写入工作区内成功、读取模拟 `$SM_HOME` 秘钥或改写 `.git/hooks/pre-commit` 被内核拦截、`Readonly` 下连工作区内写入亦被内核拒绝；
- [x] 既有 `run`、`ssh`、`transfer`、`http`、`redact` 单元测试无回归。

---

## MM3：本地 RPC、CLI 与 MCP 接入（单机工作区与备注闭环）

目标：将 `MM1` 与 `MM2` 接入 `crates/sm-rpc` 和 `crates/sm`，打通人用 CLI、daemon RPC 权限矩阵与 MCP Agent 工具，并实现本机端到端验收。

状态：**已完成（2026-12-21）**。

代码边界：`crates/sm-rpc/`、`crates/sm/`。

交付：

- `sm-rpc` 新增方法枚举（含 `machine.*`、`workspace.*`、`sync.*`、`hub.online`）、请求/响应类型、新增错误码（`peer_unreachable`、`sync_auth_failed` 等）与服务端 `permission.rs` 权限矩阵强制校验；
- `sm` CLI 扩展：
  - `sm set --desc`、`sm profile set --desc --via`、`sm list` / `sm profile list|show` 展示备注与 `via_machine`；
  - `sm machine init|join-init|keygen-cluster|export-cluster-key|set|list|rm`；
  - `sm workspace add|list|rm`（文件原语与沙箱执行经 RPC / MCP 暴露）；
  - `sm sync [status|config]` 与 `sm hub keygen|run|online`；
- `sm daemon` 接入 `machine.list`、`hub.online` 与本机 `workspace.*` 执行（已解锁时注入全量已知 secret 至 `WorkspaceContext.secrets_to_redact`，并脱敏所有返回 `description` 字段）；
- `sm mcp` 暴露 `machine_list`、`workspace_list/ls/search/read/edit/write/exec` 及带可选 `via` 参数的 `use_ssh`/`use_transfer`/`use_http`，严禁暴露任何 human-only 管理接口。

DoD：

- [x] 全仓库 `cargo test`、`cargo clippy --all-targets -- -D warnings`、`cargo fmt --all -- --check` 通过；
- [x] Agent 通过 RPC 与 MCP 调用 `machine.list`、`workspace.*`、`sync.run`/`sync.status`（MCP `sync_now`/`sync_status`）成功，调用 `machine.init/set/delete`、`workspace.add/remove`、`secret.get` 恒返回 `permission_denied`；
- [x] `secret.list/describe`、`profile.list/get` 返回 `description` 且脱敏保护生效；
- [x] 临时 `SM_HOME` 端到端测试（`cli_multi_machine.rs`）验证单机工作区读写、编辑、搜索、沙箱执行与审计落盘全部通过；
- [x] 既有 SPEC §8.1–§8.7 集成测试全部绿灯。

---

## MM4：Direct SSH 实时互通与外部借道触达（`via_machine`）

目标：基于系统 OpenSSH 与对端 `sm peer-rpc` 打通零新开端口的受控机实时调用、Direct 双向密文同步及外部普通目标 `via_machine` 借道触达。

状态：**已完成（2026-12-21）**。

代码边界：`crates/sm-actions/`、`crates/sm-rpc/`、`crates/sm/`。

交付：

- 实现 `sm peer-rpc` 桥接子命令与 `DirectPeerTransport`（复用 `MachineSshEndpoint` 经现有 OpenSSH ASKPASS/IdentityFile/ProxyJump 建连，零额外开放端口）；
- 跨机同步基于 `cluster_key` 认证（`SMSYNC1\0`），`sm peer-rpc` 强制白名单且固定以 `Principal::Agent` 权限边界执行（对端严禁 agent 提权或调用 `secret.get`）；
- 跨机 `workspace.*`（指定 `machine` 参数透明路由至对端受控机并在对端沙箱内执行）；
- `via_machine` 借道路由（优先级：请求 `via` > `SshProfile.via_machine` > 本机）覆盖 `use.ssh`、`use.http`、`use.transfer`；
- `use.transfer` 借道路径级中转：中间机独占 `0700` 临时目录流式中转、双端大小上限校验、成功/失败/超时路径彻底清理、响应绝无文件正文；
- 防环校验（`forwarded_via` / `max_hops = 1`）与双侧无明文审计；
- `DirectSyncBackend`：基于 `peer.sync_exchange` 的双受控机双向 `SMSYNC1\0` 增量同步。

DoD：

- [x] 双临时 `SM_HOME` + 模拟 OpenSSH 桥接端到端测试（`cli_multi_machine.rs`）通过：跨机 `workspace.ls/search/read/edit/write/exec` 与 Direct 双向密文同步收敛；
- [x] 借道 `use.ssh`、`use.http`（占位符仅在对端展开）、`use.transfer`（put/get 经中间机中转到外部目标）全部通过，且中转临时目录在成功与失败路径下均无残留；
- [x] 对端处于 locked 状态时，跨机 `use.*` 返回明确 `locked` 错误，而 Direct 密文同步仍可成功完成；
- [x] 负向测试验证：跨机 `principal=agent` 调用对端 `secret.get` 被拒绝、循环 `via_machine`（`A → B → A`）返回 `policy_denied`、不同 `cluster_key` 同步包被拒绝。

---

## MM5：Store（Git & S3 SigV4）异步密文同步与内置 `sm hub` 零信任中控

目标：交付无公网直连与离线异步场景下的 Store 同步后端（Git / S3 兼容）及内置零信任 `sm hub` 盲存储与 E2EE 反向长连接中继。

状态：**已完成（2026-12-21）**。

代码边界：`crates/sm-core/`、`crates/sm-actions/`、`crates/sm/`。

交付：

- `GitSyncBackend`（`sync_git.rs`）：仅向独立私有 Git 仓库写入 `bundles/<machine_id>.smsync`（零明文文件名与元数据泄漏），拉取全节点密文包合并后推送，支持非快进 push 冲突自动拉取重试；
- `S3SyncBackend`（`sync_s3.rs`）：原生 AWS SigV4（HMAC-SHA256）实现 `ListObjectsV2` / `GetObject` / `PutObject`（支持 `path_style`、自定义 endpoint 兼容 MinIO/R2/OSS），AK/SK 仅引用 vault secret ref；
- 内置 `sm hub keygen|run|online` 子命令与 `daemon.rs`/`peer.rs` 全通道总装：
  - `smhub1_` 令牌挑战-应答 HMAC-SHA256 鉴权（线缆零明文令牌）；
  - 盲存储协议（拉取/上传各节点 `SMSYNC1\0` 包，大小硬上限）；
  - Daemon 自动管理的出站反向长连接注册、心跳、断线指数退避重连及锁库自动断开；
  - `SME2EE1\0` 端到端 XChaCha20-Poly1305 加密 + 外层路由字段 AAD 绑定 + ±5 分钟时间窗与防重放；
  - 跨机智能双通道路由（有 SSH 优先直连并支持不可达自动降级 Hub；纯内网无 SSH 节点直走 Hub E2EE 隧道，含 `use.transfer` 私有 `0600` 分块 staging 中转与无条件清理）。

DoD：

- [x] 本地 bare Git 仓库双节点异步同步集成测试（`sync_git.rs` + `cli_all_channels.rs`）通过（验证仓库内无明文 secret 名称与内容、软删除与并发 push 冲突重试收敛）；
- [x] 本地 mock S3（SigV4 严格校验）双节点同步集成测试（`sync_s3.rs` + `cli_all_channels.rs`）通过，确认 AK/SK 未落盘于 `sync.json` 且 locked 态明确返回 `locked`；
- [x] 本地启动 `sm hub run` + 双纯内网（无 SSH）受控机出站长连接集成测试（`hub_zero_trust.rs` + `cli_all_channels.rs`）通过：完成 Hub 盲存储同步、经 Hub 实时跨机 `workspace.*` 与借道 `use.http`/`use.transfer`；
- [x] 零信任负向测试通过：在 Hub 侧检查落盘文件均不可见明文秘钥、代码片段或条目名；篡改 E2EE 外层 `from_machine` / 密文或重放旧帧均被对端拒绝。

---

## MM6：多机全链路验收（SPEC §8.8）与用户文档交付

目标：完成 SPEC §8.8 全量自动化验收、安全负向回归测试与面向用户的多机部署/配置手册，达到正式可用标准。

状态：**macOS 全链路与安全红队硬化已完成（2026-12-21）**；Linux 真实 `bwrap` 环境复验按 Linux 主机矩阵补跑，Windows 继续遵守 `WINDOWS-DEFERRED.md` 延期声明。

交付：

- 自动化端到端验收测试套件覆盖 SPEC §8.8 全部条目及 SPEC §8.1–§8.7 无回归（含 `cli_multi_machine.rs`、`cli_all_channels.rs`、`hub_zero_trust.rs`）；
- 安全红队深度硬化与端到端负向回归套件 `crates/sm/tests/security_redteam.rs` 全部闭环：
  - `use.http` 禁止在 URL scheme/authority 使用 `{{secret:...}}` 占位符，并全量脱敏 RPC 错误响应与 `audit.log`；
  - OpenSSH 严格校验 `host`/`user`/`strict_host_key_checking` 防选项注入与临时 `ssh_config` 换行指令注入，并在 `ssh`/`scp` 位置参数前统一加 `--` 与中性化 `-` 开头相对本地路径；
  - `workspace.exec` 沙箱加固：macOS Seatbelt 采用 POSIX ERE 大小写不敏感字符类封锁 `.env`/私钥读取（豁免 `.env.example`/`.sample`/`.template`、`id_*.pub`）与 `.git` unlink/hooks/config/modules 写入；`Readonly` 锁定安全 `PATH`、剥离危险环境变量、拦截 `git -p`/`-c` 与相对二进制路径；`WorkspaceDev` 补齐 `eval`/`git config`/嵌套 `sm` 黑名单；Linux 默认 fail-closed 要求 `bwrap`（可在 `policy.json` 显式配置 `workspace_allow_unsandboxed_linux`）；`workspace.edit`/`write` 冲突返回标准 `workspace_conflict`；
  - `daemon` 服务端按 `CallOrigin` 隔离可信跨机转发，严禁不可信本地 RPC 伪造 `forwarded_via: true`；`via_machine` 在未初始化 `machine.json` 时显式报 `not_initialized`；`transfer-stage` 严格限定单条目并增加 10 分钟 TTL 清扫与 `Get` 原子落盘防超限残骸；`local_path_prefixes` 改为组件边界匹配；
  - `sm peer-rpc` 实施基于 `cluster_key` 的双向 `SME2EE1\0` 端到端认证与加密；`sm hub` 严格仅从本地可信 `MachineStore` 解析目标 `machine_id`、将 `machine_name`/`platform`/`cluster_id` 绑定入握手 MAC、按 `cluster_id` 隔离盲存储与在线路由、限制并发连接数与空闲超时，并加固 E2EE 重放水位线与同名机器同步冲突合并；
- 多机架构补强与无感体验总装（2026-12-21）：
  - **主密钥同源校验防异源混库**：`Manifest.lineage_id` 与 `SyncBundle.{vault_lineage_id, recovery_lineage_id}` 阻断不同主密钥 vault 混库（`vault lineage mismatch`），同源改口令兼容且 locked 态仍生效；
  - **单包一键入群**：新增 `sm machine export-join` 与 `sm machine join`（封装 `vault/.cluster_join.json` 并在导入 staging 消费擦除，保留 `join-init` 向后兼容）；
  - **变更后后台单飞防抖自动同步 & Agent 按需密文同步**：`SyncConfig.auto_sync_on_change` 默认开启（`sm sync config --auto-sync <true|false>` 可调），daemon 在 secret/profile/machine 写入落盘后 ~150ms 防抖异步同步；允许 Agent 调用 `sync.run` / `sync.status`（MCP `sync_now` / `sync_status`）；
  - **退役机器僵尸包免疫与远端物理 GC**：合并阶段忽略已退役节点包（`ignored_retired_source`），Git / S3 / `sm hub` 自动清理远端孤儿密文包并经 `SyncPeerReport.pruned_bundles` 回报；
  - **`sm hub` v2 双向认证与全连接 AEAD 会话加密**：`HUB_PROTOCOL_VERSION = 2` 双随机数双向 HMAC 验签 + HKDF-SHA256 派生双向密钥全连接 `XChaCha20-Poly1305` 传输加密；
  - **工作区 `WorkspaceDev` 隔离持久化构建缓存与 Cargo 防逃逸加固**：持久化构建缓存位于 `$SM_HOME` 外并校验防软链接，内核层锁定 `$CARGO_HOME/bin`、`config*`、`credentials*` 并拦截 Cargo 构建劫持环境变量；
- 更新 `docs/03-rpc-and-cli.md`、`docs/rpc-schema.md`、仓库 `README.md` 与多机/工作区/Hub 部署排障指南；
- 明确标注 Windows 多机沙箱的当前已知限制（遵守 `WINDOWS-DEFERRED.md` 诚实声明原则）。

DoD：

- [x] SPEC §8.8 全部验收项逐条闭环且有自动化测试与安全红队回归证据（macOS 真机）；
- [x] SPEC §8.1–§8.7 既有验收在 macOS 上零回归（Linux 真实 `bwrap` 主机待按跨平台矩阵复核）；
- [x] 全仓库 `cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`、`./scripts/smoke.sh` 绿灯；
- [x] `README.md` 与 `docs/` 不夸大未实现能力，清晰记录同步后端选型、沙箱档位风险与已知限制；
- [ ] Linux 真实 `bwrap` 主机复验记录归档（完成前不宣称 Linux 真实 `bwrap` 已在真机执行）。

---

## 提交边界与工程纪律

- `MM0`–`MM6` 每个里程碑至少对应一次清晰中文单行 commit，不跨阶段混合提交；
- 并行阶段（如 `MM1` 与 `MM2`）严格遵守目录边界隔离，汇总后统一跑全量 workspace 编译、测试与 clippy；
- 测试与调试一律使用临时 `SM_HOME`，严禁触碰或污染用户本机 `~/.sm`；
- 未经用户明确要求，严禁执行 `git push` 或切换至 `main` 分支直接开发。
