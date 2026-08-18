# sm 0.1.0 MVP / PM3 验收记录（macOS）

**对照**：`docs/SPEC.md` §7、§8；`docs/IMPLEMENTATION-PLAN.md` P8、P12
**日期**：2026-08-18
**平台**：macOS (darwin)，OpenSSH 客户端可用  
**版本**：workspace `0.1.0`  
**证据基线**：macOS workspace 测试、PM3 迁移单元/集成测试；Linux root/non-root 证据单列于 PM3 小节

勾选说明：

- `[x]`：当前代码与自动化测试（或本机可复现 smoke）支持  
- `[ ]`：未做 / 仅部分 / 依赖真实远端环境而未在 CI 等价闭环  

---

## §8.1 Vault 与身份

- [x] `sm init` 创建 vault（`SM_HOME` / 默认 `~/.sm`），设置口令并生成 **base32 恢复密钥**（一次性展示）  
  - 证据：`cli_p0::full_flow_password_and_recovery`、`vault::init_set_get_list_rm_lock_unlock`；smoke `scripts/smoke.sh`
- [x] 口令或恢复密钥均可解锁；错误口令不能解密条目  
  - 证据：`crypto::wrap_unwrap_password_and_recovery`、`unlock_auto_prefers_password_then_recovery`、`cli_p0::full_flow_password_and_recovery`
- [x] `secret.get`：human 成功；agent **恒失败**  
  - 证据：`permission::agent_cannot_get_or_mutate`、`cli_p1::agent_cannot_get_human_can`、`cli_p7::agent_rpc_list_ok_get_denied`、MCP 无 `secret_get`
- [x] `secret.list` / profile 元数据不含明文  
  - 证据：`cli_p3::profile_cli_crud_and_disk_no_plaintext`、`agent_can_list_profile_but_not_set_or_get_secret`、`cli_p1` list 路径
- [x] **Config profile**：可存整套非敏感配置 + `{"$secret"}` 引用；agent `profile.get` 可读且**永不展开**明文
  - 证据：`profile::config_profile_roundtrip_and_refs`、`cli_config_profile::config_profile_cli_and_agent_get_refs_only`、MCP `profile_get`
## §8.2 迁移

- [x] export/import 后，用原口令或恢复密钥可解锁并列出相同逻辑名条目  
  - 证据：`migrate::tests::package_v2_roundtrip_preserves_private_key_profiles_and_policy`、`cli_p6::export_import_new_home_unlock_list_get`
- [x] 迁移包不含 daemon 解锁态（排除 `runtime/`）  
  - 证据：`cli_p6::export_import_new_home_unlock_list_get`（目标 runtime/session/socket 不继承，token 重新生成）

## PM3 / P12 安全迁移 package v2

- [x] 独立 `smk1_` 迁移密钥、key file 权限、拒绝覆盖和非 TTY 缺 key
  - 证据：`migrate::key::*`、`cli_p6::noninteractive_migration_requires_private_key_file`、keygen 权限断言
- [x] v2 envelope 使用固定 magic、HKDF-SHA-256、XChaCha20-Poly1305 stream、原始 header AAD、gzip 内层和硬上限
  - 证据：`migrate::envelope`、`migrate::tests::package_v2_rejects_wrong_key_and_stream_mutations`
- [x] 错误 key、header/payload 篡改、截断、尾部追加和 chunk 重排拒绝
  - 证据：`migrate::tests::package_v2_rejects_wrong_key_and_stream_mutations`、`migrate::tests::package_v2_rejects_reordered_authenticated_chunks`
- [x] allowlist、路径逃逸、重复项、大小写碰撞、ADS、保留名、链接和特殊文件拒绝
  - 证据：`migrate::archive::tests::*`
- [x] 非空/已初始化/不安全目标、SM_HOME 内导出目标和失败清理
  - 证据：`migrate::tests::export_and_import_target_safety_checks_preserve_state`
- [x] 快照 mutation lock 覆盖 secret/profile/passwd 写路径，冲突返回 `migration_in_progress`
  - 证据：`migrate::tests::migration_lock_serializes_mutations_and_snapshot`、`vault`/`profile` mutation tests
- [x] v1 直接 import 明确拒绝；`convert-v1` 在私有 staging 中验证并生成全新 v2，原包不变
  - 证据：`migrate::legacy::tests::convert_v1_roundtrip_preserves_vault_and_does_not_modify_source`
- [x] macOS root/user 同平台 v2 round-trip 通过
  - 证据：workspace tests + `cli_p6`，全部使用临时 `SM_HOME`
- [x] Linux root/non-root 临时 `SM_HOME` 验收通过
  - 证据：Linux 容器中 root 与 UID 1000 分别执行 `cargo test -p sm-core migrate --ignore-rust-version` 和 `cargo test -p sm --test cli_p6 --ignore-rust-version`；未将 workspace 中既有 daemon 超时测试计入 PM3 证据
- [ ] Windows runtime、DACL、reparse point 和 Named Pipe 真实验收
  - 说明：按 `docs/WINDOWS-DEFERRED.md` 延期；本阶段不宣称 PM2/Windows 完成

## §8.3 run

- [x] `run --with` 将 secret 注入子进程环境，父进程 RPC 响应中无明文  
  - 证据：`run::injects_env`、`cli_p2::run_injects_env_and_redacts_output`
- [x] 子进程若打印 secret，响应中对应片段被脱敏（至少对本轮注入值）  
  - 证据：`redact::*`、`cli_p2`（输出为 `***REDACTED***`）
- [x] agent 受命令策略约束（allowlist 默认安全）  
  - 证据：`policy::agent_allowlist`、`cli_p2::agent_not_on_allowlist_policy_denied`、`agent_allowlisted_binary_runs_redacted`

## §8.4 SSH

- [x] 密码路径：密码 **不进 argv**（`SSH_ASKPASS` + map 文件 0600）；进程列表与 audit **无密码明文**（实现 + 测试）  
  - 证据：`ssh::password_not_in_argv`、`cli_p3::use_ssh_adhoc_invokes_ssh_without_password_in_audit`  
  - 说明：自动化对 `127.0.0.1:1` 等不可达目标验证 **不泄漏 + 临时文件清理**；**真实密码直连成功**依赖本机/远端 OpenSSH 环境，未在 CI 起 sshd 做端到端 login success。
- [x] 私钥路径：临时 0600 IdentityFile，用后清理；响应不回传 PEM  
  - 证据：`ssh::temp_key_0600_and_cleanup`、`private_key_uses_identity_placeholder_not_pem`、`cli_p3::use_ssh_private_key_path_no_pem_in_response`
- [x] **至少一跳跳板** 的 schema + 执行路径（ProxyJump / 混合 auth 规划与 spawn）  
  - 证据：`ssh::jumps_proxyjump_and_mixed_auth_plan`、`two_jumps_proxy_string_and_multi_identity`、`cli_p4::use_ssh_with_jumps_executes_without_secret_in_response_or_argv_temps`、`use_ssh_adhoc_jumps_mixed_auth_and_agent_cannot_get`  
  - 说明：真实跳板 **login success** 需可达 jumper/target；CI 验证执行链路与无泄漏，不假设外网主机。
- [x] 多跳 `jumps` 链格式保留，不得日后破坏性砍掉  
  - 证据：`profile::jumps_schema_preserved`、`cli_p4::profile_with_jumps_set_get_roundtrip`、`two_jumps_*`
- [x] Host key 校验使用 **`~/.ssh/known_hosts`**（`UserKnownHostsFile` + `StrictHostKeyChecking`，默认 `accept-new`）  
  - 证据：`default_known_hosts()`、`plan_ssh_argv` / temp config 写入、`daemon` 传入 `default_known_hosts()`
- [x] agent 调用 ssh 时响应无密钥/密码/临时私钥路径泄漏  
  - 证据：`cli_p3` / `cli_p4` agent `use.ssh` 断言；权限矩阵 agent 无 `secret.get`

## §8.5 HTTP

- [x] 服务端展开 `{{secret:name}}` 占位并发出请求；agent 参数只需 ref  
  - 证据：`http::collect_and_expand`、`mock_server_roundtrip`、`cli_p5::use_http_expands_template_and_redacts_response`
- [x] host 允许策略（human 默认放宽；agent 默认 localhost + allowlist / 通配）  
  - 证据：`policy::http_*`、`cli_p5::agent_http_localhost_ok_remote_denied_and_no_get`

## §8.6 架构

- [x] 本地 RPC 为能力内核；MCP 仅为 stdio 适配（固定 principal=agent，无业务分叉）  
  - 证据：`crates/sm/src/mcp.rs`、`cli_p7::mcp_tools_list_has_no_get_and_list_works`
- [x] 权限矩阵在 daemon 侧强制（`sm-rpc::permission::check`），非仅 CLI 隐藏  
  - 证据：`permission::*`、`daemon` 入口校验、`cli_p1` / `cli_p7` 直接 RPC

---

## 计数摘要（§8.1–8.6 条目）

| 小节 | 条目数 | 通过 | 备注 |
|------|--------|------|------|
| 8.1 | 4 | 4 | |
| 8.2 | 2 | 2 | |
| 8.3 | 3 | 3 | |
| 8.4 | 6 | 6 | 直连/跳板 **成功登录** 需真实环境；实现与安全路径已测 |
| 8.5 | 2 | 2 | |
| 8.6 | 2 | 2 | |
| **合计** | **19** | **19** | 无 `[ ]` 阻断项；8.4 成功登录见「已知限制」 |

---

## 安全快速复核清单（SPEC §7）

| # | 检查项 | 状态 | 说明 / 位置 |
|---|--------|------|-------------|
| 1 | argv 无密码 | [x] | SSH 密码走 ASKPASS/map；`set` 走 stdin；测试 `password_not_in_argv`、`secret_not_in_argv` |
| 2 | 临时 key / askpass 清理 | [x] | `write_temp_key` 0600 + `cleanup_temp` / Drop；`cli_p3` 断言 tmp 无残留 |
| 3 | agent 无 get | [x] | `permission::allowed` + daemon `check`；MCP 拒绝 `secret_get` |
| 4 | audit 无明文 | [x] | `audit::append_json_line_no_value_field`；`cli_p6::audit_tail_no_plaintext` |
| 5 | RPC 不回传 secret 给 agent | [x] | get 拒绝；run/ssh/http 响应脱敏；list/describe 仅元数据 |
| 6 | 引用不传值（agent 边界） | [x] | MCP/agent 工具描述强制 ref；`use.*` 参数为 name/profile |
| 7 | 输出脱敏（本轮注入值） | [x] | `sm_actions::redact`；**通用高熵启发式有限**（见限制） |
| 8 | 默认拒绝 / 策略 | [x] | 未解锁失败；agent binary/host allowlist |
| 9 | 人机分权服务端强制 | [x] | token + principal；不能自提升 |
| 10 | 迁移无 runtime 解锁态 | [x] | export 排除 `runtime/` |

### 残差风险（诚实记录）

- 用户或策略允许的 `run` 命令可主动外传 env。  
- vault **已解锁** + 本机高权限恶意软件可读内存。  
- 用户 `sm get` 后自行粘贴泄露。  
- 脱敏主要覆盖**本轮已知 secret 值**；通用高熵串启发式 **MVP 有限**。  
- 交互式 SSH TTY **非目标**。  
- **Windows** 后置（P10）。

更细威胁模型见 `docs/01-threat-model.md`。

---

## 自动化与工具链

| 检查 | 结果 |
|------|------|
| `cargo fmt --all -- --check` | 通过（macOS，2026-08-18） |
| `cargo clippy --all-targets -- -D warnings` | 通过（macOS，2026-08-18） |
| `cargo test` | 通过（macOS，2026-08-18） |
| `cargo build` | 通过（macOS，2026-08-18） |
| `scripts/smoke.sh` | 通过：临时 `SM_HOME` 跑 init/set/list/run/migrate v2（macOS，2026-08-18） |
| Linux PM3 定向测试 | root/UID 1000 均通过 `sm-core migrate` + `sm cli_p6`；workspace 全量尝试有既有 `cli_config_profile::config_profile_inline_data_flag` daemon `rpc.hello` 超时，未计入 PM3 证据 |

---

## 已知限制（发布说明摘要）

1. 无交互 TTY / 完整交互式 SSH 登录壳（仅 remote command）。  
2. Windows 未交付。  
3. 高熵脱敏有限（主要 redact 本轮注入值）。  
4. SSH 真实可达跳板/主机成功登录依赖环境；测试覆盖规划、spawn、清理与无泄漏。  
5. 生物识别解锁、云同步、企业 RBAC 等非 MVP。
