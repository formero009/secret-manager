# sm 实施计划（P0 → Pn）

**依据**：[SPEC.md](./SPEC.md)（冲突以 SPEC 为准）  
**目标平台（交付顺序）**：macOS 基线 → 平台 seam / Linux → Windows + 安全迁移 v2 → 三平台互操作
**完成定义**：P11 完成 macOS Agent 主路径；P14 完成 macOS/Linux/Windows 的 SPEC §8 全量验收与安全迁移 v2。

平台扩展和安全迁移已经完成方案评审。P9/P10/P12–P14 必须遵循 [FEATURE-PLATFORM-MIGRATION.md](./FEATURE-PLATFORM-MIGRATION.md)、[IMPLEMENTATION-PLATFORM-MIGRATION.md](./IMPLEMENTATION-PLATFORM-MIGRATION.md) 与 [MILESTONES-PLATFORM.md](./MILESTONES-PLATFORM.md)。

---

## 0. 总览

### 0.1 阶段地图

```text
P0  工程骨架 + Vault 加解密 + 人用 CRUD
P1  Daemon + 本地 RPC + principal 分权
P2  use.run + 脱敏 + 审计骨架
P3  Profile 模型 + use.ssh（直连密码/私钥）
P4  use.ssh 跳板（jumps）+ known_hosts
P5  use.http
P6  migrate export/import 打磨 + 策略完善
P7  Agent 客户端（RPC 示例 + MCP 适配）
P8  硬化、文档、发布（macOS command 路径可用）
P11 Agent 必备：use.transfer put/get + CLI + MCP + SPEC §8.7（优先）
P9  平台 seam + Linux 对齐
P10 Windows adapter 与完整能力
P12 安全迁移 package v2
P13 三平台互操作验收
P14 三平台 0.2.0 发布
```

> **P11** 编号接在历史 P8 之后，避免改写已完成阶段含义；能力以 SPEC §5.5a / §8.7 为准。

### 0.2 依赖关系

```text
P0 ──► P1 ──► P2 ──► P3 ──► P4
              │       │
              │       └──► P5
              ▼
             P6（可与 P4/P5 部分并行，但依赖条目/profile 稳定）
              ▼
             P7 ──► P8 ──► P11（transfer）──► P9
                                                ├──► P10 ──┐
                                                └──► P12 ──┼──► P13 ──► P14
                                                           ┘
```

### 0.3 建议仓库结构（P0 起定型，后续只加模块）

```text
secret-manager/
  Cargo.toml                 # workspace
  crates/
    sm-core/                 # vault、crypto、policy、types、redact
    sm-rpc/                  # JSON-RPC 协议定义、编解码、权限矩阵
    sm-actions/              # run / ssh / http 执行器
    sm/                      # 二进制：CLI + daemon 入口
  docs/                      # SPEC + 本计划
  tests/
    integration/             # 端到端
    fixtures/
  scripts/
    smoke.sh                 # macOS 冒烟
  README.md
```

单二进制：`sm` 通过子命令提供 CLI 与 `sm daemon`。

### 0.4 跨阶段工程纪律（全程）

| 规则 | 说明 |
|------|------|
| 测试 | 每阶段有单元测试；涉及密钥/权限的有集成测试 |
| 密钥 | 测试用临时 `SM_HOME`；禁止写真实 `~/.sm` 进 CI |
| 日志 | 默认不打 secret；debug 亦需 redaction 开关 |
| 错误 | 统一错误码（与 SPEC / `03-rpc-and-cli` 对齐） |
| Review | 每阶段对照 SPEC §7、§8 相关条目；**RPC 回传明文 = 阻断** |
| 格式 | vault `format_version` 变更必须可迁移或明确 breaking |
| 平台 | 路径/socket 抽象到 `sm-core::paths`；禁止满项目 `hardcode ~/.sm` |

### 0.5 技术选型基线（P0 锁定，避免反复）

| 领域 | 建议 | 备注 |
|------|------|------|
| CLI | `clap` | 子命令结构 |
| 异步 | `tokio` | daemon、HTTP、部分进程 |
| 序列化 | `serde` / `serde_json` | manifest、RPC、profile |
| 配置 | `toml` | `config.toml`、policy 可用 JSON 或 TOML，选定后不改 |
| KDF | `argon2` | Argon2id |
| AEAD | `chacha20poly1305`（XChaCha20-Poly1305）或 AES-GCM | 条目加密 |
| 随机 | `rand` / OS rng | master key、nonce |
| RPC 传输 | Unix Domain Socket（macOS/Linux） | Windows 后改 Named Pipe，协议不变 |
| HTTP | `reqwest` | use.http |
| SSH | 优先调系统 `ssh` + 自管 askpass/临时 key；评估 `russh` 作备选 | **密码不得进 argv** |
| 压缩迁移 | `tar` + `flate2` 或类似 | export 包 |
| 日志 | `tracing` | 结构化、无明文 |
| 测试 | `assert_cmd` / `tempfile` / `tokio::test` | |

SSH 策略：**MVP 以系统 OpenSSH 客户端为执行后端**（行为与 known_hosts 一致），sm 负责凭据注入与封装；若遇跳板+多密码极限卡点，再局部引入库实现，但不改变对外 RPC 语义。

---

## P0 — 工程骨架 + Vault + 人用 CRUD

**目标**：人可以在本机初始化保险库、存取条目、口令/恢复密钥解锁；**尚无** daemon/agent。

### 交付物

- Workspace 与 `sm` 二进制可编译  
- 目录布局按 SPEC / `02-vault-layout`：`~/.sm` 或 `$SM_HOME`  
- `sm init` / `unlock` / `lock` / `status`  
- `sm set` / `get` / `list` / `rm`  
- 口令 + **base32 恢复密钥**  
- 条目 kind：`password` | `private_key` | `token` | `blob`  
- 内存中 master key 仅在 unlock 会话存在（P0 可为 CLI 进程内会话文件/锁文件，P1 迁到 daemon）

### 任务拆分

1. 建 workspace、CI 级 `cargo test` / `clippy` / `fmt`  
2. `paths`：`SM_HOME`、默认 `~/.sm`  
3. Crypto：生成 master_key；Argon2id 派生；双 slot 包装（password / recovery）  
4. 恢复密钥：CSPRNG → base32 编码；`init` 只展示一次  
5. Entry 加密封装：id、name 索引在 manifest；密文在 `entries/*.bin`  
6. CLI：`init/set/get/list/rm/unlock/lock/status`  
7. `set`：TTY 提示或 stdin；避免要求用户把 secret 放 argv  
8. 单元测试：错误口令、恢复密钥解锁、重名、删改  

### 完成标准（DoD）

- [ ] 干净机器：`init` → `set` → `lock` → `unlock` → `get` 成功  
- [ ] 仅恢复密钥可解锁并 `get`  
- [ ] 错误口令无法 `get`  
- [ ] 磁盘上无明文 password/pem（抽查 entries 与 manifest）  
- [ ] `SM_HOME` 可指向临时目录完成上述流程  

### 明确不做

Daemon、RPC、agent、run/ssh/http、migrate 包（可先手动拷目录验证思路，正式 migrate 在 P6）。

---

## P1 — Daemon + 本地 RPC + Principal

**目标**：能力内核变为本地 RPC；**agent 无法 get**；CLI 变为 RPC 客户端（human）。

### 交付物

- `sm daemon start|stop|status`（或前台 `sm daemon run`）  
- Unix socket：`$SM_HOME/runtime/smd.sock`  
- JSON-RPC（方法名与 SPEC/`03-rpc-and-cli` 对齐）  
- 连接级 `principal`：`human` | `agent`  
- 会话：unlock 状态与 TTL 在 daemon 内  
- CLI 人机路径：`get/set/...` 走 RPC，principal=human  
- Agent 探测连接：principal=agent 时 `secret.get` → `permission_denied`  

### 任务拆分

1. 协议：request/response、错误码、`session.*` / `secret.*`  
2. 鉴权模型：  
   - human：本地 CLI + 同 uid + 可选 auth cookie（P1 最小：socket 权限 `0600` + human token 文件仅用户可读）  
   - agent：独立 agent token 或专用 socket；**不能**读 human token 即变 human  
3. Daemon 持有解锁 master_key；TTL 到期自动 lock  
4. CLI 自动拉起/连接 daemon 策略（文档化：先 `daemon start` 或 auto-start）  
5. 集成测试：agent 客户端调用 get 失败；list 成功  

### 完成标准

- [ ] human 经 RPC `secret.get` 成功  
- [ ] agent 经 RPC `secret.get` **恒失败**  
- [ ] agent `secret.list` 仅元数据  
- [ ] lock/TTL 后 use/get 返回 `locked`  
- [ ] socket 文件权限安全（非 world-readable）  

### 风险与决策点

- Auto-start daemon 是否默认开启：建议 **默认 start 或 CLI 透明拉起**，降低使用摩擦。  
- Agent 认证最小实现：`SM_AGENT_TOKEN` 与 daemon 配置一致即可，后续再加强。  

---

## P2 — `use.run` + 脱敏 + 审计骨架

**目标**：在不返回 secret 的前提下注入 env 执行命令；输出脱敏；有审计。

### 交付物

- RPC `use.run` + CLI `sm run --with name[=ENV] -- cmd...`  
- 子进程环境注入；响应 stdout/stderr **脱敏**  
- 基础 policy：`allowed_binaries`（agent 默认更严，human 可放宽）  
- `audit.log` 追加：principal、method、refs、argv 程序名、exit_code（无 env 值）  

### 任务拆分

1. 进程执行封装：timeout、cwd、捕获输出、字节上限  
2. Redactor：对本轮注入的明文值做精确替换；可选高熵启发式  
3. Policy 文件加载（`policy.json`）  
4. agent 默认 allowlist 示例：`gh`、`curl` 等可配置  
5. 测试：命令 `printenv`/`echo` 泄漏时响应无明文  

### 完成标准

- [ ] `sm run --with token=API_TOKEN -- printenv API_TOKEN` 对 human 的显示亦应脱敏或拒绝（**建议：对 stdout 一律脱敏已知值**）  
- [ ] RPC 响应 JSON 中无 secret 字段、无未脱敏明文  
- [ ] audit 行无明文  
- [ ] 未在 allowlist 的 agent run → `policy_denied`  

### 说明

`run` 残差风险（恶意命令外传）在 SPEC 已接受；本阶段用 allowlist + 脱敏落地缓解。

---

## P3 — Profile + `use.ssh` 直连

**目标**：SSH 密码/私钥 remote command 直连可用（尚无跳板）。

### 交付物

- Profile 存盘（`profiles/`），与 secret 分离  
- CLI：`sm profile ...`、`sm ssh <profile|--host ...> -- <remote command...>`  
- RPC：`profile.*`、`use.ssh`  
- auth：`password` | `private_key`  
- Host key：使用 **`~/.ssh/known_hosts`**  
- 注入：askpass 或等价；私钥临时文件 0600 + 清理  

### 任务拆分

1. Profile schema（含未来 `jumps: []` 字段，**P3 允许空**）  
2. 解析 OpenSSH 私钥条目；无 passphrase 优先，有 passphrase 可二期  
3. Password：`SSH_ASKPASS_REQUIRE=force` + sm 附属 askpass 可执行文件/模式  
4. Private key：tempfile → `ssh -i` → drop  
5. 组装：`ssh -o UserKnownHostsFile=... -o GlobalKnownHostsFile=...` 等，**复用用户 known_hosts**  
6. 仅 remote command：`ssh [opts] user@host -- command...`  
7. 输出走同一 redactor  
8. 集成测试：可用本地 sshd 容器或 mock（至少 mock 注入路径单测 + 手工清单）  

### 完成标准

- [ ] 密码直连 remote command 成功  
- [ ] 私钥直连 remote command 成功  
- [ ] `ps`/`argv` 不可见密码  
- [ ] 临时 key 执行后删除  
- [ ] agent `use.ssh` 成功且响应无密钥材料  
- [ ] agent 仍不能 get  

### 手工验收建议

在真实 macOS 对测试机跑通两条命令，记录到 `docs/manual-qa.md`。

---

## P4 — SSH 跳板（主场景闭环）

**目标**：`jumps[]` 多跳；每跳独立 auth/secret；混合密码/私钥。

### 交付物

- Profile `jumps` 全链路生效  
- 一跳、两跳场景  
- 混合认证（jump 密码 + target 私钥等）  
- 文档示例：真实拓扑样例 profile  

### 任务拆分

1. 将 jumps 映射为 OpenSSH `ProxyJump` 或等价 `-J` / 多段配置  
2. 多身份文件 / 多密码 askpass：按 host/user 选择正确 secret  
3. 每跳临时 key 生命周期管理  
4. 错误信息：指明失败在第几跳（不泄露 secret）  
5. 测试矩阵（SPEC/04）：  
   - 一跳：密码→私钥、私钥→密码  
   - 两跳  
   - agent 调用  

### 完成标准

- [ ] 至少 **一跳跳板** 自动化或可重复手工通过  
- [ ] 混合 auth 通过  
- [ ] `jumps` 链在 schema 与执行路径完整（两跳至少手工通过）  
- [ ] known_hosts 仍为用户 `~/.ssh/known_hosts`  
- [ ] audit 记录 target/jump 元数据无明文  

### 里程碑意义

**P4 完成 = 你的主场景（SSH+跳板）产品可用**（人 + agent RPC）。

---

## P5 — `use.http`

**目标**：API Token 场景不经过 agent 明文。

### 交付物

- RPC `use.http` + CLI `sm http ...`  
- Header/query/body 模板：`{{secret:name}}` 仅服务端展开  
- Host allowlist（全局与 profile 级）  
- 响应脱敏（body 中回显 token 时）  

### 任务拆分

1. reqwest 客户端、timeout、重定向策略（限制或可配）  
2. 模板展开与 secret 解析  
3. allowlist 校验  
4. CLI 易用性：常用 method/url/header  
5. 测试：mock HTTP server  

### 完成标准

- [ ] agent 只传 ref 与 url，不拿 token 即可 200  
- [ ] 非 allow host → policy_denied  
- [ ] 响应中已知 token 被脱敏  

---

## P6 — 迁移、策略、UX 打磨

**目标**：跨机迁移可靠；策略可配；日常命令体验完整。

### 交付物

- `sm migrate export|import`  
- 改口令（保留恢复密钥 slot 或轮转流程文档化）  
- policy 默认模板与说明  
- `sm audit` 基础查询  
- 配置项：TTL、输出大小限制、run allowlist  

### 任务拆分

1. 打包 `vault/`（排除 `runtime/`）  
2. import 版本校验 `format_version`  
3. 口令变更命令  
4. README 用户手册（中文）：init → ssh profile → agent 连接  
5. 破坏性测试：错误包、半截文件、权限错误  

### 完成标准

- [ ] 机器 A export → B import → 同口令/恢复密钥解锁 → 条目与 profile 可用  
- [ ] export 不含解锁态与 socket  
- [ ] 文档足够让新用户不看源码完成 SSH profile  

---

## P7 — Agent 接入（RPC 示例 + MCP）

**目标**：各类 agent 可接；MCP 仅为适配层。

### 交付物

- 稳定的 agent 连接方式（token + socket）  
- 示例：最小 Python/Node/Rust agent 客户端调用 `use.ssh` / `list`  
- MCP server：tools = `secret_list` / `secret_describe` / `use_run` / `use_ssh` / `use_http`  
- **无** `secret_get` tool  
- 工具描述文案明确「不要索要明文」  

### 任务拆分

1. 冻结 RPC schema 文件（JSON Schema 或文档 + 契约测试）  
2. MCP 适配进程：只翻译到 RPC，不复制业务  
3. 与 Claude Code 等集成说明（可选配置示例）  
4. 契约测试：MCP 层不出现 get  

### 完成标准

- [ ] 外部进程以 agent 身份完成 list + use.ssh（对测试环境）  
- [ ] MCP 工具列表无 get；调用 get 类方法失败  
- [ ] 内核仍只有一套权限逻辑  

---

## P8 — 硬化与「完整可用」发布（macOS MVP 完成线）

**目标**：达到 SPEC §8 全勾选；可对外宣称 macOS MVP 可用。

### 交付物

- 对照 SPEC §8 的验收记录（`docs/ACCEPTANCE.md`）  
- 安全复核：argv、临时文件、RPC、audit、agent get  
- 性能/超时合理默认值  
- 安装方式：`cargo install` 或 release 二进制说明  
- 版本号 `0.1.0`  

### 任务拆分

1. 逐条跑 §8 checklist，失败建 issue  
2. `cargo deny` / 依赖审计（可选）  
3. clippy -D warnings（发布分支）  
4. smoke 脚本：init → set → run → ssh（若有环境）→ migrate  
5. 发布 NOTES：已知限制（无交互 TTY、无 Windows 等）  

### 完成标准（项目「完全结果可用」的定义）

- [ ] SPEC §8.1–8.6 在 macOS 上全部通过（ssh 跳板在真实或等价环境验证）  
- [ ] 人日常：`get/set/run/ssh/http/migrate` 可用  
- [ ] Agent 日常：list + use.* 可用，get 不可用  
- [ ] README + SPEC + 验收记录齐全  
- [ ] 无已知「明文回传」类缺陷  

**P8 结束 = remote command 主线可用。Agent 文件类运维闭环见 P11 / SPEC §8.7。**

---

## P11 — Agent 必备：`use.transfer`（优先于扩展平台）

**目标**：路径级 put/get，与 `use.ssh` 共用认证/jumps；文件正文不进 RPC/MCP。

### 交付物

- RPC `use.transfer` + 权限矩阵（human/agent ✅）
- CLI：`sm transfer put|get`（或 `sm scp`，语义对齐）
- MCP：`use_transfer`
- 执行器：系统 `scp`（或等价）复用 ASKPASS / IdentityFile / ProxyJump
- 策略：大小上限、本地路径约束；审计无正文
- 测试：直连 + 一跳 put/get；agent 调用；超限失败

### 任务拆分

1. `sm-rpc` 类型与权限
2. `sm-actions` transfer 执行与清理
3. daemon 路由 + 审计字段
4. CLI / MCP 适配
5. 文档与 SPEC §8.7 勾选
6. 回归：不得破坏现有 `use.ssh`

### 完成标准

- [ ] SPEC §5.5a 行为满足
- [ ] SPEC §8.7 项可验证
- [ ] agent 响应无正文、无密钥路径
- [ ] put/get 至少直连自动化；一跳可重复验证

**P11 结束 = Agent 部署向日常路径闭环（list/profile → transfer → ssh → http）。**

---

## P9 / PM1 — 平台 seam 与 Linux 对齐

**目标**：集中平台差异，Linux 达到与 macOS 相同的非迁移业务能力。

### 交付物

- `PrivateFs`、`LocalRpcTransport`、`ProcessControl`、`PlatformPaths` interface
- macOS/Linux Unix adapter
- Linux CI、临时 `SM_HOME` 全量集成测试
- SSH/jumps/transfer、run、HTTP、RPC/MCP 和 principal 回归

### 完成标准

- [x] macOS/Linux build/test/clippy/fmt 通过
- [x] Linux 通过 SPEC §8.1、§8.3–§8.7
- [x] 核心调用方不再直接依赖 Unix socket、mode 或 signal
- [x] macOS 现有 vault 与行为无回归

PM1 三轮复验记录（2026-08-17）：`cargo fmt --all -- --check`、
`cargo clippy --all-targets -- -D warnings`、临时 `SM_HOME` 下的 `cargo test`、
`cargo build` 及包含 OpenSSH client/server/SFTP 的 Docker Linux 验收均通过；Linux
验收覆盖 root 与非 root 用户、真实私钥直连、密码跳板加私钥目标、Agent RPC/MCP
transfer 直连与一跳、超大小限制和无正文回传断言；init/import 共享 sibling
publication lock 并通过跨进程并发测试，daemon stop 覆盖运行中 socket 改名/删除，
transfer put 通过远端大小与 SHA-256 校验，泄漏扫描覆盖原始/JSON 转义 secret 和
PEM marker/core，并通过转义 PEM 负向自测。

完整任务与测试见平台实施方案 PM1。

---

## P10 / PM2 — Windows adapter 与完整能力

**目标**：Windows 使用 Named Pipe、protected DACL 和 OpenSSH for Windows 达到同一业务语义。

**当前状态（2026-08-18）**：延期，未完成。四个候选提交已保留，但真实 Windows
runtime、PowerShell、ACL/Named Pipe 多用户和真实 OpenSSH 验收尚未执行，且静态审计
存在待修问题。恢复规则见 [WINDOWS-DEFERRED.md](./WINDOWS-DEFERRED.md)。

### 交付物

- Windows `PrivateFs`、`LocalRpcTransport`、`ProcessControl` adapter
- 随机 Named Pipe endpoint、server PID/SID/image 校验
- Windows daemon start/status/stop
- SSH 直连+jumps、transfer、run、HTTP、profile/config、MCP
- Windows CI 与 ACL/pipe 安全负向测试

### 完成标准

- [ ] Windows build/test/clippy/fmt 或等价检查通过
- [ ] Windows 通过 SPEC §8.1、§8.3–§8.7
- [ ] 远程/其他用户/抢占 pipe 被拒绝，token 在 server 身份校验前不发送
- [ ] Windows 临时私钥、session、token 和 key file 使用安全 DACL

完整任务与测试见平台实施方案 PM2。

---

## P12 / PM3 — 安全迁移 package v2

**目标**：迁移包使用独立随机迁移密钥，具备认证加密、严格解析、原子 import 和 v1 恢复路径。

**当前状态（2026-08-18）**：macOS/Linux 的 PM3 实现与同平台安全验证已完成；Windows
runtime、DACL、reparse point 和 Named Pipe 专属验证继续按 [WINDOWS-DEFERRED.md](./WINDOWS-DEFERRED.md)
延期。本阶段未进入 PM4，也不宣称三平台完整支持。

### 交付物

- `MigrationPackage` 深模块
- `smk1_` key、private key file、HKDF-SHA-256、XChaCha20-Poly1305 stream
- package/vault 双版本、payload allowlist 与解析上限
- 跨进程一致性快照锁，覆盖 vault/profile/policy/config/passwd 写路径
- 同父目录 staging + 整目录原子安装
- `convert-v1`

### 完成标准

- [x] macOS/Linux 同平台 v2 round-trip 通过
- [x] 错误 key、篡改、截断、重排、超限和危险归档均拒绝
- [x] import 失败无半成品，成功后 locked
- [x] 并发 mutation 不产生混合状态迁移包
- [x] v1 可显式转换且不修改原包

以上勾选表示本阶段交付的 macOS/Linux 范围；Windows runtime、DACL、reparse point
和 Named Pipe 真实验收仍属于延期项，不得据此勾选 P10/PM2 或 P13/PM4。

完整任务与测试见平台实施方案 PM3。

---

## P13 / PM4 — 三平台互操作

**目标**：完成三平台各自 round-trip 和六个跨平台迁移方向。

Windows 延期期间可以先完成四个非 Windows 格子并留存结果，但不得据此勾选 P13。

### 完成标准

- [ ] 九格迁移矩阵全部通过
- [ ] Linux/Windows 完整通过 SPEC §8.1–§8.7
- [ ] runtime/token/endpoint/known_hosts 不随包迁移
- [ ] 导入后 profile、jumps、config、policy 和 action mock 可继续使用

---

## P14 / PM5 — 三平台 0.2.0 发布

**目标**：发布三平台构建、升级文档和安全迁移 v2。

### 完成标准

- [ ] P9/P10/P12/P13 全部完成
- [ ] 三平台 release 构建与安装验证通过
- [ ] README、0.1→0.2 迁移手册和已知限制准确
- [ ] 本阶段前不得宣称三平台完整支持

---

## 跨阶段质量门槛

| 门槛 | 要求 |
|------|------|
| 每阶段合并前 | `cargo test` 通过；本阶段 DoD 勾选 |
| 涉及 secret 的 PR | Review 必问：是否进入 RPC/日志/argv？ |
| Schema 变更 | 更新 SPEC 或 format_version + migrate 说明 |
| P4 后 | 任何 SSH 改动跑跳板回归清单 |
| P8 前 | §8.1–8.6 验收，不得「已知明文泄漏」带病发布 |
| P11 前 | §8.7 + transfer 无正文回传 |
| P12 前 | 先完成 P9 的 PrivateFs/platform seam，不在 migrate 内复制权限逻辑 |
| P13 前 | P10/P12 各自 DoD 全过，不用跨平台矩阵代替单平台安全测试 |
| P14 前 | SPEC §8 全过，九格迁移矩阵完成 |

---

## 建议实施排期（弹性，按单人全职粗估）

| 阶段 | 粗估 | 累计 |
|------|------|------|
| P0 | 3–5 天 | ~1 周 |
| P1 | 3–5 天 | ~2 周 |
| P2 | 2–4 天 | ~2.5 周 |
| P3 | 4–6 天 | ~3.5 周 |
| P4 | 3–5 天 | ~4.5 周 |
| P5 | 2–3 天 | ~5 周 |
| P6 | 2–3 天 | ~5.5 周 |
| P7 | 3–5 天 | ~6.5 周 |
| P8 | 2–4 天 | ~7 周 |
| P11 | 3–5 天 | Agent 闭环优先 |
| P9 | 4–7 天 | 平台 seam + Linux |
| P10 | 1–2 周 | Windows adapter |
| P12 | 1–2 周 | 安全迁移 v2 |
| P13 | 3–5 天 | 三平台互操作 |
| P14 | 2–4 天 | 发布与升级文档 |

（含测试与真实 SSH 联调缓冲；跳板环境就绪可显著缩短 P3–P4。）

---

## 每阶段推荐「先做任务 / 后做任务」

### 安全关键路径（宁可慢）

1. Crypto 与权限矩阵  
2. Redaction 与 audit  
3. SSH 注入（密码/钥匙不进 argv）  

### 可并行（有余力）

- 文档、示例 profile  
- MCP 适配（等 P1 RPC 稳定后）  
- Linux CI  

### 明确推迟（防范围膨胀）

- 交互 TTY SSH  
- 生物识别  
- 外部密码库后端  
- 云同步冲突解决  
- 复杂 RBAC  

---

## 里程碑验收（给 Review Agent 的粗粒度关卡）

| 里程碑 | 一句话 | 对照 |
|--------|--------|------|
| M0 | 加密密码本可用 | P0 DoD |
| M1 | Agent 永远 get 不到 | P1 DoD + SPEC §8.1 |
| M2 | 可代执行且输出不泄密 | P2 + §8.3 |
| M3 | SSH 直连可用 | P3 + §8.4 部分 |
| M4 | **跳板主场景可用** | P4 + §8.4 |
| M5 | HTTP 可用 | P5 + §8.5 |
| M6 | 基础 v1 迁移可用 | P6 历史 DoD |
| M7 | Agent 生态可接 | P7 + §8.6 |
| **M8 macOS command MVP** | **历史 macOS command 路径完成** | **P8 历史 §8.1–§8.6** |

平台扩展不复用本表编号，统一使用 `PM0–PM5`，见 `MILESTONES-PLATFORM.md`。

---

## 开工第一周具体清单（可执行）

**Week 1 = P0 为主，为 P1 留接口**

1. `cargo init` workspace，crate 划分如上  
2. 实现 `SM_HOME` + manifest + Argon2id + AEAD 条目  
3. `sm init` 打印 base32 恢复密钥  
4. `set/get/list/rm/unlock/lock`  
5. 测试覆盖错误口令与恢复密钥  
6. 草稿 `types`：SecretKind、ErrorCode，供 P1 RPC 复用  

**Week 1 结束不应开始写 MCP 或跳板**，避免底座不稳。

---

## 文档产出清单（随阶段追加）

| 文档 | 何时 | 用途 |
|------|------|------|
| SPEC.md | 已有 | 需求与验收 |
| IMPLEMENTATION-PLAN.md | 本文 | 实施路线 |
| README.md | P0 末草稿，P8 定稿 | 用户入口 |
| ACCEPTANCE.md | P8 | §8 勾选记录 |
| manual-qa.md | P3–P4 | SSH 真实环境步骤 |
| rpc-schema | P1/P7 | 契约 |
| CHANGELOG | 每阶段 | 版本 |

---

## 变更控制

1. 改最终效果 → 先改 **SPEC.md**，再改本计划与代码。  
2. 只改实现顺序 → 只改本计划，不降 SPEC 验收。  
3. 发现 SPEC 漏洞 → 开「SPEC 修订」再实现，避免 silent 行为差。  

---

## 修订记录

| 日期 | 变更 |
|------|------|
| 2026-07-13 | 初版：P0–P10 完整实施计划，对齐 SPEC 最终可用 MVP |
