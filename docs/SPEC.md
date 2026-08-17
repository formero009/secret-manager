# sm — 本地敏感数据管理器

**规格状态**：有效对照源（实现与 Code Review 以本文为准）
**命令名**：`sm`（daemon 可为同一二进制子命令，如 `sm daemon`）  
**日期**：2026-07-13（**Agent 必备能力修订：2026-07-27；三平台与安全迁移修订：2026-08-17**）

本文描述**目标**与**最终效果**。实现细节以能验证效果为准；若实现与本文冲突，以本文为准，除非先修订本文。

**产品主用户**：**Agent / LLM 自动化**（本机 Secret Broker）；人用 CLI 为管理与排障通道。Agent 必备能力见 **§5.4、§5.5a、§5.9、§8.7**；未实现项不得在文档中宣称「Agent 日常可用已闭环」。

相关设计与实施文档：`00-decisions.md`、`01-threat-model.md`、`02-vault-layout.md`、`03-rpc-and-cli.md`、`04-ssh-action.md`、`FEATURE-PLATFORM-MIGRATION.md`、`IMPLEMENTATION-PLATFORM-MIGRATION.md`。**冲突时以本 SPEC 为准。**

---

## 1. 一句话目标

做一个 **跨平台、可迁移的本地 CLI + 守护进程**，统一保管密码、Token、SSH 私钥等敏感数据；  
**人**可以按需取出明文，**Agent / LLM** 默认只能通过「引用 + 本地代执行」使用这些数据，**明文不得进入模型上下文、工具回传或常规日志**。

---

## 2. 要解决什么问题

智能体在自动化运维、调 API、SSH 登录时需要凭据，但一旦：

- 把密码/Token 写进 prompt，或  
- 工具把 secret 当作返回值交给模型，或  
- 命令行/`echo`/日志带出明文，

就会进入会话历史、摘要、记忆与二次外传，形成长期泄漏。

**sm 的定位**：本机可信边界内的 **Secret Broker**——模型只看到「有哪个凭据、连谁、命令成功与否、脱敏后的输出」；真正的 secret 只在 `sm` 控制的执行路径里短暂出现。

---

## 3. 非目标（不做或后置）

下列内容**不在**当前目标交付范围；实现时不要为它们扩散架构，除非修订本 SPEC：

- 多用户 / 团队 RBAC、企业 SSO  
- 云端托管 vault、默认同步盘多端同时写  
- **完整交互式 SSH 登录壳 / 分配 TTY**（Agent 以非交互动作为主；人需要交互时用系统 `ssh`，不经 agent 通道）
- 生物识别作为唯一解锁方式（可后做「本机加速解锁」）  
- 1Password / Bitwarden 等外部库作为主存储（可后做 adapter）  
- 防止本机 root 或 vault **已解锁**后恶意进程读内存  
- 防止用户主动 `sm get` 后把明文粘贴给聊天软件  
- **把文件正文经 RPC/MCP 传给模型**（上传/下载必须路径级由 sm 本机读写；禁止「base64 塞进 command/参数」作为推荐或默认能力）
- 通用 SFTP 会话浏览器、FUSE 挂载、任意端口转发产品化（可后置；**put/get 文件传输除外**，见 §5.5a）
- 远程 IDE / 交互式 debugger 代理
- 防止与当前用户拥有相同 OS 权限的任意恶意进程直接读取本地文件、复制密文 vault 或读取已解锁进程内存
- Windows Service、Linux systemd 等系统服务产品化（本地 `sm daemon start|stop|status` 仍属三平台目标）

**说明**：macOS 上「人 + Agent 可日常运维」以 §8 为准；其中 **§8.7 Agent 运维闭环** 为 Agent 主路径必达，可与历史 P0–P8 分阶段实现，但**未完成前不得宣称 Agent 部署类场景已闭环**。

---

## 4. 角色与权限（最终效果）

| 能力 | 人（human） | Agent（agent） |
|------|-------------|----------------|
| 解锁 / 锁定 vault | ✅ | ❌（不可用口令解锁接口冒充人） |
| 列出 secret / profile 元数据 | ✅ | ✅（无明文） |
| `get` 明文 | ✅ | ❌ **必须拒绝** |
| 创建 / 修改 / 删除 secret、profile | ✅ | ❌ |
| `run`（注入 env 执行命令） | ✅ | ✅（策略更严） |
| `ssh` action（含跳板 + remote command） | ✅ | ✅ |
| **`transfer` action（SSH 路径级 put/get）** | ✅ | ✅（策略可更严：大小/路径前缀） |
| `http` action | ✅ | ✅ |
| `profile.list` / `profile.get`（含 config，**不展开** `$secret`） | ✅ | ✅ |
| `secret.list` / `secret.describe`（无明文） | ✅ | ✅ |
| 导出 / 导入 / 转换迁移包 | ✅ | ❌ |
| 审计查询 | ✅ | ❌ 或仅无敏感摘要 |

**判定原则**：权限写在 **协议与 daemon 策略**里，不依赖「请模型不要请求密码」类提示词。  
Agent 通道包括但不限于：MCP 适配器、显式 agent 连接、非人机自动化客户端；**不得**通过自报身份升级为 human。

---

## 5. 最终用户可见效果

### 5.1 安装与形态

- 提供 **Rust 编译的单二进制** `sm`（macOS 先可用；Linux/Windows 语义一致，Windows 实现可稍后）。  
- 数据目录默认 **`~/.sm`**，可用环境变量（如 `SM_HOME`）覆盖，便于迁移与测试。  
- 可选常驻 **daemon**：持有解锁会话、执行 use/run、对外提供 **本地 RPC**。  
- **MCP 不是内核**：Broker action 与 principal 权限以内核 RPC 为唯一来源；MCP 只是一种 agent client。human-only 的 init/passwd/migrate 生命周期命令可直接调用 sm-core，但不得暴露给 Agent RPC/MCP。

### 5.2 初始化与密钥

用户执行初始化后得到：

1. 本地加密 vault（默认可整体拷贝/导出迁移）。  
2. **主口令**（日常解锁）。  
3. **恢复密钥**：一长串 **base32**（只在生成时完整展示一次；可单独解锁并重设口令）。  

解锁后 daemon（或等价会话）在配置的 TTL 内保持可用；超时或 `lock` 后需重新解锁。  
**没有口令/恢复密钥，无法从密文 vault 得到明文。**

### 5.3 人用日常

```text
sm init
sm unlock
sm set ssh/prod --kind password          # 交互或 stdin，避免进 shell history
sm set ssh/jumper-key --kind private_key
sm list
sm get ssh/prod                          # 仅 human
sm profile set ...                       # 配置 SSH/HTTP profile（只含引用）
sm run --with api/github=GITHUB_TOKEN -- gh api user
sm ssh prod-jumper -- uptime
sm transfer put --profile prod-jumper --local ./app.tgz --remote /opt/app/app.tgz
sm migrate export ./backup.smpkg           # 生成或读取独立迁移密钥
sm lock
```

### 5.4 Agent 用日常（最终效果 · 必备能力总表）

Agent **不能**调用等价于 `secret.get` 的接口，**不能**修改 vault（set/delete/profile.set）、**不能** unlock、**不能** migrate export/import/convert。

Agent **必须能**完成下列能力（RPC 为内核；MCP 仅为同名语义适配，**不得**另搞一套权限）：

| # | 能力 | 方法（逻辑名） | 最终效果 |
|---|------|----------------|----------|
| A1 | 发现凭据与配置 | `secret.list` / `secret.describe`、`profile.list` / `profile.get` | 仅名、kind、标签、SSH 连接参数、config JSON；**无明文**；config 中 `$secret` **不展开** |
| A2 | 会话可知 | `session.status`（有限） | 知是否 unlocked / TTL 量级；**不能**用口令 unlock |
| A3 | 远端命令 | `use.ssh` | 指定 profile（或受控 ad-hoc）+ `command[]`；含 **jumps**；返回 exit + **脱敏** stdout/stderr |
| A4 | **文件传输** | `use.transfer`（见 §5.5a） | 同一 SSH 认证上下文下 **put/get**；路径级；**文件正文不进** RPC 响应/模型上下文 |
| A5 | HTTP 调 API | `use.http` | `{{secret:name}}` **仅 daemon 展开**；host 策略；响应可截断并脱敏 |
| A6 | 本机代执行 | `use.run` | `--with` 类 env 注入；agent **更严** binary/策略；输出脱敏 |
| A7 | 可靠失败 | 统一错误码 | `permission_denied` / `policy_denied` / `locked` / `not_found` / `exec_failed` / `invalid_params` 等可区分，便于模型重试或换策略 |
| A8 | 最小回传 | 所有 `use.*` | **禁止** password、PEM、Authorization 全量、临时 key 路径、本地/远端文件**正文** |

示例语义（非最终 JSON 字面量）：

- 「用 profile `prod-jumper` 在远端执行 `uptime`」→ 脱敏后的输出。
- 「用 profile `prod-jumper` 把本机 `./app.tgz` 传到远端 `/opt/app/app.tgz`」→ **transfer put** 成功摘要（字节数/校验），**不**返回归档内容。
- 「读 config profile `llm/default`」→ base_url/model + `api_key: {$secret:…}`，**无** key 明文。
- 「用 `api/github` 请求 `https://api.github.com/user`」→ sm 注入 Authorization，body 可回传但须脱敏。
- 「把 token / 私钥读给我」→ **permission_denied**。
- 「把文件 base64 打在 ssh command 里当上传」→ **不作为支持的能力**；实现与文档应引导 `use.transfer`（策略可拒绝超长 command）。

**Agent 标准运维编排（目标体验）**：

```text
profile_list / profile_get / secret_list
    → use.transfer（put 制品或配置）
    → use.ssh（安装、重启、健康检查）
    → use.transfer（get 日志或结果文件，可选）
    → use.http（需 Token 的 API，可选）
```

人负责：init/unlock、写入 secret 与 profile、策略与迁移。Agent **只消费引用并触发 use.***。

### 5.5 SSH remote command（主场景，必须达标）

支持：

| 能力 | 要求 |
|------|------|
| 密码登录 | ✅ |
| OpenSSH 私钥登录 | ✅ |
| **跳板 / ProxyJump 链** | ✅，每跳可不同认证与不同 secret 引用 |
| 混合认证 | ✅，例如跳板密码 + 目标私钥 |
| 执行方式 | 非交互 **remote command**（**不**要求完整 TTY） |
| Host key | **复用用户 `~/.ssh/known_hosts`**（与系统 OpenSSH 习惯一致） |
| 与 transfer 共用认证 | ✅，同一 profile / jumps / auth 解析路径 |

Profile 与 secret **分离**：

- Secret：只存密码、私钥、token 等敏感材料。
- Profile：
  - **SSH**：`user/host/port`、`jumps[]`、`auth.secret` 引用等，**永不存明文密码/私钥**。
  - **Config**（通用配置包）：任意 JSON `data`（如模型 `base_url`/`model`），敏感字段仅允许 `{"$secret":"<name>"}` 引用节点；`profile.get` **永不展开**，供 agent 直接读取非敏感配置。
- Agent 可 `profile.list` / `profile.get`；不可 `profile.set` / `secret.get`。

同一 secret 引用可被多个 SSH profile 与跳点复用，daemon 只在本机单次执行中解析；
不得将密码或私钥下发给跳板机后再做嵌套 SSH。对于拓扑相同的相邻目标，human CLI 可
用 `sm profile clone <source> <name> --host <target>` 复制 jumps、认证引用与 host-key
策略，避免手写 ad-hoc 连接。

`use.ssh.command` 必须是字符串数组，例如 `["cat", "/path/to/file"]`，而非整条
`ssh ...` 字符串。执行器须保持 argv 边界，不能让花括号、分号、换行等参数被远端
shell 意外解析。多行脚本使用独立 `script` 字段，经 SSH 标准输入传至目标 `sh -s`；
`command` 与 `script` 互斥。

**注入硬性要求（Review 必查）**：

- 密码 **不得** 出现在进程 argv、常规 audit 明文、RPC 响应、agent 可见命令模板中。  
- 私钥若落临时文件：权限收紧、用后删除；或注入短生命周期 ssh-agent。  
- 跳板链路上每一跳的凭据只在 sm 控制的执行上下文中解析。  
- **临时路径、askpass map 路径不得**出现在对 agent 的响应或可被模型复述的错误串中（可对 human 日志降级，默认仍避免）。
- Windows 默认使用 `%USERPROFILE%\.ssh\known_hosts`；三平台均可用 `SM_KNOWN_HOSTS` 显式覆盖，该本机路径不进入迁移包。

### 5.5a 文件传输 `use.transfer`（Agent 必备）

**动机**：仅 remote command 无法支撑 Agent 部署/发配置/取日志；用 `command` 塞 base64 **会污染模型上下文且难审计**，故传输必须为一等 action。

**能力要求**：

| 项 | 要求 |
|----|------|
| 方向 | 至少 **`put`**（本地→远端）与 **`get`**（远端→本地） |
| 认证 | 与 `use.ssh` **同一** profile 或 ad-hoc host/user/auth/jumps 模型 |
| 实现形态 | 优先系统 **OpenSSH `scp`** 或等价（`sftp` batch / `rsync` 经 ssh）；**复用**现有密码 ASKPASS、临时 IdentityFile、ProxyJump 组装，禁止第二套「裸密码 scp」 |
| 参数（逻辑） | `direction`、`profile`（或 ad-hoc）、`local_path`、`remote_path`；可选 `recursive`（目录）、`timeout_ms` |
| 路径规则 | **本地路径**：仅允许 daemon/CLI 进程可见的本机路径；默认限制在用户可控目录（实现可配置 allowlist / 禁止 `..` 逃逸）。**远端路径**：字符串交给 scp 语义；策略可限制前缀 |
| 大小限制 | 必须有可配置上限（单文件与/或总量）；超限 → `policy_denied` 或明确错误，**不得**静默截断冒充成功 |
| 回传 | 成功：`bytes`、可选 `sha256`（对本机读侧或两端策略允许时）、`exit_code`、耗时、脱敏后的 stderr 摘要。**禁止**回传文件正文、密钥、临时 Identity 路径 |
| 递归 | `recursive: true` 允许目录树；默认 false；目录须受大小与策略约束 |
| 覆盖 | 文档化 scp 默认覆盖行为；可选 `overwrite: true/false`（若底层难实现，须在错误中诚实说明） |
| Agent | ✅ 可调用；可对 agent 使用更小的 size 上限与更严路径策略 |
| Human CLI | `sm scp` / `sm transfer`（名称实现可选一，语义对齐 RPC） |
| MCP | 暴露为 `use_transfer`（或同等），描述中强调 **路径 not 内容** |

**明确不做（本 action 内）**：

- 把远端文件内容作为字符串返回给 agent（应用 get 到**本机路径**，再由人或其他本机工具处理；若 agent 需要「读日志文本」，应 `use.ssh` 跑 `tail` 等**受输出截断与脱敏**的 command，或 get 到工作区由宿主环境注入——**不得**经 sm 把巨文件塞进 tool result）。
- 未授权的跨用户读 `/etc/shadow` 等（依赖远端权限 + 本机路径策略，不额外宣称加固 OS）。

**审计**：记录 principal、profile、direction、target host、local/remote **路径字符串**（可对极端敏感文件名做策略脱敏）、bytes、result；**无**正文、无 secret。

### 5.6 `run` 与专用 action 的分工

- **优先**用 `run --with` 覆盖「env 注入即可」的本机 CLI（如 `gh`）。
- **SSH 登录/跳板/密钥密码 + 远端 command**：必须走 **`use.ssh`**，不能要求 agent 自己拼 `sshpass` 或读取私钥内容。
- **SSH 文件进出**：必须走 **`use.transfer`**，不能要求 agent 用 `use.ssh` + base64/heredoc 当正式上传，也不能 `use.run` 调 `scp` 并自行碰 vault 明文。
- **HTTP API Token**：提供 **`use.http`**（服务端展开 `{{secret:name}}`）；也可用受控 `run`，但 agent 侧更推荐 http 以减小泄漏面。
- **Config profile**：只解决「非敏感配置发现」；真正带 key 的请求仍走 `use.http` / `use.run`。

### 5.7 迁移

```text
机器 A:
  sm unlock
  sm migrate export backup.smpkg
  # 迁移密钥只显示一次，或从 private key file 读取

机器 B:
  sm migrate import backup.smpkg
  # 输入同一迁移密钥
  sm unlock
  # 输入原 vault 主密码或恢复密钥
```

- 迁移使用独立的 256-bit 随机迁移密钥；它负责 package v2 的包级加密、完整性认证和导入，不复用 vault 主密码或恢复密钥。
- 导出授权来自 human 身份和 unlocked 状态。迁移密钥不阻止已授权 human 导出，也不阻止有本机文件读权限的进程直接复制密文 vault。
- package format 与 vault format 分别版本化。v2 外层元数据只含非敏感版本/算法信息，业务 payload 在压缩后做 authenticated encryption。
- 默认迁移 `config.toml`、manifest、`master.wrap`、密文 entries、profiles 和 policy；不含 session、socket/pipe、token、PID、lock、endpoint descriptor、known_hosts 和系统环境。
- `audit.log` 默认不迁移；human 显式选择时可纳入加密 payload，并提示其中可能含路径、主机名和操作元数据。
- import 目标必须不存在或为空；先在同父目录私有 staging 中完成认证、版本、路径、entry type、大小和碰撞检查，再整目录原子安装。
- export 必须在跨进程一致性锁内形成快照；并发 vault/profile/policy/config/passwd 写操作不得产生混合状态的迁移包，导出目标不得位于 `SM_HOME` 内。
- import 成功后 vault 保持 locked，在 staging 中生成目标平台的 runtime 和全新 token；RPC endpoint 在目标机第一次启动 daemon 时生成。
- v1 旧 tar.gz 不做静默导入。提供显式 `convert-v1`：要求原密码或恢复密钥验证旧包，再用新的迁移密钥生成 v2。
- macOS、Linux、Windows 使用同一 vault 逻辑布局和 package v2；平台绝对路径、known_hosts 和系统 OpenSSH 状态不承诺自动可移植。
- 具体 envelope、Windows ACL/Named Pipe 和实施顺序以 `FEATURE-PLATFORM-MIGRATION.md`、`IMPLEMENTATION-PLATFORM-MIGRATION.md` 为准。

### 5.8 审计

- 记录：谁（human/agent）、何时、哪个方法、哪个 ref/profile、目标 host、结果码。  
- **transfer**：另记 direction、local_path、remote_path、bytes（无正文）。
- **禁止**记录 secret 明文、私钥 PEM、Authorization 头完整值、文件正文。

### 5.9 Agent 通道（MCP / RPC）必备契约

| 要求 | 说明 |
|------|------|
| 内核唯一 | 业务与权限只在 daemon RPC；MCP **只做**方法映射与 schema 描述 |
| 工具集合（最小） | `secret_list`、`secret_describe`、`profile_list`、`profile_get`、`use_run`、`use_ssh`、`use_http`、**`use_transfer`** |
| 禁止工具 | **无** `secret_get`；无 unlock/migrate/profile_set 对 agent |
| 描述文案 | 每个 use 工具说明「传 ref/profile/路径，不要索取明文」；transfer 说明「路径 not 内容」 |
| 输出上限 | stdout/http body **可截断**；须在结果中标明截断，避免模型以为完整 |
| 并发与超时 | 每个 use 有 timeout；并行多次 use 不得交叉泄漏临时 key 文件 |
| 未解锁 | 一律 `locked`，不得降级为「空输出成功」 |

---

## 6. 架构最终形态

```text
                 ┌──────────────┐     ┌─────────────────┐
                 │  sm CLI      │     │  MCP / 其他 Agent │
                 │  principal=  │     │  principal=agent │
                 │  human       │     └────────┬────────┘
                 └──────┬───────┘              │
                        │     本地 RPC         │
                        └──────────┬───────────┘
                                   ▼
                          ┌────────────────┐
                          │  sm daemon     │
                          │  会话 / 策略    │
                          │  use run/ssh/  │
                          │  transfer/http │
                          │  脱敏 / 审计    │
                          └────────┬───────┘
                                   ▼
                          ┌────────────────┐
                          │  ~/.sm/vault   │
                          │  可导出迁移     │
                          └────────────────┘
```

**技术选型约束**：

- 语言：**Rust**，单二进制分发。  
- 存储真相源：**加密 vault 文件**，不绑死 Keychain 作为唯一存储（Keychain 仅可作后置本机加速）。  
- 平台：macOS 为现有基线；Linux、Windows 必须达到本 SPEC §8.1–§8.7 的同语义验收。
- macOS/Linux 使用 Unix Domain Socket；Windows 使用受当前用户 DACL 保护且拒绝远程客户端的 Named Pipe。**方法名与权限矩阵与 Unix 一致**。
- Windows 客户端在发送 bearer token 前必须验证 pipe server 身份；build fingerprint 只做兼容性检查，不能替代身份验证。

---

## 7. 安全原则（实现与 Review 检查清单）

1. **引用不传值**：跨 LLM/agent 边界只传 name/ref/profile。  
2. **Agent 无 get**：任何 agent principal 的 get 必须失败。  
3. **最小回传**：默认返回脱敏、可截断的输出；不得附带 secret 字段；**transfer 不回传文件正文**。
4. **输出脱敏**：对已知 secret 值做 redaction（至少覆盖本次注入用到的值）；高熵通用检测可为增强。
5. **短暂持有**：解密材料用完清理；临时密钥文件 defer 删除。  
6. **默认拒绝**：未知 action、策略未允许的 binary/host/路径/大小、未解锁，均失败。
7. **人机分权在服务端强制**：CLI 环境变量伪造不能把 agent 变成 human。  
8. **迁移安全**：package v2 丢失时，没有独立迁移密钥不能解密 payload；导入后仍需原口令/恢复密钥解锁 vault。错误 key、篡改或不安全归档不得写入目标。
9. **路径级传输**：secret 只用于建立 SSH 认证；文件字节只在 sm 子进程与本机/远端文件系统之间流动。

### 明确残差风险（可接受，但需在文档/注释中诚实）

- 用户或策略允许的 `run` 命令若主动外传 env，无法数学消灭。  
- 本机已解锁 + 高权限恶意软件可读内存。  
- 用户 `get` 后自行泄露。  
- 与当前用户相同 OS 权限的进程可复制原始密文 vault；迁移密钥不是本机 DLP 或防拷贝机制。

---

## 8. 验收标准（做完长什么样）

下列条目可作为 **实现完成** 与 **Code Review / 自动化验收** 的对照表。

### 8.1 Vault 与身份

- [ ] `sm init` 创建 `~/.sm` vault，设置口令并生成 **base32 恢复密钥**（一次性展示）。  
- [ ] 口令或恢复密钥均可解锁；错误口令不能解密条目。  
- [ ] `secret.get`：human 成功；agent **恒失败**。  
- [ ] `secret.list` / profile 元数据不含明文。  

### 8.2 迁移

- [ ] export 必须是 human + unlocked；Agent RPC/MCP 无 export/import/convert 方法。
- [ ] package v2 使用独立迁移密钥；错误 key、header/payload 篡改、截断和重排全部失败。
- [ ] export/import 后，用原口令或恢复密钥可解锁并列出相同逻辑名条目、SSH/profile/config 引用和 policy。
- [ ] 迁移包不含 daemon 解锁态、runtime、token、PID、lock、RPC endpoint 或 known_hosts。
- [ ] import 只接受不存在或为空的目标；失败不产生已初始化 vault，也不覆盖非空目录。
- [ ] export 与并发 set/rm/passwd/profile/policy/config 写入正确串行化，包内数据来自同一一致快照。
- [ ] 归档路径逃逸、link/device、重复路径、Windows ADS/保留名/大小写碰撞和大小超限均拒绝。
- [ ] v1 直接 import 返回明确转换提示；convert-v1 经原密码/恢复密钥验证后可生成 v2。
- [ ] macOS/Linux/Windows 各自 round-trip 和六个跨平台方向全部通过。

### 8.3 run

- [ ] `run --with` 将 secret 注入子进程环境，父进程 RPC 响应中无明文。  
- [ ] 子进程若打印 secret，响应中对应片段被脱敏（至少对本轮注入值）。  
- [ ] agent 受命令策略约束（allowlist 或同等机制存在且默认安全）。  

### 8.4 SSH remote command

- [ ] 密码直连 + remote command 成功，进程列表与 audit **无密码明文**。  
- [ ] 私钥直连 + remote command 成功，临时材料用后清理。  
- [ ] **至少一跳跳板**成功；支持跳板与目标使用**不同** auth/secret。  
- [ ] 多跳 schema/行为支持 `jumps` 链（实现可分阶段，但格式不得日后破坏性砍掉 jumps）。  
- [ ] Host key 校验使用 **`~/.ssh/known_hosts`**。  
- [ ] agent 调用 ssh 成功时响应无密钥/密码/临时私钥路径泄漏。  

### 8.5 HTTP

- [ ] 服务端展开 secret 占位并发出请求；agent 请求参数中可不含明文 token。  
- [ ] 可对 host 做允许策略（至少具备扩展点，应有基础约束或明确默认）。

### 8.6 架构

- [ ] 本地 RPC 为能力内核；MCP 若存在仅为适配层，不复制一套业务逻辑。  
- [ ] 权限矩阵在 daemon 侧强制，而非仅 CLI 隐藏子命令。  

### 8.7 Agent 运维闭环（必备 · 主用户路径）

- [ ] Agent 可 `secret.list` / `describe`、`profile.list` / `get`（config **不展开** `$secret`）。
- [ ] Agent **`secret.get` 恒失败**；无 MCP `secret_get`。
- [ ] Agent `use.ssh`：profile + command 成功；响应无密钥材料。
- [ ] Agent **`use.transfer` put**：本地文件出现在远端路径；RPC/MCP **无**文件正文；无密钥材料。
- [ ] Agent **`use.transfer` get**：远端文件落到本机路径；响应仅摘要（如 bytes/hash），**无**正文。
- [ ] transfer 与 ssh **共用**同一 profile 的 jumps/混合 auth（至少直连 + **一跳**各一测）。
- [ ] 超大小限制 / 非法本地路径 → 明确失败（`policy_denied` 或 `invalid_params`），非假成功。
- [ ] Agent `use.http` + `use.run` 仍满足 §8.3 / §8.5。
- [ ] 审计含 transfer 元数据且无明文 secret/正文。
- [ ] MCP（若启用）暴露 `use_transfer`，与 RPC 权限一致。

---

## 9. 交付分期（指导实现顺序，不改变最终效果）

历史 macOS 骨架（已落地方向）与 **Agent 必备增量** 如下。阶段编号与 `IMPLEMENTATION-PLAN.md` 对齐时可增补 **P11+**，本文以能力为准：

| 阶段 | 交付 | 说明 |
|------|------|------|
| P0–P2 | vault、daemon、principal、`use.run`、脱敏、审计 | 人用 + 本机代执行 |
| P3–P4 | `use.ssh` 直连 + **jumps** | 远端 command |
| P5–P7 | `use.http`、migrate、MCP 适配、config profile | API + agent 发现配置 |
| P8 | macOS 验收硬化（历史 §8.1–8.6） | command 路径 MVP |
| **P11 / P-Agent-Transfer** | **`use.transfer` put/get** + CLI + MCP + §8.7 | **Agent 部署闭环** |
| P9 / PM1 | 平台 seam + Linux 对齐 | Linux §8.1、§8.3–§8.7 |
| P10 / PM2 | Windows adapter 与完整能力 | Named Pipe、DACL、OpenSSH |
| P12 / PM3 | 安全迁移 package v2 | 独立迁移密钥、原子 import、v1 转换 |
| P13 / PM4 | 三平台互操作 | 九格迁移矩阵 + 完整 §8 |
| P14 / PM5 | 三平台 0.2.0 发布 | 构建、安装、升级文档 |
| 增强 | 临时 ssh-agent、连接复用、更严路径策略 | 不挡 transfer 最小可用 |
| 后置 | 生物识别、**交互 TTY**、通用端口转发、系统服务产品化 | 不挡三平台主路径 |

**最终效果**以第 4、5、7、8 节为准（含 **§5.5a、§5.9、§8.7**）。仅完成 remote command 而未完成 transfer 时，**不得**宣称「Agent 文件类运维已支持」。

---

## 10. 给实现者与 Review Agent 的使用方式

1. **实现前**：以本文第 4、5、7、8 节为范围；平台与迁移实现同时对照 `IMPLEMENTATION-PLATFORM-MIGRATION.md`。
2. **实现中**：SSH/跳板/注入对照 §5.5；传输对照 §5.5a；MCP 对照 §5.9；迁移对照 §5.7/§8.2。
3. **Code Review**：逐项勾第 8 节（含 **§8.7**）；向 RPC 返回 secret/transfer 正文，或迁移失败后留下已初始化 vault，均视为 **阻断缺陷**。
4. **改需求**：先改本文修订记录，再改代码；避免文档与行为漂移。

---

## 11. 术语

| 术语 | 含义 |
|------|------|
| secret / 条目 | vault 中一条敏感材料（密码、私钥、token 等） |
| ref / name | 逻辑名，如 `ssh/prod`，跨边界传递用 |
| profile | 连接或调用模板 / 配置包；SSH 含 host/jumps；config 含任意 JSON + `$secret` 引用，永不存明文 secret |
| principal | `human` 或 `agent`，决定权限 |
| use | 在不返回明文的前提下消费 secret 完成动作 |
| transfer | 在 SSH 认证上下文中做路径级 put/get，正文不经 agent 通道 |
| broker | sm 作为代持与代执行方，而非「给模型看的密码本」 |

---

## 12. 修订记录

| 日期 | 变更 |
|------|------|
| 2026-07-13 | 初版冻结：目标、权限、SSH/跳板、run/http、迁移、验收标准 |
| 2026-07-15 | 增加 **config profile**：通用非敏感配置包 + `{"$secret"}` 引用；agent 可读、永不展开 |
| 2026-07-27 | **Agent 主用户**：必备能力总表（§5.4）；**`use.transfer` put/get**（§5.5a）；MCP 契约（§5.9）；验收 §8.7；明确禁止经模型传文件正文；交互 TTY 仍非目标 |
| 2026-08-17 | 三平台与安全迁移：Linux/Windows 同语义目标；独立迁移密钥；package/vault 双版本；Windows Named Pipe 身份安全；v1 显式转换；P9/P10/P12–P14 |
