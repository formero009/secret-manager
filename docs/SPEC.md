# sm — 本地敏感数据管理器

**规格状态**：有效对照源（实现与 Code Review 以本文为准）
**命令名**：`sm`（daemon 可为同一二进制子命令，如 `sm daemon`）  
**日期**：2026-07-13（**Agent 必备能力修订：2026-07-27；三平台与安全迁移修订：2026-08-17；多机同步、跨机工作区沙箱与借道触达修订：2026-12-20；架构减法与三层分片容灾修订：2026-12-24**）

本文描述**目标**与**最终效果**。实现细节以能验证效果为准；若实现与本文冲突，以本文为准，除非先修订本文。

**产品主用户**：**Agent / LLM 自动化**（本机及多机可信边界内的 Secret Broker）；人用 CLI 为管理与排障通道。Agent 必备能力见 **§5.4、§5.5a、§5.5b、§5.9、§5.10、§8.7、§8.8**；未实现项不得在文档中宣称对应闭环已完成。

相关设计与实施文档：`00-decisions.md`、`01-threat-model.md`、`02-vault-layout.md`、`03-rpc-and-cli.md`、`04-ssh-action.md`、`FEATURE-PLATFORM-MIGRATION.md`、`IMPLEMENTATION-PLATFORM-MIGRATION.md`、`FEATURE-MULTI-MACHINE.md`、`MILESTONES-MULTI-MACHINE.md`。**冲突时以本 SPEC 为准。**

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
- 云端明文托管 vault、未加密网盘/同步盘裸目录多端同时写（单用户多台受控机器之间的**条目级密文增量同步**与零信任盲存储同步见 §5.10 与 `FEATURE-MULTI-MACHINE.md`）  
- **完整交互式 SSH 登录壳 / 分配 TTY**（Agent 以非交互动作为主；人需要交互时用系统 `ssh`，不经 agent 通道）
- 生物识别作为唯一解锁方式（可后做「本机加速解锁」）  
- 1Password / Bitwarden 等外部库作为主存储（可后做 adapter）  
- 防止本机 root 或 vault **已解锁**后恶意进程读内存  
- 防止用户主动 `sm get` 后把明文粘贴给聊天软件  
- **`use.transfer` 把文件正文经 RPC/MCP 传给模型**（大文件/归档/二进制制品上传下载必须路径级由 sm 读写；禁止「base64 塞进 command/参数」作为推荐或默认能力；仅人显式授权代码工作区的受限 UTF-8 源码片段读写见 §5.5b `workspace.*`，二者严格区分）
- 通用 SFTP 会话浏览器、FUSE 挂载、任意端口转发产品化（可后置；**put/get 文件传输除外**，见 §5.5a）
- 远程 IDE / 交互式 debugger 代理
- 防止与当前用户拥有相同 OS 权限的任意恶意进程直接读取本地文件、复制密文 vault 或读取已解锁进程内存
- Windows Service、Linux systemd 等系统服务产品化（本地 `sm daemon start|stop|status` 仍属三平台目标）
- 跨机共享解锁会话或由中控服务器代持 vault 主密钥（每台受控机器必须在本地由人独立 `sm unlock`）

**说明**：macOS 上「人 + Agent 可日常运维」以 §8 为准；其中 **§8.7 Agent 运维闭环** 为 Agent 主路径必达，可与历史 P0–P8 分阶段实现，但**未完成前不得宣称 Agent 部署类场景已闭环**。

---

## 4. 角色与权限（最终效果）

| 能力 | 人（human） | Agent（agent） |
|------|-------------|----------------|
| 解锁 / 锁定 vault | ✅ | ❌（不可用口令解锁接口冒充人） |
| 列出 secret / profile 元数据（含可选 `description`、`via_machine`） | ✅ | ✅（无明文，输出受脱敏保护） |
| `get` 明文 | ✅（**必须真实物理 TTY + Hub 根密码单次交互核验；废除 daemon 免密 `secret.get` RPC**） | ❌ **必须拒绝** |
| 创建 / 修改 / 删除 secret、profile（含备注、可选 `--ttl`、`--local`、`via_machine`） | ✅ | ❌ |
| `run`（本地凭据注入） | ✅ 无需逐程序授权 | ✅ 仅本地调用，无需逐程序授权 |
| `ssh` action（含跳板 + remote command + 可选 `via` 借道） | ✅ | ✅ |
| **`transfer` action（SSH 路径级 put/get + 可选 `via` 借道）** | ✅ | ✅（策略可更严：大小/路径前缀） |
| `http` action（含可选 `via` 借道） | ✅ | ✅ |
| `profile.list` / `profile.get`（含 config 与 `description`，**不展开** `$secret`） | ✅ | ✅ |
| `secret.list` / `secret.describe`（含 `description`，无明文） | ✅ | ✅ |
| **`machine.list`（受控机器名册元数据，无 `cluster_key`/明文）** | ✅ | ✅ |
| **受控机器管理（`machine.init` / `join` / `rm`）** | ✅ | ❌ |
| **`workspace.*`（`list` / `ls` / `search` / `read` / `edit` / `write` / `exec`）** | ✅ | ✅（仅限人已授权工作区；硬黑名单 + 脱敏 + 沙箱档位强制生效） |
| **工作区管理（`workspace.add` / `rm` / 变更沙箱档位）** | ✅ | ❌ |
| **同步执行与状态查询（`sync.run` / `sync.status`，MCP `sync_now` / `sync_status`）** | ✅ | ✅（仅按人类已配置后端拉齐/推送 AEAD 密文并返回无敏感计数的合并摘要） |
| **同步配置变更（`sync config`）与 `hub` 服务管理** | ✅ | ❌ |
| 导出 / 导入 / 转换迁移包 | ✅ | ❌ |
| 审计查询 | ✅ | ❌ 或仅无敏感摘要 |

**判定原则**：权限写在 **协议与 daemon 策略**里，不依赖「请模型不要请求密码」类提示词。  
Agent 通道包括但不限于：MCP 适配器、显式 agent 连接、非人机自动化客户端、以及经 `PeerTransport` 转发到对端受控机的跨机代理请求；**不得**通过自报身份或跨机转发升级为 human。

---

## 5. 最终用户可见效果

### 5.1 安装与形态

- 提供 **Rust 编译的单二进制** `sm`（macOS 先可用；Linux/Windows 语义一致，Windows 实现可稍后）。  
- 数据目录默认 **`~/.sm`**，可用环境变量（如 `SM_HOME`）覆盖，便于迁移与测试。  
- 可选常驻 **daemon**：持有解锁会话、执行 use/run、对外提供 **本地 RPC**。  
- **MCP 不是内核**：Broker action 与 principal 权限以内核 RPC 为唯一来源；MCP 只是一种 agent client。human-only 的 init/passwd/migrate 生命周期命令可直接调用 sm-core，但不得暴露给 Agent RPC/MCP。

### 5.2 初始化与三层分片容灾加密

用户执行初始化后得到：

1. 本地加密 vault（默认可整体拷贝/导出迁移）。
2. **三层分片容灾密钥体系**（主密钥 / `master_key` 由三类独立路径保护，避免单点失守或单点丢失）：
   - **在线日常无感层（`S_hub` + `K_keychain`）**：Hub 侧保管加密在线分片 **`S_hub`**，本机系统钥匙串（macOS Keychain / Linux Secret Service / Windows Credential Manager）保管本机分片 **`K_keychain`**；两片齐备且通过核验后方可在本地重构解锁态，单拿任一侧（仅偷本地磁盘或仅攻破 Hub）均无法直接解密 vault。
   - **离线应急胶囊（`emergency_slot`）**：面向断网 / Hub 不可达场景的离线应急解锁槽，仅凭独立口令/应急凭证在本地完成临时解锁，不依赖 Hub 在线。
   - **256-bit 离线灾难恢复槽（`disaster_slot`）**：一长串 base32 编码的 **256-bit 随机灾难恢复密钥**（只在生成时完整展示一次；可单独解开 `disaster_slot` 并重置口令与在线分片），应对本机钥匙串与 Hub 同时损毁的极端场景。

**daemon 安全边界与策略防篡改**：

- **废除 daemon 免密 `secret.get` RPC**：daemon 仅提供引用级元数据发现与 `use.*` / `workspace.*` 代执行，不再向任何本机或远端 RPC 连接暴露免密读取明文的 `secret.get`。
- **人工查看明文强交互核验**：`sm get <name>` 仅在真实物理 TTY 下允许人工执行，并强制要求 **Hub 根密码单次交互核验**（不落盘、不缓存、不接受普通 argv / 环境变量明文）；在线时由 Hub 执行防爆破限流与锁定，防止同用户恶意脚本或后台进程静默批量拖库。
- **本机程序信任边界**。解锁后，本地 CLI 和 MCP 可按名称向任意本机程序注入凭据，包括 Python 与 Shell。旧版策略中的 run 名单不再生效，无需重签。执行前仍校验策略签名，远端节点不能转发 `use.run`。仅向可信调用方开放本地执行能力。
- 本地 `run` 支持环境变量（`-w`）、标准输入（`--stdin-secret`，原样写入后关闭）和私有临时文件（`--with-file`，环境变量指向文件）。三者可组合，环境变量名不能重复。文件权限为 0600，命令返回、失败或超时后清理。凭据值不进入命令参数或审计日志。
- **输出保护**。`sm` 在本地替换标准输出、标准错误和执行错误中本次注入的完整原值。审计记录凭据名、程序名和执行状态。应用自行写文件、联网或变换凭据后输出的风险由本机使用者承担。

解锁后 daemon（或等价会话）在配置的 TTL 内保持可用；超时或 `lock` 后需重新解锁。  
**没有合法分片/口令/灾难恢复密钥，无法从密文 vault 得到明文。**

### 5.3 人用日常

```text
sm init [--password-stdin]
sm unlock [--password-stdin]
sm secret set ssh/prod -k password -d "生产业务机登录口令" [--ttl 24h] [--local]  # 交互或 stdin，支持 TTL 与纯本机隔离
sm set ssh/jumper-key -k private-key                                           # 顶层快捷命令，与 sm secret set 等价
sm secret ls                                                                   # 亦支持 sm list / sm ls
sm secret describe ssh/prod                                                    # 仅元数据与备注，无明文（顶层亦可 sm describe）
sm get ssh/prod                                                                # 仅真实物理 TTY + Hub 根密码单次交互核验
sm rm ssh/prod                                                                 # 交互确认（非 TTY 自动放行；可加 -y/--yes）
sm profile set ... -d "..." [--via office-linux]                               # 配置外部 SSH/Config profile（只含引用）
sm run -w api/github=GITHUB_TOKEN -t 1m -- gh api user                         # 本地按引用注入，输出脱敏
sm ssh prod-jumper -t 2m -- uptime                                             # 访问外部服务器 Profile（或受控机名无感跨机执行）
sm ssh gpu-box -- nvidia-smi                                                   # 按受控机器名无感跨机执行命令
sm transfer put -p prod-jumper ./app.tgz /opt/app/app.tgz                      # scp 风格：外部服务器 put <LOCAL> <REMOTE>
sm transfer get -p prod-jumper /var/log/app.log ./app.log                      # scp 风格：外部服务器 get <REMOTE> <LOCAL>
sm transfer put ./dist.tgz gpu-box:/opt/dist.tgz                               # 受控机器间流式传文件
sm transfer get gpu-box:/var/log/app.log ./app.log                             # 受控机器间流式拉取文件
sm http https://api.github.com/user -H "Authorization: Bearer {{secret:api/github}}"
sm machine init mac-work                                                       # 初始化多机集群本机身份
sm machine invite                                                              # 生成一次性配对码（免传文件入群）
sm machine join gpu-box --code <CODE> --hub                                    # 凭一次性配对码免传文件入群
sm machine export ./join.smpkg                                                 # 离线兜底：单文件加密导出集群入群包
sm machine join gpu-box ./join.smpkg --hub                                     # 离线兜底：凭 join.smpkg 入群
sm workspace add ~/work/repo-a -n repo-a -m workspace-dev                      # 显式授权代码工作区与沙箱档位
sm sync config auto on                                                         # 变更后默认后台异步自动同步（可设为 off）
sm sync config lan on                                                          # 局域网加密自动发现直连（默认开启，优先）
sm sync config hub --enable --url smhub://hub.example.com:8443 --token-secret hub/token
sm sync                                                                        # 立即触发条目级密文增量同步
sm hub run -l 0.0.0.0:8443 --data-dir /var/lib/sm-hub -k /etc/sm-hub/hub.token
sm migrate export ./backup.smpkg -k /secure/migration.key                      # 生成或读取独立迁移密钥
sm completions zsh                                                             # 生成 Shell Tab 补全脚本
sm skill status / sm skill install / sm skill uninstall                        # 管理单二进制内嵌的 Agent Skill（免 daemon/解锁）
sm lock
```

### 5.4 Agent 用日常（最终效果 · 必备能力总表）

Agent **不能**调用等价于 `secret.get` 的接口，**不能**修改 vault（set/delete/profile.set）、**不能** unlock、**不能** migrate export/import/convert、**不能**管理受控机器准入（`machine.init/join/rm`）、**不能**注册或放宽工作区（`workspace.add/rm`）、**不能**变更同步配置（`sync.json`）或管理 `hub` 服务；但可调用 `sync.run` / `sync.status` 在人类已配置的通道上按需拉齐/推送密文状态。

Agent **必须能**完成下列能力（RPC 为内核；MCP 仅为同名语义适配，**不得**另搞一套权限）：

| # | 能力 | 方法（逻辑名） | 最终效果 |
|---|------|----------------|----------|
| A1 | 发现凭据与配置 | `secret.list` / `secret.describe`、`profile.list` / `profile.get` | 仅名、kind、标签、**可选非敏感备注 `description`**、SSH 连接参数（含可选 `via_machine`）、config JSON；**无明文**；config 中 `$secret` **不展开**；备注输出受脱敏保护 |
| A2 | 会话可知 | `session.status`（有限） | 知是否 unlocked / TTL 量级；**不能**用口令 unlock |
| A3 | 远端命令 | `use.ssh` | 指定 profile（或受控 ad-hoc）+ `command[]`/`script`；含 **jumps** 与可选 **`via` 借道受控机**；返回 exit + **脱敏** stdout/stderr |
| A4 | **文件传输** | `use.transfer`（见 §5.5a） | 同一 SSH 认证上下文下 **put/get**（支持可选 `via` 借道）；路径级；**文件正文不进** RPC 响应/模型上下文 |
| A5 | HTTP 调 API | `use.http` | `{{secret:name}}` **仅目标执行端 daemon 展开**；支持可选 `via` 借道；host 策略；响应可截断并脱敏 |
| A6 | 本机代执行 | `use.run` | 本地程序按名称获取注入值，输出脱敏 |
| A7 | 可靠失败 | 统一错误码 | `permission_denied` / `policy_denied` / `locked` / `not_found` / `exec_failed` / `invalid_params` / `peer_unreachable` 等可区分，便于模型重试或换策略 |
| A8 | 最小回传 | 所有 `use.*` 与 `workspace.*` | **禁止** password、PEM、Authorization 全量、临时 key 路径、`use.transfer` 文件**正文**、以及敏感黑名单文件内容 |
| A9 | **发现受控机器** | `machine.list`（见 §5.10） | 列出集群中受控机器元数据（`machine_id`、`name`、`platform`、`description`、可用互联模式）；**无 `cluster_key` 与任何明文秘钥** |
| A10 | **跨机代码工作区沙箱** | `workspace.list` / `ls` / `search` / `read` / `edit` / `write` / `exec`（见 §5.5b） | 仅针对人显式授权的受控机器代码工作区，提供受限 UTF-8 片段读写、搜索与三级 OS 沙箱 Shell 执行；强制敏感路径硬黑名单、字节/行数上限与全量脱敏 |
| A11 | **按需安全密文同步** | `sync.run` / `sync.status`（MCP `sync_now` / `sync_status`，见 §5.10） | 在人类已配置好的同步后端上按需拉齐/推送 `SMSYNC1\0` AEAD 密文状态或查看同步状态；仅返回无敏感计数的合并摘要与后端元数据，严禁修改 `sync.json` 或暴露任何凭据明文 |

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

Profile 与 secret **分离**，并支持**可选非敏感备注（`description`）**与**借道路由（`via_machine`）**：

- Secret（`EntryMeta`）：
  - 密文 payload 只存密码、私钥、token 等敏感材料。
  - 明文索引元数据支持可选非敏感备注 **`description`**（人写入，Agent 可经 `secret.list` / `secret.describe` 读取），并维护多机同步所需的 `revision` 与 `updated_by` 字段；同时支持条目级 **`--ttl`** 过期时间（到期后拒绝消费/自动清理）与 **`--local`** 纯本机隔离作用域（标记为 `local` 的条目绝不进入 `SyncBundle` 跨机同步）。人仅更新 secret 值且未显式覆盖备注时，保留原有 `description`。
- Profile：
  - **SSH**（`SshProfile`）：`user/host/port`、`jumps[]`、`auth.secret` 引用、可选 **`description`**、可选默认借道受控机 **`via_machine`**，**永不存明文密码/私钥**。
  - **Config**（`ConfigProfile`，通用配置包）：任意 JSON `data`（如模型 `base_url`/`model`）、可选 **`description`**，敏感字段仅允许 `{"$secret":"<name>"}` 引用节点；`profile.get` **永不展开**，供 agent 直接读取非敏感配置。
- **备注安全约束**：严禁在 `description` 中存放任何明文密码/Token/私钥；所有向 Agent 返回 `description` 的路径（`secret.list`/`describe`、`profile.list`/`get`、`machine.list`、`workspace.list`）均受已知 secret 脱敏保护。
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

- 把远端文件内容作为字符串返回给 agent（应用 get 到**本机路径**，再由人或其他本机工具处理；若 agent 需要「读日志文本」，应 `use.ssh` 跑 `tail` 等**受输出截断与脱敏**的 command，或对已授权代码工作区使用 §5.5b 的 `workspace.read`——**不得**经 `use.transfer` 把大文件或制品塞进 tool result）。
- 未授权的跨用户读 `/etc/shadow` 等（依赖远端权限 + 本机路径策略，不额外宣称加固 OS）。

**借道中转要求**：当 `use.transfer` 指定 `via` 或使用带 `via_machine` 的 Profile 经另一台受控机借道访问外部目标时，中间受控机仅在独占私有临时目录（`0700`）中转文件流并在结束时无条件清理，响应仍仅返回路径级摘要，**文件正文绝不经 RPC/MCP 暴露给模型**（见 §5.10 与 `FEATURE-MULTI-MACHINE.md`）。

**审计**：记录 principal、profile、direction、target host、可选 `via_machine`、local/remote **路径字符串**（可对极端敏感文件名做策略脱敏）、bytes、result；**无**正文、无 secret。

### 5.5b 跨机代码工作区沙箱 `workspace.*`（受控机器专属）

**动机与定位**：用户在多台受控机器（如个人电脑、Linux 研发机、GPU 节点）上协作开发时，Agent 需要直接阅读、检索、修改代码并运行构建/测试；而 `use.transfer` 面向大文件/制品传输且不回传正文。因此引入一等能力 `workspace.*`，仅作用于**受控机器上由人显式 `sm workspace add` 授权的工作区目录**，在严格安全边界内提供受限 UTF-8 源码片段读写与沙箱命令执行。

**与 `use.transfer` 的严格区分**：

| 维度 | `use.transfer` | `workspace.*` |
|------|----------------|---------------|
| 目标范围 | 外部服务器与任意 SSH profile | **仅限受控机器上人显式授权的工作区目录** |
| 数据形态 | 大文件、压缩归档、二进制制品 | 受限 UTF-8 源码/文本片段与受控命令输出 |
| 内容是否进模型 | **严禁**（纯路径级落盘，仅回传 bytes/sha256） | 受限 UTF-8 片段（上限截断 + 二进制拒绝 + 全量脱敏） |
| 敏感文件防护 | 路径前缀/大小策略 | **所有档位强制执行敏感路径硬黑名单 + 防软链接逃逸** |

**方法集合**：

| 方法 | 作用 | 核心限制 |
|------|------|----------|
| `workspace.list` | 列出本机或指定 `machine` 的已授权工作区 | 返回 `name`、`mode`、`description` 等非敏感元数据（仅人可 `add/rm`） |
| `workspace.ls` | 列出工作区内目录项 | 不跟随指向工作区外的软链接递归；标记/过滤敏感路径 |
| `workspace.search` | 在工作区内检索代码文本 | 优先 `rg`、无 `rg` 自动降级纯 Rust 搜索；跳过敏感黑名单与二进制文件；结果经 `redact` 脱敏 |
| `workspace.read` | 按行范围读取 UTF-8 代码片段 | 默认上限 256 KiB / 400 行（硬上限 1 MiB）；含 NUL 字节二进制文件直接拒绝并提示改用 `use.transfer`；返回脱敏内容、`truncated`、`sha256` |
| `workspace.edit` | 精确 `old_text` → `new_text` 原子替换 | `readonly` 拒绝；唯一匹配防误改（可设 `replace_all`）；同目录临时文件原子替换并保留权限；不回传全文 |
| `workspace.write` | 创建或覆盖 UTF-8 文件 | `readonly` 拒绝；支持 `create_dirs` / `overwrite`；逐级防软链接逃逸；原子写入 |
| `workspace.exec` | 在工作区内执行受控命令 `command[]` 或 `script` | 受三级沙箱档位、高危命令静态拦截、危险环境变量过滤、OS 内核写隔离、独占临时目录、超时强杀与输出脱敏保护 |

**敏感路径硬黑名单（所有档位强制生效，防软链接逃逸）**：

- 所有路径访问前先 `canonicalize` 并断言位于规范化工作区根内（尚未创建的新路径校验最近已存在祖先及沿途无越界软链接，禁止 `..` 与 NUL）。
- **目录禁区**：`$SM_HOME`、`~/.sm`、`~/.ssh`、`~/.aws`、`~/.kube`、`~/.gnupg`、`~/.config/gcloud`、`~/.docker`；以及工作区内部的 **`.git/hooks` 禁写** 与 **`.git/config` 禁写**（防止通过篡改 git hook 或 remote 配置实现宿主沙箱逃逸）。
- **文件名禁区（不区分大小写）**：`.env`、`.env.*`（**仅豁免** `.env.example`、`.env.sample`、`.env.template`）、`*.pem`、`*.key`、`*.p12`、`*.pfx`、`*.kdbx`、`*.smpkg`、以及私钥文件 `id_rsa*` / `id_ed25519*` / `id_ecdsa*` / `id_dsa*`（豁免 `.pub` 公钥文件）。

**三级沙箱档位（由人通过 `sm workspace add -m/--mode` 指定）**：

| 档位 | 文件写入 | `workspace.exec` 策略 | OS 内核级隔离 |
|------|----------|----------------------|---------------|
| `readonly` | 禁止 `edit`/`write` | 拒绝任意多行 `script`；仅放行只读命令白名单（如 `ls`/`pwd`/`stat`/`wc`/`head`/`tail`/`cat`/`rg`/`grep`/`find`(禁 `-exec`/`-delete`)/`git`(仅只读子命令)）并校验参数不触碰敏感黑名单 | macOS `sandbox-exec` 禁止一切文件写（除独占临时目录/伪设备）并封锁敏感目录读取；Linux `bwrap` 以 `--ro-bind` 挂载工作区并 `--tmpfs` 遮蔽敏感目录 |
| `workspace-dev`（**默认**） | 仅允许在工作区内读写（排除敏感黑名单与 `.git/hooks`、`.git/config`） | 允许常规开发/构建/测试命令；静态拦截提权与系统破坏（`sudo`/`su`/`doas`/`pkexec`/`chown`/`chroot`/`mount`/`dd`/`shutdown`/`launchctl`/`systemctl`/`crontab` 等）、破坏性 Git（`git push -f`/`--force`/`--force-with-lease`、`git reset --hard`、`git clean -f`）、递归调 `sm get`/`migrate`/`lock`/`unlock`；过滤 `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` 及 Cargo 构建劫持环境变量（`CARGO_BUILD_RUSTC_WRAPPER` 等） | macOS `sandbox-exec` / Linux `bwrap` 仅允许写规范化工作区、独占临时目录与位于 `$SM_HOME` 之外且经防软链接校验的**隔离持久化构建缓存**（`XDG_CACHE_HOME`/`NPM_CONFIG_CACHE`/`PIP_CACHE_DIR`/`UV_CACHE_DIR`/`GOCACHE`/`PYTHONPYCACHEPREFIX`），对 `CARGO_HOME` 仅定向放行缓存写入且内核拒绝写入 `$CARGO_HOME/bin`、`config*`、`credentials*`、`.git/hooks` 与 `.git/config`，并封锁读 `$SM_HOME`/`~/.ssh` 等敏感目录 |
| `full` | 允许工作区内读写（**仍强制保留**敏感路径硬黑名单） | 放开工作区外写入限制与常规命令拦截，仍过滤 `secret.get` 与执行输出脱敏 | 不启用写隔离，由人显式承担本机权限内脚本副作用 |

**脱敏与降级纪律**：

- 受控机处于 unlocked 状态时，所有 `workspace.read` / `search` / `exec` 输出均执行全量已知 secret `redact` 脱敏。
- macOS 默认强制要求 `sandbox-exec` 可用；Linux 下若未安装 `bwrap`，默认拒绝降级（`policy_denied`），仅当人在策略中显式关闭强制 OS 沙箱时方可回退至应用层策略并在响应 `sandbox_backend` 中诚实标注 `policy-only`。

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
| 工具集合（最小与多机扩展） | 基础：`secret_list`、`secret_describe`、`profile_list`、`profile_get`、`use_run`、`use_ssh`、`use_http`、**`use_transfer`**；多机与工作区扩展：**`machine_list`**、**`workspace_list`**、**`workspace_ls`**、**`workspace_search`**、**`workspace_read`**、**`workspace_edit`**、**`workspace_write`**、**`workspace_exec`**、**`sync_now`**、**`sync_status`**；`use_ssh` / `use_transfer` / `use_http` 支持可选 `via` 参数 |
| 禁止工具 | **无** `secret_get`；无 unlock/migrate/profile_set、无 `machine_init/join/rm`、无 `workspace_add/rm`、无 `sync_config` 修改与 `hub` 管理对 agent |
| 描述文案 | 每个 use 工具说明「传 ref/profile/路径，不要索取明文」；`use_transfer` 说明「路径 not 内容」；`workspace_*` 说明「仅限已授权代码工作区 UTF-8 片段，敏感路径硬禁止」 |
| 输出上限 | stdout/http body/`workspace.read` **可截断**；须在结果中标明截断，避免模型以为完整 |
| 并发与超时 | 每个 use / `workspace.exec` 有 timeout；并行调用不得交叉泄漏临时 key 文件或中转临时目录 |
| 未解锁 | 需要解密的调用一律返回 `locked`，不得降级为「空输出成功」 |
| 内嵌 Skill 分发 | 二进制编译期内嵌 `skills/sm/SKILL.md`，提供离线 `sm skill install\|status\|uninstall`（自动检测 `~/.agents`、`~/.claude`、`~/.codex`、`~/.gemini/config`，幂等原子写、保护符号链接）；`scripts/install-local.sh` 默认同步（`SM_INSTALL_SKILLS=0` 可跳过） |

### 5.10 多机互通、密文增量同步与外部借道触达

本节定义单用户跨多台个人/自控机器（如办公 Mac、Linux 研发机、专网跳板机）的协同模型；完整协议、加密信封与冲突处理规范见 [`FEATURE-MULTI-MACHINE.md`](./FEATURE-MULTI-MACHINE.md)。

#### 两层机器模型

1. **受控机器（Managed Machine / 自己的机器）**：
   - 安装 `sm`，由人显式执行 `sm machine init <NAME>`（初始化集群）或单包一键入群 `sm machine export <PACKAGE>` + `sm machine join <NAME> <PACKAGE>`（或传 `--cluster-key-file` 使用独立集群密钥文件）完成准入。
   - **单包一键入群**：`sm machine export <dest>` 将 vault 快照与一次性集群引导配置 `vault/.cluster_join.json`（含 `cluster_key` 及可移植同步模板，剔除本机 Git 路径与点对点 peer 过滤）打包入 package v2 `.smpkg`；目标机运行 `sm machine join <name> <pkg> [--hub]` 在私有 staging 中解析并立即擦除 `.cluster_join.json`，原子生成本机专属 `machine.json`、`sync.json` 与新节点名册，导入后仍需本地独立 `sm unlock`。
   - 所有受控机器共享同一份 vault 主密钥加密体系，但**每台机器必须在本地由人独立 `sm unlock`**；主口令、恢复密钥与 daemon 解锁会话**绝不跨网络同步或集中托管**。
   - **本机专属状态**（不纳入跨机共享覆盖）：`$SM_HOME/machine.json`（本机身份与 `cluster_key`，0600）、`$SM_HOME/workspaces.json`（本机授权工作区列表与沙箱档位）、`$SM_HOME/sync.json`（本机同步与互联通道配置，含 `auto_sync_on_change`，凭据仅存 secret ref）、`$SM_HOME/runtime/`。
   - **集群共享状态**（纳入条目级密文增量同步）：`vault/manifest.json`（含主密钥同源指纹 `lineage_id`）、`vault/entries/<id>.bin`、`vault/profiles/*.json`、`vault/machines/<machine_id>.json`（集群节点名册）、`vault/tombstones.json`（软删除墓碑）。
2. **外部普通目标（External Target）**：
   - 未安装 `sm` 的远端服务器或服务（如客户测试机、生产服务器、内网中间件、外部 HTTP API）。
   - 继续以共享 `SSH profile` / `Config profile` / `use.http` 表示，随 vault 同步到所有受控机器。

#### 借道中转与跨机直达契约

- **外部普通服务器借道（`via_machine`）**：当当前受控机无法直接访问某外部目标（如目标仅对内网或特定办公受控机开放）时，可通过 `SshProfile.via_machine` 配置默认借道受控机，或在调用 `use.ssh` / `use.transfer` / `use.http` 时显式传入 `via: "<machine>"` 覆盖（未指定时默认本机直连）。发起机 daemon 将请求经 LAN 直连或 `sm hub` 加密通道透明路由至指定受控机；对端受控机校验自身 unlocked 状态与策略后，使用其本地同步的同源 vault 解析 secret/profile 并向外部目标发起真实操作，仅返回脱敏结果或路径级传输摘要。跨机借道强制防环（单跳 `max_hops = 1`），且严禁借道未登记在集群名册中的任意主机。
- **按受控机器名无感跨机执行与流式传文件（仅人类）**：
  - `sm ssh <machine> [--cwd <dir>] -- <cmd...>`（及 `sm machine exec <machine> -- <cmd...>`）：当未传 `--host`/`-p`/`--via` 且目标名不匹配外部 `SshProfile` 而匹配已登记受控机时（或显式传 `--machine`），免配置 SSH 端点与私钥，直接经 **LAN 加密直连（优先）或 `sm hub` 反向隧道（兜底）** 在对端以严格 argv 边界执行命令并返回脱敏输出（`peer.exec`，严禁 Agent/MCP 调用）。
  - `sm transfer put [-r] <local> <machine>:<path>` / `sm transfer get [-r] <machine>:<path> <local>`（亦支持 `-M/--machine`）：在两台受控机器之间通过端到端加密通道以 **4 MiB 分块连续流式** 传输单文件或目录树（安全 `.tar.gz`，拒绝路径穿越/软硬链接/设备节点，无旧 16 MiB 限制，受签名策略 `Policy.transfer.max_bytes_human` 默认 1 GiB 保护），并强制封锁 `$SM_HOME`/`~/.sm`/`~/.ssh`/`~/.aws`/`~/.kube`/`~/.gnupg`/`~/.config/gcloud`/`~/.docker`/keystore 等敏感禁区；响应仅含元数据摘要，零正文进 RPC（`peer.transfer`，严禁 Agent/MCP 调用）。
- **离线应急与灾备 / 策略管理**：
  - `sm offline-unlock --ttl <dur>`：离线应急状态下经真实物理 TTY 临时内存解锁 daemon；`sm disaster-recover --backup <path> --name <name>`：在新机凭根密码 + RecoveryKey 重建 vault；`sm hub init` / `sm hub rebuild`：初始化或在新 Hub 上重建 `S_hub`；`sm policy list|allow-host|deny-host`：查看或经 TTY 根密码重签 `vault/policy.sig`。
- **人用工作区操作命令**：除 `add/show/list(ls)/rm` 外，CLI 同步提供 `sm workspace files|read|write|edit|search|exec`（均支持 `-M/--machine <machine>` 与 `--json`，`write` 正文走 stdin），与 MCP `workspace_*` 共享同一套沙箱与脱敏逻辑。

#### 唯一多机互联路线：LAN 加密自动发现直连 + `sm hub`

已移除受控机器之间的 `git`、`s3` 与 `direct SSH`（`MachineSshEndpoint` / `sm peer-rpc`）同步与传输通道（面向外部普通业务服务器的 `SshProfile` / `use.ssh` / `use.transfer` 完整保留）。受控机器间统一收敛为两条正交协作、共享同一 `SME2EE1\0` / `SMSYNC1\0` 端到端加密模型的互联路径：

1. **LAN 加密自动发现直连（优先，`lan_enabled = true` 默认开启）**：
   - 同一局域网 / 内网段内的受控机器通过集群密钥派生标识进行加密发现与直连握手，建立端到端 AEAD 加密 TCP 会话，承载低延迟密文同步、`workspace.*`、按机器名 `sm ssh` / 流式 `sm transfer` 以及外部服务器 `via_machine` 借道转发，不依赖公网中转与系统 OpenSSH。
2. **`sm hub` 零信任中控（异地穿透与离线盲存兜底）**：
   - **盲存储数据同步平面**：基于 `revision` + 时间戳/ID 确定性 LWW 与 `tombstones.json` 软删除墓碑（删除后同名重建 `revision` 必须严格高于历史墓碑防复活）进行条目级密文增量合并，直接搬运 `entries/<id>.bin` 原始密文（`--local` 条目与过期 `--ttl` 条目除外），**全程无需解密 secret 明文**（vault 处于 locked 状态亦可同步密文）。
   - **主密钥同源指纹防异源混库**：`Manifest.lineage_id` 与 `SyncBundle.{vault_lineage_id, recovery_lineage_id}` 校验确保仅同源主密钥体系的 vault 可合并同步；不同 `sm init` 产生的异源 vault 即使复用同一 `cluster_key` 也会被 `vault lineage mismatch` 安全拦截（同源改口令保持兼容，locked 态通过 `recovery_lineage_id` 同样有效防护）。
   - **退役机器僵尸包免疫与远端物理 GC**：被 `sm machine rm` 写入墓碑退役的机器所发来的滞留包在合并时被安全忽略（`ignored_retired_source`）；`sm hub` 盲存储在同步时自动清理退役机器的远端密文包并通过 `pruned_bundles` 回报。
   - **变更后后台异步自动同步与 Agent 按需同步**：`SyncConfig.auto_sync_on_change` 默认为 `true`（可由人通过 `sm sync config auto on|off` 切换）；daemon 在共享 secret/profile/machine 变更落盘后通过单飞防抖（~150ms 合并连续批量写入）后台异步触发已启用的同步通道，不阻塞前台 RPC；同时允许 `Principal::Agent` 调用 `sync.run`（MCP `sync_now`）与 `sync.status`（MCP `sync_status`）按需拉齐/推送密文状态（不可修改 `sync.json`）。
   - **反向长连接实时转发**：受控机主动向 `sm hub` 建立出站长连接实现 NAT 穿透；协议版本 **`HUB_PROTOCOL_VERSION = 2`** 实施客户端与服务端双随机数 HMAC-SHA256 **双向挑战-响应认证**，握手后经 HKDF-SHA256 派生双向会话密钥对全连接做 **`XChaCha20-Poly1305` AEAD 传输层会话加密**；业务请求与响应在此之上继续保持基于 `cluster_key` 的 `SME2EE1\0` 端到端加密转发，`sm hub` 无法解密内容或伪造集群指令。
   - **同步包封装**：使用魔数 `SMSYNC1\0`、`cluster_key` + HKDF-SHA256 + XChaCha20-Poly1305 封装认证加密。

#### 新机入群：一次性配对码优先，`join.smpkg` 离线兜底

- **一次性配对码免传文件入群（首选）**：现有节点执行 `sm machine invite` 生成短时效一次性配对码（绑定单次使用与过期销毁），新机直接执行 `sm machine join <name> --code <CODE> [--hub]` 经 LAN 或 `sm hub` 完成密钥协商与初始同步，无需手动拷贝 `.smpkg` 文件。
- **离线加密包兜底（`join.smpkg`）**：无网络互通或需离线分发时，保留 `sm machine export <dest>` + `sm machine join <name> <pkg> [--hub]`；在私有 staging 中校验并立即擦除一次性 `vault/.cluster_join.json`，原子生成本机专属 `machine.json`、`sync.json` 与新节点名册。

---

## 6. 架构最终形态

```text
                 ┌──────────────┐     ┌──────────────────┐
                 │  sm CLI      │     │  MCP / 其他 Agent │
                 │  principal=  │     │  principal=agent │
                 │  human       │     └────────┬─────────┘
                 └──────┬───────┘              │
                        │     本地 RPC         │
                        └──────────┬───────────┘
                                   ▼
                     ┌──────────────────────────┐
                     │  本地 sm daemon (本机 A)  │
                     │  会话 / 策略 / 脱敏 / 审计│
                     │  use.* / workspace.*     │
                     └─────┬──────────┬─────────┘
                           │          │
             ┌─────────────▼──┐    ┌──▼─────────────────────────────┐
             │ ~/.sm (本机 A)  │    │ LAN 加密直连（优先）             │
             │ vault/ + 本机态 │    │ sm hub 穿透与盲存（兜底）        │
             └────────────────┘    └──────────────┬─────────────────┘
                                                  ▼
                                   ┌──────────────────────────────┐
                                   │ 对端受控 sm daemon (机器 B)   │
                                   │ 独立 unlock / 沙箱 / 策略     │
                                   └──────┬───────────────┬───────┘
                                          ▼               ▼
                                 ┌──────────────┐  ┌─────────────┐
                                 │ 授权代码工作区 │  │ 外部普通目标 │
                                 │ workspace.*  │  │ via_machine │
                                 └──────────────┘  └─────────────┘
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
10. **零信任同步与转发**：`sm hub` 盲存储与实时中继永不持有 vault 主密钥与 `cluster_key`；密文同步全程不解密条目（`--local` 条目永不出本机）；LAN 直连与 `hub` 转发载荷全程端到端 AEAD 加密并绑定路由 AAD。
11. **独立解锁与权限不提权**：每台受控机必须独立由人解锁，解锁会话绝不跨机共享；跨机 RPC 转发必须透传并强制校验调用方 `principal`，禁止 Agent 跨机提权或触发对端明文读取。
12. **工作区纵深沙箱**：仅限人显式授权目录；强制路径规范化防软链接逃逸、敏感路径硬黑名单、高危命令静态拦截、OS 内核级写隔离（macOS Seatbelt / Linux Bubblewrap）及输出全量脱敏，且严格不替代 `use.transfer`。
13. **三层分片与防篡改策略**：日常解锁依赖 `S_hub` + `K_keychain` 双分片（离线由 `emergency_slot` / `disaster_slot` 容灾）；废除 daemon 免密 `secret.get` RPC，人工查看明文强制物理 TTY + Hub 根密码单次交互核验（在线限流防爆破）；`sm run` 对本机程序免逐项授权，`policy.json` 受 `policy.sig` HMAC 签名防篡改。

### 明确残差风险（可接受，但需在文档/注释中诚实）

- 用户或策略允许的 `run` 命令若主动外传 env，无法数学消灭。  
- 本机已解锁 + 高权限恶意软件可读内存。  
- 用户 `get` 后自行泄露。  
- 与当前用户相同 OS 权限的进程可复制原始密文 vault；迁移密钥不是本机 DLP 或防拷贝机制。
- 将工作区显式设为 `full` 档位或在无 `bwrap` 的 Linux 上显式关闭强制 OS 沙箱时，用户授权执行的开发脚本在同 OS 用户权限内产生的副作用由操作者承担。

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
- [ ] 本机 CLI 和 MCP 无需为每个程序授权。凭据库锁定、条目过期或策略签名无效时仍拒绝注入。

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

### 8.8 多机同步、工作区沙箱与借道触达

- [ ] **元数据备注**：`secret` 与 `profile`（SSH/Config）均支持可选 `description`；`secret.list/describe`、`profile.list/get` 返回备注且对已知秘钥执行脱敏保护；仅更新 secret 值时未覆盖则保留原 `description`。
- [ ] **受控机器准入与本地隔离**：`sm machine init` / `export` + `join` 生成 `0600` 的本机 `$SM_HOME/machine.json`；单包入群自动消费并擦除 staging 内的 `vault/.cluster_join.json` 且不覆盖他机独立身份；集群名册 `vault/machines/*.json` 跨机同步，但不覆盖他机 `machine.json`、`workspaces.json` 与 `sync.json`；每台受控机均需本地独立 `sm unlock`，未解锁时跨机需解密操作返回 `locked`。
- [ ] **三层分片容灾与防拖库**：`S_hub` + `K_keychain` 在线双分片、`emergency_slot` 离线应急胶囊与 256-bit `disaster_slot` 灾难恢复槽各自验证闭环；daemon 不再提供免密 `secret.get` RPC；人工 `sm get` 必须真实物理 TTY + Hub 根密码单次交互核验（在线触发防爆破限流）；`sm run` 对本机程序免逐项授权，`policy.json` 受 `policy.sig` HMAC 签名保护且篡改即拒。
- [ ] **TTL、本机隔离、配对码与无感跨机调用**：条目级 `--ttl` 过期自动失效、`--local` 条目严格不进入 `SyncBundle`；`sm machine invite` / `sm machine join --code` 一次性配对码免传文件入群闭环（保留 `join.smpkg` 离线兜底）；支持按机器名 `sm ssh <machine> -- <cmd>` 无感跨机执行与 `sm transfer put/get <machine>:<path>` 流式加密传文件。
- [ ] **人机分权不漂移**：Agent 可调用 `machine.list`、`workspace.*`、带 `via` 的 `use.*` 以及按需密文同步 `sync.run` / `sync.status`（MCP `sync_now` / `sync_status`）；Agent 调用 `machine.init/join/rm`、`workspace.add/rm`、`sync` 配置变更或 `hub` 管理恒返回 `permission_denied`；跨机转发保持 `principal=agent`，对端仍拒绝 human-only 操作。
- [ ] **条目级密文增量同步、同源防护、僵尸包 GC 与自动同步**：双受控机双向同步（secrets/profiles/machines/tombstones）确定性收敛且保持 `name` 唯一；同步全程不解密 `entries/<id>.bin`（locked 态可执行密文同步）；软删除经 `tombstones.json` 传播不复活，删除后同名重建 `revision` 严格递增并胜过旧墓碑；异源主密钥 vault 同步被 `vault lineage mismatch` 拦截不混库；退役机器历史包被 `ignored_retired_source` 免疫且 `sm hub` 自动物理 GC 并通过 `pruned_bundles` 回报；`auto_sync_on_change` 默认开启并在写操作落盘后后台单飞防抖异步同步；`SMSYNC1\0` 信封错钥、篡改、截断全部拒绝。
- [ ] **唯一双轨多机互联通道**：LAN 加密自动发现直连（优先，局域网零中转低延迟）与 `sm hub`（内置 v2 双向挑战-响应认证 + 全连接 `XChaCha20-Poly1305` AEAD 传输层会话加密 + 盲存储 + `SME2EE1\0` 反向长连接转发，`hub` 侧不可解密载荷且防伪造/重放/篡改）均完成对应集成验收；受控机间不再保留 `git` / `s3` / `direct SSH`（`sm peer-rpc`）同步通道。
- [ ] **迁移包兼容**：包含 `vault/tombstones.json` 与 `vault/machines/*.json` 的 vault 执行 package v2 `export` / `import` 保持兼容通过，且不把源机 `machine.json` / `workspaces.json` / `sync.json` 冒充为目标机本地配置。
- [ ] **工作区文件原语与硬黑名单**：仅人可 `sm workspace add/rm`，拒绝将 `$SM_HOME` / `~/.ssh` 等敏感目录注册为工作区；`workspace.ls/search/read/edit/write` 正常执行并全量 `redact` 已知秘钥；访问 `.env`（豁免 `.env.example`/`.env.sample`/`.env.template`）、`*.pem`、`*.key`、`id_rsa`、`$SM_HOME`、工作区外路径、指向外部的软链接以及写 `.git/hooks` / `.git/config` 全部返回 `policy_denied`；读取含 NUL 二进制文件拒绝并引导 `use.transfer`；超字节/行数上限正确截断并标明 `truncated`。
- [ ] **三级沙箱与 OS 内核写隔离**：`readonly` 拒绝 `edit`/`write`、拒绝任意多行 `script` 且仅放行只读命令白名单；`workspace-dev` 静态拦截高危提权、破坏性 Git、递归 `sm get` 与 Cargo 构建劫持环境变量，过滤 `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`，在 macOS 真实 `sandbox-exec`（及 Linux `bwrap`）内核层阻止写入工作区外目录、篡改 `.git/hooks` 与 `$CARGO_HOME/bin|config*|credentials*`、以及读取 `$SM_HOME` / `~/.ssh`，同时提供位于 `$SM_HOME` 之外的隔离持久化构建缓存（含防软链接回退）；独占临时目录执行后彻底清理。
- [ ] **外部借道触达（`via_machine`）**：`use.ssh`、`use.transfer`、`use.http` 均支持 Profile 默认 `via_machine` 与请求级 `via` 参数路由至受控机代为触达外部目标；`use.transfer` 借道中转临时目录无论成功失败一律清理且响应无文件正文；防环机制（`max_hops = 1`）阻断循环或隐式多跳借道；双侧审计完整且无明文泄漏。
- [ ] **MCP 契约一致**：MCP 暴露 `machine_list`、`workspace_*`、`sync_now`、`sync_status` 工具及带 `via` 的 `use_*` 工具，权限、脱敏与截断语义与 daemon RPC 内核完全一致。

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
| **MM0–MM2** | **多机规格冻结 + 密文同步引擎 + 工作区四层沙箱** | 见 `FEATURE-MULTI-MACHINE.md`、`MILESTONES-MULTI-MACHINE.md` |
| **MM3–MM5** | **本地 RPC/MCP + Direct SSH 借道 + Git/S3/Hub 通道** | 完整 `workspace.*`、`via_machine` 与三种同步/互联通道 |
| **MM6** | **多机全链路验收（§8.8）与文档交付** | 不破坏 §8.1–§8.7 回归 |
| 增强 | 临时 ssh-agent、连接复用、更严路径策略 | 不挡主路径最小可用 |
| 后置 | 生物识别、**交互 TTY**、通用端口转发、系统服务产品化 | 不挡三平台与多机主路径 |

**最终效果**以第 4、5、7、8 节为准（含 **§5.5a、§5.5b、§5.9、§5.10、§8.7、§8.8**）。仅完成 remote command 而未完成 transfer 时，**不得**宣称「Agent 文件类运维已支持」；仅完成单机工作区而未完成 §8.8 多机验收时，**不得**宣称「多机同步与跨机工作区沙箱已闭环」。

---

## 10. 给实现者与 Review Agent 的使用方式

1. **实现前**：以本文第 4、5、7、8 节为范围；平台与迁移实现同时对照 `IMPLEMENTATION-PLATFORM-MIGRATION.md`；多机同步、工作区沙箱与借道触达同时对照 `FEATURE-MULTI-MACHINE.md` 与 `MILESTONES-MULTI-MACHINE.md`。
2. **实现中**：SSH/跳板/注入对照 §5.5；传输对照 §5.5a；工作区沙箱对照 §5.5b；MCP 对照 §5.9；多机同步与借道对照 §5.10；迁移对照 §5.7/§8.2。
3. **Code Review**：逐项勾第 8 节（含 **§8.7、§8.8**）；向 RPC 返回 secret / `use.transfer` 正文、工作区绕过敏感路径硬黑名单、同步通道暴露明文、跨机转发允许 Agent 提权、或迁移失败后留下已初始化 vault，均视为 **阻断缺陷**。
4. **改需求**：先改本文修订记录，再改代码；避免文档与行为漂移。

---

## 11. 术语

| 术语 | 含义 |
|------|------|
| secret / 条目 | vault 中一条敏感材料（密码、私钥、token 等） |
| ref / name | 逻辑名，如 `ssh/prod`，跨边界传递用 |
| profile | 连接或调用模板 / 配置包；SSH 含 host/jumps/可选 `via_machine`；config 含任意 JSON + `$secret` 引用，均可附非敏感 `description`，永不存明文 secret |
| principal | `human` 或 `agent`，决定权限 |
| use | 在不返回明文的前提下消费 secret 完成动作 |
| transfer | 在 SSH 认证上下文中做路径级 put/get，正文不经 agent 通道 |
| broker | sm 作为代持与代执行方，而非「给模型看的密码本」 |
| 受控机器（Managed Machine） | 安装 `sm` 并经人 `machine init/join` 准入的自控主机，共享同源 vault 加密体系但本地独立解锁 |
| 外部目标（External Target） | 未安装 `sm` 的远端服务器或服务，通过共享 SSH/Config profile 与 `use.*` 触达 |
| `via_machine`（借道触达） | 将针对外部目标的 `use.ssh` / `use.transfer` / `use.http` 透明路由至指定受控机器代为发起 |
| 工作区（Workspace） | 受控机器上由人显式 `sm workspace add` 授权的代码目录，仅支持 `workspace.*` 受限读写与三级沙箱执行 |
| Tombstone（软删除墓碑） | 记录已删除 secret/profile/machine 版本号的墓碑元数据，防止多机异步同步时旧条目复活 |
| `SyncBundle` / Sync Envelope | 条目级密文同步载荷及 `SMSYNC1\0` 认证加密封装，使用 `cluster_key` 保护，全程不解 secret 明文 |
| `PeerTransport` | 受控机器间的实时 RPC 转发平面，仅支持 **LAN 加密直连（优先）** 与 **`sm hub` 出站长连接 E2EE 转发（兜底）** |
| `S_hub` / `K_keychain` | 三层分片容灾中的在线双分片：Hub 在线加密分片与本机系统钥匙串分片 |
| `emergency_slot` / `disaster_slot` | 离线应急解锁胶囊与 256-bit 离线灾难恢复槽 |
| `sm hub` | 内置轻量零信任中控，仅做盲存储与密文转发，不持有 vault 主密钥与 `cluster_key` |

---

## 12. 修订记录

| 日期 | 变更 |
|------|------|
| 2026-07-13 | 初版冻结：目标、权限、SSH/跳板、run/http、迁移、验收标准 |
| 2026-07-15 | 增加 **config profile**：通用非敏感配置包 + `{"$secret"}` 引用；agent 可读、永不展开 |
| 2026-07-27 | **Agent 主用户**：必备能力总表（§5.4）；**`use.transfer` put/get**（§5.5a）；MCP 契约（§5.9）；验收 §8.7；明确禁止经模型传文件正文；交互 TTY 仍非目标 |
| 2026-08-17 | 三平台与安全迁移：Linux/Windows 同语义目标；独立迁移密钥；package/vault 双版本；Windows Named Pipe 身份安全；v1 显式转换；P9/P10/P12–P14 |
| 2026-12-20 | **多机同步、跨机工作区沙箱与外部借道触达**：`secret`/`profile` 可选非敏感 `description`；两层机器模型（受控机器 vs 外部目标）与 `via_machine` 借道触达（§5.10）；明确区分 `use.transfer` 与授权代码工作区 `workspace.*` 及三级 OS 沙箱/敏感路径硬黑名单（§3、§5.5b）；三种同步与互联通道（`direct`/`store`/`hub` 零信任）；更新权限矩阵（§4）、MCP 契约（§5.9）与验收标准（§8.8）、分期 `MM0`–`MM6` |
| 2026-12-21 | **多机架构补强与无感自动同步总装**：允许 `Principal::Agent` 调用 `sync.run` / `sync.status`（MCP `sync_now` / `sync_status`）按需拉齐/推送密文（仍禁改 `sync.json`）；新增单包一键入群 `sm machine export-join` / `sm machine join`；新增变更后后台单飞防抖自动同步（`auto_sync_on_change`，默认开启）；新增主密钥同源指纹（`lineage_id`）防异源混库、`WorkspaceDev` 隔离持久化构建缓存与 Cargo 防逃逸、退役机器僵尸包免疫与 Git/S3/Hub 远端物理 GC（`pruned_bundles`）、以及 `sm hub` v2 双向挑战-响应认证与全连接 `XChaCha20-Poly1305` AEAD 传输加密 |
| 2026-12-24 | **CLI 语法全面对齐业界标准（不保留旧 CLI Flag 兼容，Vault/RPC/MCP schema 不变）**：统一 `kebab-case`（`private-key`）；移除 `--password`/`--new-password` 改用 `--password-stdin`/env/TTY；`--timeout-ms` 统一为 `-t/--timeout <DURATION>`（`ms|s|m|h`）；新增对称 `sm secret` 分组、`describe`、通用 `ls`/`remove`/`delete` 别名与删除交互确认（`-y/--yes`）；`sm http` 对齐 `curl`（位置 `<URL>`、`-X`/`-H`/`-d`/`--data-stdin`）；`sm transfer` 对齐 `scp`（`put <LOCAL> <REMOTE>` / `get <REMOTE> <LOCAL>`、`-r`）；统一 `sm machine` 位置主语与 `export`/`join`/`show`/`keygen`/`export-key`；`--migration-key-file` 统一为 `-k/--key-file`；新增 `sm completions <bash|zsh|fish|powershell>` |
| 2026-12-24 | **架构减法与三层分片容灾修订**：移除受控机间 `git` / `s3` / `direct SSH`（`MachineSshEndpoint` / `sm peer-rpc`）同步与传输后端，确立唯一多机互联路线：**LAN 加密自动发现直连（优先） + `sm hub`（异地穿透与离线盲存兜底）**（完整保留外部普通服务器 `SshProfile`、`use.ssh`、`use.transfer`、`use.http`、`use.run`）；确立三层分片容灾加密（`S_hub` + `K_keychain` + `emergency_slot` + 256-bit `disaster_slot`）；废除 daemon 免密 `secret.get` RPC，人工查看明文强制物理 TTY + Hub 根密码单次交互核验（在线防爆破限流）；`sm run` 默认禁止任意解释器/环境转储并引入 `policy.sig` HMAC 防篡改签名；新增条目级 `--ttl` 过期、`--local` 本机隔离作用域、一次性配对码免传文件入群（`sm machine invite` / `sm machine join --code`，保留 `join.smpkg` 离线兜底）、按机器名无感跨机执行 `sm ssh <machine> -- <cmd>` 与流式传文件 `sm transfer put/get <machine>:<path>` |
