# sm — 本地敏感数据管理器

**规格状态**：已冻结，可作为实现与 Code Review 的对照源  
**命令名**：`sm`（daemon 可为同一二进制子命令，如 `sm daemon`）  
**日期**：2026-07-13

本文描述**目标**与**最终效果**。实现细节以能验证效果为准；若实现与本文冲突，以本文为准，除非先修订本文。

相关拆分草案：`00-decisions.md`、`01-threat-model.md`、`02-vault-layout.md`、`03-rpc-and-cli.md`、`04-ssh-action.md`。**冲突时以本 SPEC 为准。**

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

## 3. 非目标（MVP 不做）

下列内容**不在**首版交付范围；实现时不要为它们扩散架构，除非修订本 SPEC：

- 多用户 / 团队 RBAC、企业 SSO  
- 云端托管 vault、默认同步盘多端同时写  
- 完整交互式 SSH 登录壳（MVP 只跑 **remote command**）  
- 生物识别作为唯一解锁方式（可后做「本机加速解锁」）  
- 1Password / Bitwarden 等外部库作为主存储（可后做 adapter）  
- 防止本机 root 或 vault **已解锁**后恶意进程读内存  
- 防止用户主动 `sm get` 后把明文粘贴给聊天软件  

---

## 4. 角色与权限（最终效果）

| 能力 | 人（human） | Agent（agent） |
|------|-------------|----------------|
| 解锁 / 锁定 vault | ✅ | ❌（不可用口令解锁接口冒充人） |
| 列出 secret / profile 元数据 | ✅ | ✅（无明文） |
| `get` 明文 | ✅ | ❌ **必须拒绝** |
| 创建 / 修改 / 删除 secret、profile | ✅ | ❌ |
| `run`（注入 env 执行命令） | ✅ | ✅（策略更严） |
| `ssh` action（含跳板） | ✅ | ✅ |
| `http` action | ✅ | ✅ |
| 导出迁移包 | ✅ | ❌ |
| 审计查询 | ✅ | ❌ 或仅无敏感摘要 |

**判定原则**：权限写在 **协议与 daemon 策略**里，不依赖「请模型不要请求密码」类提示词。  
Agent 通道包括但不限于：MCP 适配器、显式 agent 连接、非人机自动化客户端；**不得**通过自报身份升级为 human。

---

## 5. 最终用户可见效果

### 5.1 安装与形态

- 提供 **Rust 编译的单二进制** `sm`（macOS 先可用；Linux/Windows 语义一致，Windows 实现可稍后）。  
- 数据目录默认 **`~/.sm`**，可用环境变量（如 `SM_HOME`）覆盖，便于迁移与测试。  
- 可选常驻 **daemon**：持有解锁会话、执行 use/run、对外提供 **本地 RPC**。  
- **MCP 不是内核**：本地 RPC 为唯一能力内核；MCP 只是一种 agent client。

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
sm migrate export ./backup.tgz
sm lock
```

### 5.4 Agent 用日常（最终效果）

Agent **不能**调用等价于 `secret.get` 的接口。  
Agent **可以**：

- 列出有哪些 secret 名 / profile（无值）  
- 请求 `use.ssh` / `use.http` / `use.run`  
- 收到：退出码或 HTTP 状态、**脱敏后**的输出、错误类型  

示例语义（非最终 JSON 字面量）：

- 「用 profile `prod-jumper` 在远端执行 `uptime`」→ 成功则返回脱敏后的 `uptime` 输出。  
- 「用 `api/github` 请求 `https://api.github.com/user`」→ 由 sm 注入 Authorization，响应体可回传但须脱敏。  
- 「把 token 读给我」→ **permission_denied**。

### 5.5 SSH（主场景，必须达标）

支持：

| 能力 | 要求 |
|------|------|
| 密码登录 | ✅ |
| OpenSSH 私钥登录 | ✅ |
| **跳板 / ProxyJump 链** | ✅，每跳可不同认证与不同 secret 引用 |
| 混合认证 | ✅，例如跳板密码 + 目标私钥 |
| 执行方式（MVP） | 非交互 **remote command**（不要求完整 TTY 交互壳） |
| Host key | **复用用户 `~/.ssh/known_hosts`**（与系统 OpenSSH 习惯一致） |

Profile 与 secret **分离**：

- Secret：只存密码或私钥材料。  
- Profile：存 `user/host/port`、`jumps[]`、`auth.secret` 引用等，**永不存明文密码/私钥**。

**注入硬性要求（Review 必查）**：

- 密码 **不得** 出现在进程 argv、常规 audit 明文、RPC 响应、agent 可见命令模板中。  
- 私钥若落临时文件：权限收紧、用后删除；或注入短生命周期 ssh-agent。  
- 跳板链路上每一跳的凭据只在 sm 控制的执行上下文中解析。  

### 5.6 `run` 与专用 action 的分工

- **优先**用 `run --with` 覆盖「env/文件注入即可」的 CLI（如 `gh`）。  
- **SSH 登录/跳板/密钥密码**：必须走 **`ssh` action**，不能要求 agent 自己拼 `sshpass` 或读取私钥内容。  
- **HTTP API Token**：提供 **`http` action**（服务端展开 `{{secret:name}}` 类占位）；也可用受控 `run`，但 agent 侧更推荐 http 以减小泄漏面。  

### 5.7 迁移

```text
机器 A: sm migrate export backup.tgz
机器 B: sm migrate import backup.tgz && sm unlock
```

- 迁移包为 **密文 + 元数据 + profile + 策略**，不含解锁态与 runtime socket。  
- macOS → 日后 Windows：同一逻辑布局与 RPC 语义；路径层允许 `SM_HOME` 与 OS 差异。  

### 5.8 审计

- 记录：谁（human/agent）、何时、哪个方法、哪个 ref/profile、目标 host、结果码。  
- **禁止**记录 secret 明文、私钥 PEM、Authorization 头完整值。  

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
                          │  use/run/ssh   │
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
- 平台：**macOS 先交付**；抽象（RPC、vault、路径配置）不得写死「只能 Unix」而阻断 Windows。  
- Windows 传输层可用 Named Pipe，**方法名与权限矩阵与 Unix 一致**。  

---

## 7. 安全原则（实现与 Review 检查清单）

1. **引用不传值**：跨 LLM/agent 边界只传 name/ref/profile。  
2. **Agent 无 get**：任何 agent principal 的 get 必须失败。  
3. **最小回传**：默认返回脱敏、可截断的输出；不得附带 secret 字段。  
4. **输出脱敏**：对已知 secret 值与明显高熵串做 redaction（至少覆盖本次注入用到的值）。  
5. **短暂持有**：解密材料用完清理；临时密钥文件 defer 删除。  
6. **默认拒绝**：未知 action、策略未允许的 binary/host、未解锁，均失败。  
7. **人机分权在服务端强制**：CLI 环境变量伪造不能把 agent 变成 human。  
8. **迁移安全**：导出文件丢失不等于明文泄漏（无口令/恢复密钥不可解密）。  

### 明确残差风险（可接受，但需在文档/注释中诚实）

- 用户或策略允许的 `run` 命令若主动外传 env，无法数学消灭。  
- 本机已解锁 + 高权限恶意软件可读内存。  
- 用户 `get` 后自行泄露。  

---

## 8. 验收标准（做完长什么样）

下列条目可作为 **实现完成** 与 **Code Review / 自动化验收** 的对照表。

### 8.1 Vault 与身份

- [ ] `sm init` 创建 `~/.sm` vault，设置口令并生成 **base32 恢复密钥**（一次性展示）。  
- [ ] 口令或恢复密钥均可解锁；错误口令不能解密条目。  
- [ ] `secret.get`：human 成功；agent **恒失败**。  
- [ ] `secret.list` / profile 元数据不含明文。  

### 8.2 迁移

- [ ] export/import 后，用原口令或恢复密钥可解锁并列出相同逻辑名条目。  
- [ ] 迁移包不含 daemon 解锁态。  

### 8.3 run

- [ ] `run --with` 将 secret 注入子进程环境，父进程 RPC 响应中无明文。  
- [ ] 子进程若打印 secret，响应中对应片段被脱敏（至少对本轮注入值）。  
- [ ] agent 受命令策略约束（allowlist 或同等机制存在且默认安全）。  

### 8.4 SSH

- [ ] 密码直连 + remote command 成功，进程列表与 audit **无密码明文**。  
- [ ] 私钥直连 + remote command 成功，临时材料用后清理。  
- [ ] **至少一跳跳板**成功；支持跳板与目标使用**不同** auth/secret。  
- [ ] 多跳 schema/行为支持 `jumps` 链（实现可分阶段，但格式不得日后破坏性砍掉 jumps）。  
- [ ] Host key 校验使用 **`~/.ssh/known_hosts`**。  
- [ ] agent 调用 ssh 成功时响应无密钥/密码/临时私钥路径泄漏。  

### 8.5 HTTP

- [ ] 服务端展开 secret 占位并发出请求；agent 请求参数中可不含明文 token。  
- [ ] 可对 host 做允许策略（至少具备扩展点，MVP 应有基础约束或明确默认）。  

### 8.6 架构

- [ ] 本地 RPC 为能力内核；MCP 若存在仅为适配层，不复制一套业务逻辑。  
- [ ] 权限矩阵在 daemon 侧强制，而非仅 CLI 隐藏子命令。  

---

## 9. 交付分期（指导实现顺序，不改变最终效果）

| 阶段 | 交付 | 说明 |
|------|------|------|
| P0 | vault + init/unlock + set/get/list + 恢复密钥 | 人用闭环 |
| P1 | daemon + RPC + principal 分权 | agent 无 get |
| P2 | `run --with` + 脱敏 + 审计 | 通用执行 |
| P3 | `ssh`：直连密码/私钥 + **跳板** | 主场景 |
| P4 | `http` action | API 场景 |
| P5 | migrate export/import 打磨 | 跨机 |
| P6 | MCP client 适配 | 可选增强 |
| 后置 | Windows、生物识别加速、交互 TTY | 不挡 MVP |

**最终效果**以第 5、8 节为准；分期只影响顺序，不缩小第 8 节验收项（Windows 可标为平台后置，但 macOS 上 8.1–8.6 应通过）。

---

## 10. 给实现者与 Review Agent 的使用方式

1. **实现前**：以本文第 4、5、7、8 节为范围，不擅自增加「agent 可读明文」类接口。  
2. **实现中**：SSH/跳板/注入路径对照第 5.5 与第 7 节。  
3. **Code Review**：逐项勾第 8 节；任何「为方便调试向 RPC 返回 secret」视为 **阻断缺陷**。  
4. **改需求**：先改本文版本说明，再改代码；避免文档与行为漂移。  

---

## 11. 术语

| 术语 | 含义 |
|------|------|
| secret / 条目 | vault 中一条敏感材料（密码、私钥、token 等） |
| ref / name | 逻辑名，如 `ssh/prod`，跨边界传递用 |
| profile | 连接或调用模板，含 host/jumps 等，只引用 secret |
| principal | `human` 或 `agent`，决定权限 |
| use | 在不返回明文的前提下消费 secret 完成动作 |
| broker | sm 作为代持与代执行方，而非「给模型看的密码本」 |

---

## 12. 修订记录

| 日期 | 变更 |
|------|------|
| 2026-07-13 | 初版冻结：目标、权限、SSH/跳板、run/http、迁移、验收标准 |
