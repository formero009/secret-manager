# SSH Action 设计（含跳板）

## 目标

在 **不向 agent/LLM 暴露密码或私钥明文** 的前提下，支持：

- 密码登录
- OpenSSH 私钥登录
- **跳板 / ProxyJump 链**（每跳可用不同认证与不同 secret）

平台：macOS 先落地；实现避开「只能 Unix 的死法」，Windows 后接 OpenSSH 或同一 RPC 语义。

## 用户视角

```bash
# 使用已保存 profile（推荐）
sm ssh prod-jumper -- systemctl status nginx

# 等价 RPC
# use.ssh { profile: "prod-jumper", command: ["systemctl", "status", "nginx"] }
```

Profile 中声明 jumps + 最终 host；secret 只出现 ref。

## 跳板模型

```text
Client (smd)
   │  jump[0]  auth(secret A)
   ▼
Jumper-1
   │  jump[1]  auth(secret B)   （可选更多跳）
   ▼
Jumper-2
   │  final    auth(secret C)
   ▼
Target host  ──执行 remote command──► 输出回 smd ──脱敏──► caller
```

语义对齐 OpenSSH：

- `ProxyJump user1@j1,user2@j2` + 最终 `user@target`
- 每跳 IdentityFile / 密码 不同

### 配置映射

| 字段 | 含义 |
|------|------|
| `jumps[]` | 有序跳板，0 为第一跳 |
| `host/user/port` | 最终目标 |
| `auth` / `jumps[].auth` | `password` + `secret` ref，或 `private_key` + `secret` ref |

## 认证注入策略

### password

- **禁止**：`sshpass`、密码进 argv、密码进环境变量给任意子进程长期可见（若必须用 askpass，仅短生命周期、专用 helper）
- **推荐**：OpenSSH `SSH_ASKPASS` + `DISPLAY`/`SSH_ASKPASS_REQUIRE=force` 指向 **sm 控制的 askpass 二进制/脚本**，只回答对应一次请求；或使用支持认证的库式调用（若引入）
- 多跳多密码：askpass 需能按 **host/user** 区分（或按调用序号），从本次 session 的「已解密 map」取，**不写盘**

### private_key

- 解密 vault → 写入 `runtime/tmp/<random>`，`0600`，`defer` 删除
- `ssh -i` 仅指向该路径；或 `ssh-add` 到 **临时 ssh-agent**（sm 拉起、会话结束 kill）
- 私钥若有 passphrase：作为关联 secret 或同条目字段，同样不进 argv 明文日志

### 混合跳板

例：第一跳密码，第二跳私钥，目标私钥 —— 均在同一次 `use.ssh` 的内存上下文中解析所有 ref，执行完清零。

## 与 `run --with` 的边界

| 场景 | 用 |
|------|----|
| `ssh`/`scp` 需要密码或密钥 | **`use.ssh`** |
| 已有外置 agent、仅需 `GIT_SSH_COMMAND` 等 | 可 `run`，但默认不鼓励 agent 走这条碰密钥 |
| 远端只跑一条 command | `use.ssh` + `command` |
| 完整交互 shell | MVP 可后做（`allocate_tty: true`） |

## Host key

**默认复用用户 `~/.ssh/known_hosts`**（与系统 OpenSSH 一致）。

策略可配：

- `strict`：known_hosts 必须命中
- `accept-new`：新 host 写入用户 known_hosts（默认较折中）
- `off`：仅显式危险模式（不建议 agent 默认）

## Agent 可见性

请求可含：profile 名、host、user、command、timeout。  
响应可含：exit_code、redacted stdout/stderr、错误码。  
**不可含**：password、pem、临时路径（避免模型二次 `cat` 指令；临时路径仅 sm 内部）。

## 实现分期

| 阶段 | 内容 |
|------|------|
| S1 | 单跳，private_key + password 之一；非交互 remote command |
| S2 | **jumps[] 多跳**；混合 auth |
| S3 | 临时 ssh-agent 优化、scp/rsync 封装 |
| S4 | 交互 TTY、Windows OpenSSH 对齐测试 |

macOS MVP 建议 **S1+S2 同目标**（你明确需要跳板）；若排期紧，可先 S1 打通再一周内上 S2，但 **profile schema 一开始就带 `jumps`**，避免迁移格式。

## 测试矩阵（macOS 优先）

- [ ] 密码直连 + remote command
- [ ] 私钥直连 + remote command
- [ ] 一跳跳板：jump 密码 / target 私钥
- [ ] 一跳跳板：jump 私钥 / target 密码
- [ ] 两跳跳板
- [ ] agent 调用 `secret.get` → denied
- [ ] SSH 输出中回显密码（若有）→ redacted
- [ ] 进程列表不可见密码明文
- [ ] 临时 key 文件执行后消失
