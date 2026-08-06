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

同一密码或私钥引用可安全地出现在多个 profile 及多个跳点中；`sm` 只在本机
daemon 的单次执行中解析它，不会将明文复制到跳板机。对于同跳板拓扑的相邻主机，
使用 profile clone 避免手工重建连接参数：

```bash
sm profile clone smartit_239 smt_231 --host 10.10.91.231
```

clone 复制的是目标认证引用、跳板拓扑和 host-key 策略，不复制任何 secret 明文。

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
| 远端 remote command 需要密码或密钥 | **`use.ssh`** |
| **上传/下载文件**（路径级） | **`use.transfer`**（与 ssh 共用 profile/jumps/auth） |
| 已有外置 agent、仅需 `GIT_SSH_COMMAND` 等 | 可 `run`，但默认不鼓励 agent 走这条碰密钥 |
| 用 base64/`dd` 塞进 ssh command 当上传 | **禁止作为正式能力**；应 `use.transfer` |
| 完整交互 shell | **非目标**（不服务 Agent 主路径） |

## Remote command 与脚本

`use.ssh.command` 是**字符串数组**，不是一条 shell 或 ssh 命令。`sm` 已负责建立
连接，正确格式为 `{"command":["cat","/path/to/file"]}`，而不是
`{"command":"ssh root@host cat /path/to/file"}`。执行器将每个元素进行 POSIX
shell 引用后再交给 OpenSSH，因而参数里的空格、`{}`、分号和单引号不会被意外解释。

多行 shell、heredoc 或多行 Python 应使用 `script`：

```json
{
  "profile": "smt_231",
  "script": "python3 - <<'PY'\nfrom pathlib import Path\nprint(Path('/etc/os-release').read_text())\nPY\n"
}
```

脚本经 SSH 标准输入传给目标侧 `sh -s`，与 `command` 互斥，最大 1 MiB。大脚本或
需要长期留存的文件应通过 `use.transfer` 上传后，再以 `command` 执行。

## Host key

**默认复用用户 `~/.ssh/known_hosts`**（与系统 OpenSSH 一致）。

策略可配：

- `strict`：known_hosts 必须命中
- `accept-new`：新 host 写入用户 known_hosts（默认较折中）
- `off`：仅显式危险模式（不建议 agent 默认）

## Agent 可见性

**use.ssh** 请求可含：profile 名、host、user、command、timeout。
响应可含：exit_code、redacted stdout/stderr、错误码。  

**use.transfer** 请求可含：direction、profile、local_path、remote_path、recursive、timeout。
响应可含：exit_code、bytes、可选 sha256、耗时、脱敏 stderr 摘要。

**不可含**：password、pem、临时路径、**文件正文**（避免模型二次 `cat`；临时路径仅 sm 内部）。

## 实现分期

| 阶段 | 内容 |
|------|------|
| S1 | 单跳，private_key + password 之一；非交互 remote command |
| S2 | **jumps[] 多跳**；混合 auth |
| **S3** | **`use.transfer`（scp put/get）** + 复用 S1/S2 认证；可选临时 ssh-agent |
| S4 | rsync 增强、连接复用打磨 |
| S5 | 交互 TTY（非 Agent 必备）、Windows OpenSSH 对齐 |

**S1+S2** 已服务 remote command。**Agent 主用户闭环依赖 S3**（见 SPEC §5.5a / §8.7）。profile schema 保持 `jumps`。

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
- [ ] **transfer put** 直连 + 一跳；响应无正文/无密钥路径
- [ ] **transfer get** 落到本机路径；仅摘要回传
- [ ] 超大小 / 非法 local_path → 明确失败
