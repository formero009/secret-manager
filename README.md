# sm — 本地密钥管理器

> **人可以取明文，Agent 只能凭引用代执行 —— 明文永不进入模型上下文。**
>
> *A local-first secret manager in Rust: humans retrieve plaintext, agents only use secrets by reference.*

`sm` 是一个本地 Rust CLI + daemon，把密码、API Token、SSH 私钥等敏感数据统一放进一个加密
vault。它为 AI Agent 时代而设计：**Agent 不需要知道明文也能完成任务** —— 通过 `sm` 调用本地代执行
（`run` / `ssh` / `http`），密钥在 daemon 内最后一刻解密，全程不进入 LLM 上下文，也不出现在
工具回传里。

## 为什么需要 sm

AI Agent 让一个老问题变成了新问题：**要让 Agent 干活，就得给它凭据；给了凭据，明文就到处泄漏。**

- 把 API Key 贴进配置文件或聊天窗口 → 明文进入日志、历史和模型上下文
- `.env` 文件散落各处，权限混乱，误提交防不胜防
- Agent 只是想「用一下」密钥，传统方案却只能把明文「给它看」

sm 的答案：**保管与使用分离，Agent 可用而不可见。**

| | 传统做法 | sm |
|---|---|---|
| 密钥存放 | `.env`、笔记、钥匙串散落各处 | 一个加密 vault |
| Agent 拿到什么 | 明文 | 引用（一个名字） |
| 密钥在哪使用 | 模型上下文 / 工具参数 | daemon 内部代执行 |
| 事后审计 | 无 | 元数据级审计（不含明文） |

## 核心能力

- 🔐 **三层分片容灾加密** — `S_hub`（Hub 在线分片）+ `K_keychain`（本机系统钥匙串）+ `emergency_slot`（离线应急胶囊）+ 256-bit `disaster_slot`（离线灾难恢复槽）；Argon2id + XChaCha20-Poly1305 认证加密
- 🙅 **Agent 永远读不到明文 & 防拖库** — human/agent 双通道，废除 daemon 免密 `secret.get` RPC；人工查看明文必须真实物理 TTY + Hub 根密码单次交互核验（在线防爆破限流）；agent 调用 `secret.get` 恒为 `permission_denied`
- ▶️ **代执行，不交明文**
  - `run` 在本机按名称注入凭据，可直接使用 Python、Shell 及其他受信程序。标准输出和错误输出中的本次凭据原值会被替换。
  - `ssh`：外部服务器密码 / 私钥 / 跳板链执行远程命令，或直接 `sm ssh <machine> -- <cmd>` 按受控机器名无感跨机执行
  - `transfer`：外部服务器 `scp` 风格传输，或 `sm transfer put/get <machine>:<path>` 受控机器间流式加密传文件
  - `http`：`{{secret:name}}` 模板展开 + 主机白名单策略
- ⏱️ **TTL 过期与本机隔离** — 条目支持 `--ttl` 自动过期与 `--local` 纯本机隔离作用域（绝不跨机同步）
- 👤 **Config profile** — 整套非敏感配置（如 LLM 的 base_url/model）统一托管，敏感字段只存
  `{"$secret":"…"}` 引用：Agent 可读、不可展开
- 🔌 **MCP 即插即用** — `sm mcp` 直接接入 Claude Code / Claude Desktop 等 MCP 客户端
- 🌐 **双轨多机密文同步与跨机安全协作** — 唯一多机互联路线：**LAN 加密自动发现直连（优先） + 零信任 `sm hub`（异地穿透与离线盲存兜底）**，同步 `SMSYNC1\0` 密文包；通过授权代码工作区与 OS 沙箱安全跨机读写/执行代码，并支持 `via` 借道触达仅内网可达的外部服务器
- 📦 **跨机安全迁移** — 独立迁移密钥的 `.smpkg` 加密包，整目录原子导入；运行时状态不出本机
- 🖥️ **本地优先** — 数据与 daemon 全部在本机，零云依赖

**平台支持**：macOS 与 Linux；Windows 支持规划中。

## 使用场景

| 场景 | 做法 |
|------|------|
| AI Agent 调用付费 API | Key 存 vault，Agent 走 `use_http` 或 config profile，上下文无明文 |
| Agent SSH 远程运维 | 密码 / 私钥 / 跳板链代执行远程命令，可多命令合并复用连接 |
| CLI 工具鉴权 | `sm run -w api/github=GITHUB_TOKEN -- gh api user`，凭据传入目标进程，子进程可能继承 |
| 个人密码管理 | `set` / `get` / `list`，值走 stdin，从不进入命令行参数 |
| 换机 / 备份 | `migrate export` / `import`，完整校验后原子安装，导入后仍保持上锁 |

## 快速开始

### 安装或升级 `sm`

**当前开发分支**可直接安装。需要 Bash、curl、Git 和 Rust 稳定版，首次编译需要一些时间。

```bash
curl -fsSL https://raw.githubusercontent.com/formero009/secret-manager/feat/unified-installer/installer.sh | bash -s -- --ref feat/unified-installer
```

**稳定版**从 [GitHub Releases](https://github.com/formero009/secret-manager/releases) 安装。安装器自动选择 macOS 或 Linux（glibc）的 x86_64 / ARM64 程序，核对 SHA-256 后安装，无需 Rust。

```bash
curl -fsSL https://github.com/formero009/secret-manager/releases/latest/download/installer.sh | bash
```

重复运行相同命令即可升级。新装默认写入 `~/.local/bin/sm`，已有 `~/.cargo/bin/sm` 且未安装到 `~/.local/bin` 时沿用原路径。若终端找不到命令，把安装器提示的 `export PATH=...` 加入 shell 配置并重新打开终端。

```bash
sm --version
sm daemon status
```

> **旧版用户**：若 `~/.sm/vault` 存在但缺少 `device_capsule.json`，安装会在替换程序前停止。保留旧命令和原库，先备份、迁移或恢复设备绑定。安装器不会自动迁移凭据。

<details>
<summary>指定版本、安装路径或使用本地构建</summary>

下载脚本后可先检查内容。以下版本示例需要对应的 Release 已存在。

```bash
curl -fsSLo installer.sh https://github.com/formero009/secret-manager/releases/latest/download/installer.sh
bash installer.sh --version v0.3.0 --bin-dir "$HOME/bin" --no-skills
```

已有源码时运行 `./scripts/install-local.sh`。已有可信的同平台构建时运行 `bash installer.sh --binary /path/to/sm`。两种方式均无需下载 Release。用 `bash installer.sh --help` 查看参数。

</details>

### 初始化个人库

在本人终端设置根口令，离线保存只显示一次的恢复码。多机使用时，请从下方的 [Hub 安装与设备接入](#hub-安装与设备接入) 开始，其他机器直接加入已有集群。

```bash
sm init --name laptop
sm offline-unlock --ttl 2h       # 独立使用时，临时解锁本机
sm set api/github -k token       # 按提示输入
sm list
sm secret describe api/github
sm run -w api/github=GITHUB_TOKEN -- gh api user
sm lock
```

接入 Claude Code / Claude Desktop（MCP）：

```json
{
  "mcpServers": {
    "sm": {
      "command": "sm",
      "args": ["mcp"],
      "env": { "SM_HOME": "/Users/you/.sm" }
    }
  }
}
```

Agent 侧只会看到 `secret_list` / `use_run` / `use_ssh` / `use_http` 这类工具 —— **没有
`secret_get`**。

---

# 技术细节

## 架构

```text
人类  ──CLI（human token）──▶ ┌─────────────┐ ── 取明文（仅 human）
Agent ──MCP/RPC（agent token）▶ │  sm daemon  │ ── run / ssh / http 代执行（不回传明文）
                              └─────────────┘
                                 ▲
                            加密 vault（~/.sm）
```

- **Broker 模型**：跨 Agent 边界只传 secret 引用 / profile 名，由 daemon 解密并执行
- **本地 RPC 是内核**：MCP 只是 client 适配层，不复制第二套权限逻辑
- **审计**：只记录元数据（谁、何时、做了什么），不含明文
- 数据目录默认 `~/.sm`，可用 `SM_HOME` 覆盖

## 命令一览

| 命令 | 说明 |
|------|------|
| `sm init [--name <name>] [--hub <url> -k <token-file>] [--password-stdin]` | 创建三层分片 vault 与根口令 / base32 恢复密钥 |
| `sm unlock` / `lock` / `status` / `offline-unlock --ttl <dur>` | 会话管理；离线应急解锁强制物理 TTY |
| `sm disaster-recover --backup <path> --name <name>` | 新机凭根密码 + RecoveryKey 灾备恢复（强制物理 TTY） |
| `sm policy list\|allow-host\|deny-host` | 查看或重签 `vault/policy.sig`（变更强制物理 TTY） |
| `sm secret set\|get\|ls\|describe\|rm`（顶层亦有 `set`/`get`/`ls`/`describe`/`rm`） | 人用 CRUD（支持 `-k private-key`、`-d` 非敏感备注、`--ttl`、`--local`、`-y` 跳过删除确认；`get` 强制物理 TTY + Hub 根密码单次核验） |
| `sm run -w NAME[=ENV] [-t 1m] -- cmd…` | 本机直接注入环境变量，输出自动脱敏 |
| `sm run --stdin-secret NAME -- cmd…` | 原样写入标准输入后关闭，不追加换行 |
| `sm run --with-file NAME=ENV -- cmd…` | 将 0600 临时文件的路径放入环境变量，命令结束后删除 |
| `sm profile …` / `sm ssh` / `sm http` / `sm transfer` | 外部 profile 管理（`-d`/`--via`）、按受控机名无感跨机 `sm ssh <machine> [--machine] [--cwd <dir>] -- <cmd>` 与 4 MiB 流式 `sm transfer put/get [-r] [-M <machine>] <local> <machine>:<path>` |
| `sm machine init\|invite\|exec\|export\|join\|set\|show\|ls\|rm\|keygen\|export-key` | 多机集群身份、一次性配对码入群（`join.smpkg` 离线兜底）、受控机名册与人用 `machine exec` |
| `sm workspace add\|show\|ls\|rm\|files\|read\|write\|edit\|search\|exec` | 本机/跨机（`-M <machine>`）授权代码工作区管理与操作（`write` 正文走 stdin） |
| `sm sync [status\|config <show\|auto\|lan\|hub>]` | 多机密文增量同步（LAN 直连优先 + Hub 兜底，支持变更后自动后台同步） |
| `sm hub keygen\|init\|rebuild\|run\|online` | 内置零信任中控服务初始化、重建 `S_hub` 与在线受控机查看 |
| `sm migrate keygen\|export\|import\|convert-v1` | 安全迁移（`.smpkg`，`-k/--key-file`） |
| `sm passwd [--password-stdin]` | 改口令（保留恢复密钥 slot） |
| `sm audit [-n N]` | 最近审计行（仅元数据） |
| `sm completions <bash\|zsh\|fish\|powershell>` | 生成 Shell Tab 自动补全脚本 |
| `sm skill install\|status\|uninstall [--target ...] [--dir <path>] [--force] [--json]` | 管理内嵌的 `sm` Agent Skill（无需 daemon/解锁，自动同步至已安装的 Agent 工具目录） |
| `sm daemon run\|start\|stop\|status` | 守护进程 |
| `sm mcp` | MCP stdio 适配（agent，无 get） |

日常示例：

```bash
sm set ssh/prod -k password                         # 值走 stdin / 交互
sm profile set jumper --host bastion.example --user ops \
  --auth-type password --secret ssh/prod            # SSH profile（可含跳板链）
sm ssh jumper -t 2m -- uptime

echo 'sk-...' | sm set llm/openai -k token
sm profile set llm/openai -a config --labels llm \
  --data '{"base_url":"https://api.openai.com/v1","model":"gpt-4o","api_key":{"$secret":"llm/openai"}}'
sm profile show llm/openai --json                   # agent 同权可读；无明文 key
```

## Daemon 与 RPC

```bash
sm daemon start   # 或任意 CLI 自动拉起
# socket:      $SM_HOME/runtime/smd.sock
# human token: $SM_HOME/runtime/human.token
# agent token: $SM_HOME/runtime/agent.token
```

Agent 连接：先 `rpc.hello`（`principal=agent` + agent token），再 `secret.list` / `use.*`。
**`secret.get` 对 agent 恒为 `permission_denied`。** 完整 RPC 契约见
[`docs/rpc-schema.md`](docs/rpc-schema.md)。

MCP 工具集：`secret_list`、`secret_describe`、`profile_list`、`profile_get`、`use_run`、
`use_ssh`、`use_transfer`、`use_http`、`machine_list`、`workspace_list`、`workspace_ls`、
`workspace_search`、`workspace_read`、`workspace_edit`、`workspace_write`、`workspace_exec`、
`sync_now`、`sync_status`；
`profile_get` 对 config 返回完整非敏感 JSON，敏感字段保持 `{"$secret":"name"}`。示例客户端：
`python3 examples/agent_client.py`（list 成功；get → permission_denied）。

可选环境变量：`SM_SOCKET`、`SM_AGENT_TOKEN`；仅用进程内会话（不启 daemon）：`SM_NO_DAEMON=1`。

## 多机加密同步、跨机工作区安全沙箱与 `via` 借道触达

在多台个人电脑 / 开发机（均安装 `sm` 的「受控机」）之间，`sm` 可以在**不暴露任何明文秘钥给第三方存储或中转节点**的前提下，实现密文增量同步、跨机改代码/跑测试，以及借道内网受控机触达没有安装 `sm` 的外部服务器。

### 双轨多机互联路线

已移除受控机器之间的 `git`、`s3` 与 `direct SSH`（`sm peer-rpc`）同步与传输实现；面向外部普通业务服务器的 `SshProfile`、`use.ssh`、`use.transfer`、`use.http`、`use.run` 完整保留。

| 通道 | 适用场景 | 实时跨机 / `via` | 零信任保障 |
|------|----------|------------------|------------|
| **LAN 加密自动发现直连（优先）** | 同一局域网 / 内网段多台受控机（`lan_enabled = true` 默认开启） | 支持 | 自动发现后建立端到端 `XChaCha20-Poly1305` 加密 TCP 会话，零中转低延迟，无需配置 OpenSSH |
| **`sm hub`（兜底）** | **异地 / 双端都在内网（无公网 IP）与离线盲存同步** | **支持（反向长连接）** | Hub v2 双向挑战-响应认证 + 全连接 `XChaCha20-Poly1305` 传输加密；仅持 `smhub1_` 接入令牌，无 `cluster_key`；跨机 RPC 叠加 `SME2EE1\0` 端到端加密 |

### Hub 安装与设备接入

在使用 systemd 的 Linux 主机上安装。下面使用当前开发分支，先用普通用户完成构建，再以管理员身份安装。

```bash
git clone --depth 1 --branch feat/unified-installer https://github.com/formero009/secret-manager.git
cd secret-manager
cargo build --locked --release -p sm
sudo bash installer.sh --hub --binary target/release/sm --listen 0.0.0.0:18443
systemctl status sm-hub
```

有正式 Release 后，可用下列命令代替克隆和构建。建议先检查下载的脚本，再以管理员身份运行。

```bash
curl -fsSLo installer.sh https://github.com/formero009/secret-manager/releases/latest/download/installer.sh
sudo bash installer.sh --hub --listen 0.0.0.0:18443
```

- 新服务默认只监听 `127.0.0.1:18443`。示例中的 `0.0.0.0` 允许其他设备连接，请按需限制防火墙来源。端口可自行指定。
- 首次安装要在交互终端设置 Hub 根口令。服务以独立用户 `smhub` 运行，程序为 `/usr/local/bin/sm`，数据保存在 `/var/lib/sm-hub`。升级沿用原服务配置、接入文件和根信任数据。
- 将服务器的 `/var/lib/sm-hub/hub.token` 通过安全通道交给首台设备，保存为仅本人可读写的 `/secure/hub.token`（权限 `0600`）。不要把内容粘贴到命令、聊天或日志里。

### 1. 组建多机集群

首台机器使用 Hub 初始化时设置的同一根口令，将示例域名和端口替换为实际地址。已有新版独立库时用 `sm hub rebuild --hub smhub://hub.example.com:18443 -k /secure/hub.token` 绑定，跳过 `sm init`。

```bash
# 机器 A，首次创建
sm init --name mac-office --hub smhub://hub.example.com:18443 -k /secure/hub.token
sm unlock
sm machine invite
```

在机器 B 的空库上使用一次性配对码。将下方的 `<CODE>` 替换成机器 A 给出的短期配对码。

```bash
sm machine join linux-home --code '<CODE>' --hub smhub://hub.example.com:18443
sm unlock
```

也可以在机器 A 运行 `sm machine export /secure/join.smpkg`，安全传输后在机器 B 运行 `sm machine join linux-home /secure/join.smpkg --hub`。

- **同源校验防混库**：集群内所有节点基于主密钥指纹（`lineage_id`）强制校验同源性，误用独立 `sm init` 产生的新库会被自动拦截，不会污染已有 vault。
- **变更后无感自动同步**：`auto_sync_on_change` 默认开启——在任一节点执行共享 `sm set`/`rm`/`profile set`/`machine` 变更落盘后（`--local` 条目除外），daemon 会在后台防抖（~150ms 合并批量写入）自动异步推送密文同步，无需每次手动敲 `sm sync`（可用 `sm sync config auto off` 关闭）。Agent 也可经 MCP `sync_now` / `sync_status` 按需拉齐最新密文，但无权修改同步配置。
- **退役节点自动 GC**：使用 `sm machine rm <name>` 退役机器后，旧机器的滞留同步包会被忽略，`sm hub` 会在同步时自动物理清理退役机器的孤儿密文包。
- （如需手动拆分迁移包与集群密钥，可执行 `sm machine join <name> [pkg] --cluster-key-file /secure/cluster.key -k /secure/migration.key`。）

### 2. 配置同步通道并执行 `sm sync`

```bash
# 开关局域网加密自动发现直连（默认开启）
sm sync config lan on

sm hub online       # 查看当前在线受控机（由 daemon 代查，CLI 不读取明文 token）
sm sync             # 经 Hub 盲存储完成双向增量密文同步
```

### 3. 按受控机器名无感跨机执行与流式传文件

```bash
# 免配 OpenSSH 端点，按受控机器名无感跨机执行命令（LAN 优先、Hub 回退，输出全量脱敏，仅人类）
sm ssh linux-home -- uname -a
sm ssh linux-home --machine --cwd /srv/app -- ls -la
sm machine exec linux-home -t 1m -- uname -a

# 4 MiB 分块端到端加密流式互传（无旧 16 MiB 限制，支持 -r 目录树与 Windows 盘符防护，仅人类）
sm transfer put ./dist.tgz linux-home:/opt/dist.tgz
sm transfer get linux-home:/var/log/app.log ./app.log
sm transfer put -r ./bundle linux-home:/opt/bundle
sm transfer get -r -M linux-home /opt/bundle ./bundle-copy
```

- 严格禁区护栏：即使人类调用也强制拒绝读写对端 `$SM_HOME`、`~/.sm`、`~/.ssh`、`~/.aws`、`~/.kube`、`~/.gnupg`、`~/.config/gcloud`、`~/.docker` 与设备 keystore 目录。
- `peer.exec` 与 `peer.transfer` 恒为 human-only，Agent RPC 与 MCP 均无权调用且不暴露对应工具。

### 4. 授权代码工作区与安全沙箱

仅人类可在目标机本地注册授权目录；人与 Agent（本机或跨机 `-M <machine>`）均可在授权目录内操作：

```bash
# 在目标受控机（如 linux-home）上授权代码目录
sm workspace add ~/projects/my-app -n my-app -m workspace-dev -d "后端服务仓库"
sm workspace ls
sm workspace show my-app

# 人用跨机工作区操作（支持 -M/--machine 与 --json；write 正文从 stdin 传入）
sm workspace files my-app src -M linux-home
sm workspace read my-app src/main.rs -M linux-home --start-line 1 --end-line 80
printf 'hello\n' | sm workspace write my-app notes.txt -M linux-home --create-dirs
sm workspace edit my-app notes.txt -M linux-home --old hello --new world
sm workspace search my-app world -M linux-home
sm workspace exec my-app -M linux-home -- cat notes.txt
```

- **三档沙箱**：`readonly`（只读白名单、禁写与禁多行脚本）、`workspace-dev`（默认，仅工作区内可写，封锁工作区外写与 `.git/hooks`/`.git/config` 改写、拦截提权/破坏性命令）、`full`（放开执行限制，仍保留敏感路径黑名单与输出脱敏）
- **敏感文件硬黑名单**：无论何种模式均禁止读写 `.env`（豁免 `.env.example`/`.env.sample`/`.env.template`）、`*.pem`、`*.key`、`id_rsa*`、`$SM_HOME`、`~/.ssh`、`~/.aws` 等敏感路径；所有返回文本与命令输出自动对已知 secret 做 `***REDACTED***` 脱敏
- **OS 内核隔离与构建缓存**：macOS 已启用 `sandbox-exec`（Seatbelt）内核沙箱并实测；Linux 已实现 `bwrap` 隔离；`workspace-dev` 自动提供位于 `$SM_HOME` 之外的隔离持久化构建缓存（Cargo/npm/pip/uv/Go/XDG）并内核锁定 `$CARGO_HOME/bin`、`config*`、`credentials*` 防构建逃逸；Windows 多机内核沙箱按延期清单另行验收

### 5. 外部服务器 `via` 借道触达

当某台外部服务器仅能从受控机 `linux-home` 所在内网访问时，可直接在 Profile 或命令中指定 `--via`（经 LAN 加密直连或 `sm hub` E2EE 反向隧道自动路由，强制 `max_hops = 1` 防环）：

```bash
# 为外部服务器 Profile 绑定默认借道受控机
sm profile set prod-db-box --host 10.20.0.8 --user ops \
  --auth-type private-key --secret ssh/prod-key \
  --via linux-home -d "仅办公内网可达的生产跳板"

# 本机执行，自动经 linux-home 借道（也可单次用 --via <machine> 或 --via local 覆盖）
sm ssh prod-db-box -t 2m -- uptime
sm http http://10.20.0.8:8080/health -H 'Authorization: Bearer {{secret:api/internal}}' --via linux-home
sm transfer put -p prod-db-box ./release.tar.gz /tmp/release.tar.gz
sm transfer get -p prod-db-box /var/log/app.log ./app.log
```

- `use.http` 借道时，`{{secret:...}}` 占位符仅在目标受控机本地展开，响应脱敏后回传；
- `use.transfer` 借道时，中间机在独占 `0700` 临时目录安全中转并在成功/失败路径下彻底清理，对外仅返回字节数与哈希摘要（无文件正文）。

## SSH 细节

- 支持密码（ASKPASS，密码不进 argv）、私钥（临时文件 0600，用后删除）、跳板链 `jumps`
- 只执行远程命令（非交互，无 TTY）；复用 `~/.ssh/known_hosts`
- Agent 运维建议：相邻检查合并为一次 `use_ssh` 的 `script`，复用跳板与认证开销；远端用
  `docker logs --since/--tail` 限制输出

## 迁移（.smpkg v2）

```bash
# 机器 A：key file 只创建一次，经安全渠道带到机器 B
sm migrate keygen /secure/path/migration.key
sm migrate export ./sm-backup.smpkg -k /secure/path/migration.key

# 机器 B（空的 SM_HOME）
sm migrate import ./sm-backup.smpkg -k /secure/path/migration.key
sm unlock    # 原口令或恢复密钥
```

- 外层 `SMMIGR2\0` + HKDF-SHA-256 + XChaCha20-Poly1305 认证流；业务负载压缩后加密
- 排除 `runtime/`（解锁态、socket、token、pid 等）与 `known_hosts`；`audit.log` 仅在显式
  `--include-audit` 时纳入
- 导入只接受不存在或安全的空 `SM_HOME`，完整验证后整目录原子安装；导入后 vault 保持 locked
- v1 `tar.gz` 不会被静默导入，需对可信来源显式执行 `sm migrate convert-v1`

## 改口令

```bash
sm passwd
# 或非交互（第 1 行当前口令，第 2 行新口令）
printf '%s\n%s\n' "$OLD_PW" "$NEW_PW" | sm passwd --password-stdin
```

## Shell 自动补全

```bash
# Zsh
sm completions zsh > "${fpath[1]}/_sm"
# Bash
sm completions bash > /etc/bash_completion.d/sm
# Fish
sm completions fish > ~/.config/fish/completions/sm.fish
# PowerShell
sm completions powershell > sm.ps1
```

需要当前登录口令验证后重写 password slot；**恢复密钥 slot 保留**，主密钥不变，条目无需重加密。

## 策略（`vault/policy.json` + `policy.sig`）

从 v0.3.0 开始，本地 `sm run` 与 MCP `use_run` 无需逐个授权程序。可以组合使用 `-w`、`--stdin-secret` 和 `--with-file`，每个环境变量名只能绑定一次。使用文件时，若守护进程被强制终止，临时文件可能残留在私有运行目录。升级后，旧策略中的 `run` 名单不再限制执行，无需手动重签。只将这些入口开放给可信调用方。程序可以读取注入值，`sm` 无法控制程序自行写入的文件、网络请求或经变换的输出。

`sm init` 写入默认模板与独立 HMAC 签名文件 `policy.sig`（未签名篡改将被 daemon 拒绝），主要字段：

| 字段 | 含义 |
|------|------|
| `http.human_allow_all` / `http.human_allowed_hosts` | human HTTP 主机策略 |
| `http.agent_allow_localhost` | agent 默认可访问 loopback |
| `http.agent_allowed_hosts` | agent 额外主机（支持 `*.example.com`） |
| `http.max_redirects` / `http.default_timeout_ms` | HTTP 客户端限制 |

## 范围边界

- SSH 仅远程命令执行，无交互 TTY / 登录壳
- 脱敏聚焦本轮注入的 secret 值，非通用熵检测
- 非目标：多用户 RBAC、云 vault、生物识别唯一解锁、防本机 root 读内存

## 构建与测试

```bash
cargo build
cargo test
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

冒烟测试（临时 `SM_HOME`：init → set/desc → list → run → workspace 沙箱读写与拦截 → 双 `SM_HOME` 密文同步 → migrate v2，不触碰真实 vault）：

```bash
./scripts/smoke.sh
```

本机源码安装入口 `./scripts/install-local.sh` 会调用仓库根目录的 `installer.sh --from-source`。安装器在替换前完成构建或下载校验，替换后核对 daemon 的 RPC、构建指纹和进程路径，启动失败时恢复旧程序。默认执行 `sm skill install`，可用 `--no-skills` 关闭。支持 `SM_INSTALL_PATH`、`SM_HOME`、`SM_LAUNCHD=auto|0|1` 和 `SM_INSTALL_SKILLS=1|0`。

### 验证与发布安装包

```bash
cargo build --release --locked -p sm
./scripts/test-installer.sh
```

[发布工作流](.github/workflows/release.yml) 在安装脚本变更时构建并验证四个平台。推送与 `sm --version` 一致的 `vX.Y.Z` 标签才会触发发布。各平台构建、测试通过后，GitHub Release 提供 `installer.sh`、四个原生程序和 `SHA256SUMS`。推送普通分支只做验证。

## 代码布局

```text
crates/sm-core/    # vault、crypto、session、migrate、policy
crates/sm-rpc/     # JSON-RPC 类型与权限矩阵
crates/sm-actions/ # run / ssh / http 执行与脱敏
crates/sm/         # CLI + daemon
tests/             # 集成测试（临时 SM_HOME）
scripts/           # 冒烟与安装脚本
docs/              # 规格与设计文档
```

## 文档

- [`docs/SPEC.md`](docs/SPEC.md) — 完整规格与安全原则
- [`docs/01-threat-model.md`](docs/01-threat-model.md) — 威胁模型
- [`docs/02-vault-layout.md`](docs/02-vault-layout.md) — vault 存储布局
- [`docs/03-rpc-and-cli.md`](docs/03-rpc-and-cli.md) — RPC 与 CLI
- [`docs/04-ssh-action.md`](docs/04-ssh-action.md) — SSH action
- [`docs/FEATURE-MULTI-MACHINE.md`](docs/FEATURE-MULTI-MACHINE.md) — 多机同步、工作区沙箱与借道触达架构
- [`docs/MILESTONES-MULTI-MACHINE.md`](docs/MILESTONES-MULTI-MACHINE.md) — 多机里程碑看板
- [`docs/rpc-schema.md`](docs/rpc-schema.md) — RPC 契约

## License

[MIT](LICENSE)
