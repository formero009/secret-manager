# Feature：多机密文同步、跨机代码工作区沙箱与外部借道触达

**状态：规格冻结，作为多机互通与跨机工作区沙箱的功能与协议设计基线**  
**权威来源：[SPEC.md](./SPEC.md)**  
**执行看板：[MILESTONES-MULTI-MACHINE.md](./MILESTONES-MULTI-MACHINE.md)**

本文定义单用户在多台自控机器之间进行**条目级密文增量同步**、**跨机授权代码工作区沙箱读写与执行（`workspace.*`）**以及**外部普通目标借道触达（`via_machine`）**的架构、加密格式、协议细节与安全边界。本文不替代 SPEC；实现、验收或评审与 SPEC 冲突时，必须先修订 SPEC。

---

## 1. 目标

1. **同源加密体系下的多机密文同步**：同一用户名下的多台自控机器（如办公 Mac、Linux 研发机、GPU 节点、内网受控跳板机）共享同一 vault 主密钥加密体系，通过条目级密文增量合并同步 secrets、profiles、受控机器名册与软删除墓碑；**全程不解密 secret 明文**，每台机器保持本地独立 `sm unlock`。
2. **元数据备注可读且防泄密**：`secret` 与 `profile`（SSH / Config）均支持可选非敏感备注 `description`，供 Agent 准确理解凭据用途与网络拓扑，但输出始终受脱敏保护。
3. **两层机器模型与外部借道触达**：严格区分安装了 `sm` 的**受控机器（Managed Machine）**与未安装 `sm` 的**外部普通目标（External Target）**；允许对外部目标的 `use.ssh`、`use.transfer`、`use.http` 通过 Profile 默认 `via_machine` 或请求级 `via` 参数透明路由至指定受控机器代为发起。
4. **跨机代码工作区沙箱（`workspace.*`）**：仅针对受控机器上由人显式 `sm workspace add` 授权的代码目录，向 Agent 提供受限 UTF-8 源码片段读写、搜索与三级 OS 沙箱 Shell 执行；与面向大文件/二进制制品的路径级 `use.transfer` 严格分工。
5. **唯一双轨多机互联路线**：收敛移除受控机器间的 `git`、`s3` 与 `direct SSH`（`MachineSshEndpoint` / `sm peer-rpc`）后端，统一采用 **LAN 加密自动发现直连（优先） + `sm hub`（异地穿透与离线盲存兜底）**，兼容局域网零中转低延迟与无公网 IP 异地 NAT 穿透，无需依赖第三方云存储或托管明文服务。
6. **三层分片容灾与强化边界**：引入 `S_hub`（Hub 在线分片）+ `K_keychain`（本机系统钥匙串）+ `emergency_slot`（离线应急胶囊）+ `disaster_slot`（256-bit 离线灾难恢复槽）；废除 daemon 免密 `secret.get` RPC，人工查看明文强制物理 TTY + Hub 根密码单次交互核验（在线限流防爆破）；`sm run` 默认禁任意解释器/环境转储并受 `policy.sig` HMAC 签名保护。
7. **日常易用增强**：支持条目级 `--ttl` 过期、`--local` 纯本机隔离作用域、一次性配对码免传文件入群（`sm machine invite` / `sm machine join --code`，保留 `join.smpkg` 离线兜底），以及按机器名无感跨机执行（`sm ssh <machine> -- <cmd>`）与流式传文件（`sm transfer put/get <machine>:<path>`）。

---

## 2. 两层机器模型与零信任威胁模型

### 2.1 两层机器模型

| 维度 | 受控机器（Managed Machine） | 外部普通目标（External Target） |
|------|----------------------------|--------------------------------|
| 归属与形态 | 用户自己的主机，已安装 `sm` | 客户测试机、生产服务器、外部 Web/API 服务，**不安装 `sm`** |
| 准入方式 | 由人显式执行 `sm machine init` 或 `sm machine join` | 由人写入共享 `SSH profile` / `Config profile` 或 ad-hoc `use.http` |
| Vault 与解锁 | 持有同源加密 vault；**必须在本地独立 `sm unlock`** | 不持有任何 vault 或 `sm` 会话 |
| 支持能力 | 密文同步、跨机 `workspace.*`、充当 `via_machine` 借道节点 | 通过 `use.ssh`、`use.transfer`、`use.http`（直连或借道）触达 |
| 身份隔离 | 每机独占 `$SM_HOME/machine.json`、`workspaces.json`、`sync.json` | 无本地 `sm` 状态 |

### 2.2 信任边界

```text
[ LLM / 远端模型 ]  ──不可信──  绝不得见 secret 明文、cluster_key、敏感黑名单文件、transfer 正文
        │
[ Agent / MCP 客户端 ] ──半可信 (principal=agent)──  可调 machine.list / workspace.* / use.*(含 via)
        │                                            不可 get、不可增删机器/工作区、不可改 sync/hub
        ▼
[ 本地 sm daemon (机器 A) ] ──本机 TCB──  本地独立 unlock / 策略 / 脱敏 / 审计 / 本地沙箱
        │
        ├── 数据同步平面 ──► LAN 加密直连（优先） / [ sm hub 盲存储（兜底） ]  ──只见 SMSYNC1 密文包
        │
        └── 实时调用平面 (PeerTransport)
               ├── lan: 局域网自动发现 + E2EE TCP 直连（低延迟零中转）
               └── hub: 出站长连接 ──► [ sm hub 中继 ] ──不可信──  只见外层路由 + E2EE 密文帧
                                                   │
                                                   ▼
                            [ 对端受控 sm daemon (机器 B) ] ──对端 TCB──
                               ├── 本地独立 unlock / 强制继承 principal / 防环校验
                               ├── 授权代码工作区 (四层沙箱 + 硬黑名单)
                               └── 代为触达 ──► [ 外部普通目标 ]（SSH / SCP / HTTP）
```

### 2.3 本特性保护什么（In scope）

| ID | 威胁 | 缓解措施 |
|----|------|----------|
| TM1 | `sm hub` 服务器遭窃取/入侵 | 同步包与中继载荷全程由 `cluster_key` 派生密钥做 XChaCha20-Poly1305 认证加密；条目内部本身仍为 vault 主密钥 AEAD 密文；`sm hub` **不持有 `cluster_key` 与 `master_key`**，在线分片 `S_hub` 缺失 `K_keychain` 亦无法还原密钥 |
| TM2 | 恶意或被攻破的 `sm hub` 篡改目标机器、伪造指令或重放历史请求 | 外层路由字段（`cluster_id`/`request_id`/`from_machine`/`to_machine`）绑定为 AEAD AAD；请求含时间戳窗口与 `request_id` 去重防重放；无 `cluster_key` 无法伪造合法 tag |
| TM3 | Agent 借跨机转发把 `principal=agent` 提权为 `human`，或调用对端明文读取 | `PeerRpcRequest` 携带调用方 `principal`，对端在协议层独立鉴权；来自 agent 通道或未受信跨机通道的请求**恒按 `agent` 策略约束**；daemon 已废除免密 `secret.get` RPC，严禁跨机提权或调用 `session.unlock` / 写管理接口 |
| TM4 | Agent 利用 `workspace.*` 读取 `$SM_HOME`、`~/.ssh`、`.env`、`*.pem` 或借软链接逃逸工作区 | 所有路径先 `canonicalize` 并断言位于规范化工作区根内；新路径逐级校验祖先无越界 symlink；所有档位强制执行敏感路径硬黑名单；输出全量 `redact` 脱敏 |
| TM5 | Agent 在 `workspace-dev` 沙箱内通过改写 `.git/hooks` / `.git/config` 或注入 `LD_PRELOAD` 实现宿主逃逸 | 文件原语与应用层拦截禁止写 `.git/hooks` 与 `.git/config`；过滤 `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` 等加载器环境变量；macOS `sandbox-exec` 与 Linux `bwrap` 在内核层封锁 `.git/hooks`、`.git/config` 写入及敏感目录读取 |
| TM6 | Agent 在沙箱 Shell 内执行 `sudo`、破坏系统或 `git push --force` / `git reset --hard` | 静态命令与脚本双重拦截高危提权/系统破坏/破坏性 Git/递归 `sm get`；OS 内核层只读根挂载或 `(deny file-write*)` 限制写范围仅限于规范化工作区与独占临时目录 |
| TM7 | 多机异步同步时，已删除的 secret/profile 因旧节点上线而复活，或同名不同 ID 产生双条目 | 软删除写入递增 `revision` 的 `tombstones.json` 参与合并；删除后重建强制 `revision > max_tombstone_rev`；合并阶段按确定性全序淘汰旧条目并清理孤儿 `.bin`/`.json` 文件 |
| TM8 | 同步覆盖他机的本机身份、工作区路径或同步配置 | 严格目录分层：`machine.json`、`workspaces.json`、`sync.json`、`runtime/` 位于共享同步集合之外，绝不随 `SyncBundle` 分发覆盖 |
| TM9 | 借道 `via_machine` 形成 `A → B → A` 路由环路，或借道 `use.transfer` 在中间机留下敏感文件残留 | 跨机转发强制携带 `hop_count` 且 `max_hops = 1`；中转文件仅写入独占 `0700` 临时目录并由 RAII Guard 在成功/失败路径无条件清理 |
| TM10 | 人在 `description` 误填敏感串，导致列表接口泄露明文 | 文档与 CLI 明确禁止在备注存放秘钥；所有返回 `description` 的响应均对已知已解锁 secret 值执行 `redact` 脱敏 |

### 2.4 本特性明确不声称保护什么（Residual risk）

- 单台受控机已由人本地 `unlock` 后，与当前用户同 OS 权限的恶意进程或 root 读取本机内存与密文 vault。
- 人将某工作区显式配置为 `full` 档位后，允许执行的开发脚本对同 OS 用户可写路径造成的副作用。
- 在未安装 `bwrap` 的 Linux 主机上，用户显式关闭强制 OS 沙箱并降级为 `policy-only` 时的内核级写隔离缺失（系统默认拒绝降级，且降级时必须在输出中诚实标注 `sandbox_backend: "policy-only"`）。
- 多用户团队细粒度 RBAC、企业 SSO、或外部普通目标主机自身的安全状态。

---

## 3. 目录分层与数据模型

### 3.1 `$SM_HOME` 本地状态 vs 集群共享状态

```text
$SM_HOME/                                # 默认 ~/.sm（Windows 为 %USERPROFILE%\.sm）
├── config.toml                          # 全局偏好（随 package v2 迁移；不随日常 SyncBundle 覆盖）
├── machine.json                         # [本机专属 0600] 本机身份与 cluster_key（绝不同步/不覆盖他机）
├── workspaces.json                      # [本机专属 0600] 本机授权工作区列表与沙箱档位（绝不同步）
├── sync.json                            # [本机专属 0600] 同步后端与通道配置，凭据仅存 secret ref（绝不同步）
├── runtime/                             # [本机瞬态 0700] socket/pipe、pid、session、tokens、locks（绝不同步/不迁移）
└── vault/
    ├── manifest.json                    # [集群共享] 条目索引（含 description/revision/updated_by）
    ├── master.wrap                      # [同源基线] 主密钥包装槽（由初始 init/join/migrate 建立，日常增量同步不自动覆写）
    ├── policy.json                      # [策略文件] 本地/迁移策略（含跨平台绝对路径前缀，日常同步不盲目覆盖）
    ├── audit.log                        # [本机追加] 无明文审计日志（绝不同步）
    ├── entries/
    │   └── <entry_id>.bin               # [集群共享] 单条 AEAD 原始密文（同步时不解密）
    ├── profiles/
    │   └── <safe_name>.json             # [集群共享] SSH/Config profile（含 description/via_machine/revision，无明文）
    ├── machines/
    │   └── <machine_id>.json            # [集群共享] 集群受控机器名册（无 cluster_key、无明文秘钥）
    └── tombstones.json                  # [集群共享] secret/profile/machine 软删除墓碑
```

**分层纪律与迁移兼容**：

| 文件 / 目录 | 日常 `SyncBundle` | `migrate` package v2 | 说明 |
|-------------|:-----------------:|:--------------------:|------|
| `machine.json`、`workspaces.json`、`sync.json` | ❌ | ❌ | 强绑定单机身份、本机磁盘路径与本地通道设置，绝不跨机覆盖 |
| `runtime/`、`audit.log` | ❌ | `runtime/` 永不；`audit.log` 仅 `--include-audit` | 本机运行态与审计日志 |
| `vault/manifest.json`、`vault/entries/*.bin`、`vault/profiles/*.json` | ✅ | ✅ | 核心共享凭据与配置引用 |
| `vault/machines/*.json`、`vault/tombstones.json` | ✅ | ✅（可选存在时纳入） | 集群拓扑与防复活墓碑；package v2 归档 allowlist 安全兼容 |
| `vault/master.wrap`、`vault/policy.json`、`config.toml` | ❌（首次 join/migrate 同步基准） | ✅ | 避免多机并发改口令或不同 OS 本地路径策略互相冲刷 |

### 3.2 新增与扩展数据结构（100% 向后兼容）

所有新增到既有 JSON 结构中的字段均采用 `#[serde(default, skip_serializing_if = ...)]`，确保旧版 vault 无需迁移即可无缝读取（老条目默认 `revision = 1`、`description = None`、`via_machine = None`、`updated_by = None`）。

#### 1. `EntryMeta`（`vault/manifest.json`）

```json
{
  "id": "01J...",
  "name": "ssh/prod",
  "kind": "password",
  "labels": ["ssh", "prod"],
  "description": "生产业务机 deploy 口令，仅用于发布与排障",
  "expires_at": "2026-12-25T08:00:00Z",
  "scope": "shared",
  "revision": 3,
  "updated_by": "m_01J...",
  "created_at": "2026-12-20T08:00:00Z",
  "updated_at": "2026-12-20T09:30:00Z"
}
```

- 每次更新同一 secret，`revision` 递增 `existing.revision.saturating_add(1)`；若 `$SM_HOME/machine.json` 存在则自动填入 `updated_by`。
- **`--ttl` 过期与 `--local` 隔离**：`expires_at` 由 `--ttl <DURATION>` 写入，到期后禁止消费/读取并自动清理；`--local` 写入本机隔离作用域（`scope = "local"`），绝不纳入 `SyncBundle` 跨机分发。
- **备注保留语义**：调用旧签名 `Vault::set(name, kind, value)` 或未显式传入 `description` 的更新接口时，**保留原有 `description` 不被清空**；需修改或清空备注时通过显式参数或独立元数据更新接口操作。

#### 2. `SshProfile` / `ConfigProfile` / `ProfileListEntry`（`vault/profiles/*.json`）

- `SshProfile` 新增：
  - `description: Option<String>`（非敏感备注）
  - `via_machine: Option<String>`（默认借道受控机器名或 `machine_id`）
  - `revision: u64`（默认 `1`，更新递增）
  - `updated_by: Option<String>`
- `ConfigProfile` 新增：`description: Option<String>`、`revision: u64`、`updated_by: Option<String>`。
- `ProfileListEntry` 新增：`description: Option<String>`、`via_machine: Option<String>`。

#### 3. 本机受控身份 `$SM_HOME/machine.json`（`LocalMachineIdentity`，0600）

```json
{
  "machine_id": "m_01J...",
  "name": "mac-office",
  "platform": "macos",
  "cluster_key": "smc1_...",
  "created_at": "2026-12-20T08:00:00Z"
}
```

- `cluster_key`：32 字节 CSPRNG 随机密钥（文本编码采用 `smc1_` + RFC 4648 Base32 无 padding 或规范 Base64，解码后固定 32 字节），内存中实现 `ZeroizeOnDrop`。
- `sm machine init` 生成全新 `cluster_key` 与本机 `machine_id` 并写入共享名册 `vault/machines/<machine_id>.json`。
- **一次性配对码免传文件入群（首选）**：现有节点执行 `sm machine invite` 生成短时效一次性配对码；新机运行 `sm machine join <name> --code <CODE> [--hub]` 经 LAN 或 `sm hub` 安全换取入群凭据并拉齐初始密文，配对码使用一次或超时即失效。
- **单包离线入群（兜底）**：`sm machine export <dest>` 将 vault 快照与一次性 `vault/.cluster_join.json`（含 `cluster_key` 与可移植 `lan_enabled`/`hub` 模板）打包为 package v2 `.smpkg`；新机运行 `sm machine join <name> <pkg> [--hub]` 在私有 staging 中完成校验、擦除 `.cluster_join.json` 并原子落盘本机专属 `machine.json`、`sync.json` 与集群名册。
- 亦支持通过 `sm machine join <name> [pkg] --cluster-key-file <0600-file>` 手动指定独立集群密钥文件（经隐藏 TTY 或 `0600` 密钥文件提供 `cluster_key`，禁止普通 argv 明文），绝不覆盖其他节点身份。
- Agent RPC/MCP **绝不可读取 `machine.json` 或返回 `cluster_key`**。

#### 4. 集群共享节点名册 `$SM_HOME/vault/machines/<machine_id>.json`（`MachineRecord`）

```json
{
  "machine_id": "m_01J...",
  "name": "linux-dev",
  "platform": "linux",
  "description": "内网研发编译机，可连通客户测试专网",
  "hub_enabled": true,
  "revision": 2,
  "updated_at": "2026-12-20T09:00:00Z"
}
```

- 已移除 `MachineSshEndpoint`（`ssh` 字段）：受控机器之间不再配置 SSH 端点或系统私钥，统一经 **LAN 加密自动发现直连** 或 **`sm hub` 反向长连接** 通信；外部普通业务服务器仍由 `SshProfile` 表示。
- `name` 在集群名册中唯一（支持按 `name` 或 `machine_id` 解析目标受控机）。

#### 5. 本机工作区注册表 `$SM_HOME/workspaces.json`（`WorkspaceEntry`，0600）

```json
{
  "workspaces": [
    {
      "name": "sm-repo",
      "path": "/Users/alice/projects/secret-manager",
      "mode": "workspace-dev",
      "description": "sm 主仓库代码工作区",
      "created_at": "2026-12-20T08:10:00Z",
      "updated_at": "2026-12-20T08:10:00Z"
    }
  ]
}
```

- 注册校验（`WorkspaceStore::add`）：校验工作区名合法且唯一；目录必须真实存在并 `canonicalize` 为目录；**拒绝将 `$SM_HOME`、用户家目录根、`~/.sm`、`~/.ssh`、`~/.aws`、`~/.kube`、`~/.gnupg`、`~/.config/gcloud`、`~/.docker`、系统根目录 `/` 或其敏感子目录注册为工作区**。

#### 6. 本机同步配置 `$SM_HOME/sync.json`（`SyncConfig`，0600）

```json
{
  "format_version": 1,
  "auto_sync_on_change": true,
  "lan_enabled": true,
  "hub": {
    "enabled": false,
    "url": "smhub://hub.example.com:8443",
    "auth_token_secret": "sync/hub-token"
  }
}
```

- 仅保留 `format_version`、`auto_sync_on_change`（默认 `true`）、`lan_enabled`（默认 `true`，局域网加密自动发现直连优先）与 `hub`（`HubSyncConfig`，异地穿透与离线盲存兜底）。
- Hub 准入 Token **仅存 vault `secret_ref` 字符串**，绝不写明文。
- `auto_sync_on_change` 默认为 `true`（可通过 `sm sync config auto on|off` 调整）：当本地共享 secret/profile/machine 发生写操作时，daemon 经单飞防抖（~150ms 合并批量写）在后台异步同步已启用的通道，不阻塞前台 RPC。

#### 7. 软删除墓碑 `$SM_HOME/vault/tombstones.json`（`TombstoneRecord`）

```json
{
  "tombstones": [
    {
      "kind": "secret",
      "id": "01J...",
      "name": "ssh/old-box",
      "revision": 4,
      "deleted_at": "2026-12-20T10:00:00Z",
      "deleted_by": "m_01J..."
    }
  ]
}
```

- `kind` 取值：`secret` | `profile` | `machine`。

---

## 4. 密文增量同步引擎、三层分片容灾与 Sync Envelope 加密格式

### 4.1 三层分片容灾密钥体系（`master_key` 保护）

- **在线双分片日常解锁**：`S_hub`（由 `sm hub` 保管的在线加密分片）+ `K_keychain`（本机系统钥匙串保存的本机分片），缺一不可；单点失守（仅窃取磁盘或仅攻破 Hub）无法恢复主密钥。
- **离线应急胶囊（`emergency_slot`）**：面向断网 / Hub 宕机场景的本地应急槽，允许通过独立应急口令临时解锁，不依赖 Hub 在线。
- **256-bit 离线灾难恢复槽（`disaster_slot`）**：一次性展示的 base32 256-bit 随机恢复密钥，可在钥匙串与 Hub 同时损毁时恢复 vault 并重建在线分片。
- **防拖库与策略防篡改**：daemon 废除免密 `secret.get` RPC；人工查看明文必须处于真实物理 TTY 并完成 Hub 根密码单次交互核验（在线时由 Hub 执行防爆破限流）；`sm run` 默认禁止任意解释器/环境转储，`vault/policy.json` 受独立 HMAC 签名文件 `policy.sig` 保护。

### 4.2 零明文条目级增量同步（`SyncBundle`）

`SyncBundle` 在序列化前逻辑结构包含：

- `format_version`: `1`
- `source_machine_id`: 导出方 `machine_id`
- `exported_at`: UTC 时间戳
- `vault_lineage_id`: 可选主密钥同源指纹（来自 `Manifest.lineage_id` 或已解锁会话）
- `recovery_lineage_id`: 可选恢复密钥槽同源指纹（用于 locked 态与历史库回退校验）
- `secrets`: `Vec<{ meta: EntryMeta, ciphertext_b64: String }>`（直接携带磁盘上原始 `entries/<id>.bin` 字节）
- `profiles`: `Vec<Profile>`
- `machines`: `Vec<MachineRecord>`
- `tombstones`: `Vec<TombstoneRecord>`

**关键性质**：

1. **无需解锁即可同步**：`export_sync_bundle` 与 `merge_sync_bundle` 全程不读取 `master_key`，不解密 `entries/<id>.bin`；即使受控机处于 locked 状态，也可安全执行后台或定时密文同步（标记 `--local` 的本机隔离条目与已过期 `--ttl` 条目不纳入导出）。
2. **原子串行化**：导出与合并均获取与 Vault/Profile 写操作共用的跨进程 `acquire_mutation_lock`，防止半写或脏读。
3. **主密钥同源校验（防异源混库）**：`merge_sync_bundle` 校验 `vault_lineage_id`（及 locked 态兜底 `recovery_lineage_id`），拒绝来自不同 `sm init` 主密钥体系的同步包（`vault lineage mismatch`），确保本地 vault 绝不被不可解密的异源密文污染；同源修改口令保持兼容。
4. **退役机器僵尸包免疫与远端物理 GC**：若远端 `SyncBundle.source_machine_id` 已在本地 `tombstones.json` 中标记为退役机器（且版本未超过墓碑），合并直接安全跳过并置 `SyncMergeSummary.ignored_retired_source = true`；同时 `sm hub` 盲存储在同步时依据 `list_retired_machine_ids` 自动删除远端退役机器的孤儿密文包并通过 `SyncPeerReport.pruned_bundles` 回报。

### 4.3 确定性 LWW + Tombstone 合并规则

对于任意资源类型 `kind ∈ { secret, profile, machine }`，维护全序比较键 `VersionKey = (revision, timestamp, actor_id, item_id)`（按字典序逐项比较，保证在任意拓扑与到达顺序下多机最终状态**严格收敛一致**）：

1. **删除写入墓碑**：本地删除条目时，写入 `TombstoneRecord { kind, id, name, revision: removed.revision.saturating_add(1), deleted_at, deleted_by }`。
2. **删除后同名重建防误删**：新建条目若与历史墓碑同名（或同 ID），新条目初始 `revision = max_matching_tombstone_revision.saturating_add(1)`，确保重建版本严格压过旧墓碑。
3. **条目 vs 墓碑裁决**：
   - 若远端或本地存在匹配同一 `id` 或同一 `name` 的墓碑，且 `tombstone.VersionKey >= item.VersionKey`，则墓碑胜出：删除本地对应条目及磁盘文件（`entries/<id>.bin` / `profiles/*.json` / `machines/*.json`），保留更高版本墓碑。
   - 若 `item.VersionKey > tombstone.VersionKey`，则活条目胜出（如删除后新建场景）。
4. **活条目冲突与 `name` 唯一性不变量**：
   - 若远端条目与本地条目 `id` 相同：保留 `VersionKey` 更大者；胜出者写入对应密文 `.bin` 与索引元数据。
   - 若远端条目与本地条目 **`name` 相同但 `id` 不同**（双端离线并发创建同名条目）：按 `VersionKey` 确定性选出唯一胜出者，**删除败者对应的旧 `.bin` / `.json` 文件**，保证 `manifest.entries`、`profiles`、`machines` 的 `name` 全局唯一且无孤儿文件残留。
5. **返回摘要**：合并返回 `SyncMergeSummary`（各类资源 `added` / `updated` / `deleted` / `skipped` / `conflicts_resolved` 计数），绝不含任何密文或明文值。

### 4.4 Sync Envelope 加密格式（`SMSYNC1\0`）

所有离开本机进入 LAN 直连或 `sm hub` 盲存储的 `SyncBundle` 均使用 `seal_sync_bundle` / `open_sync_bundle` 封装：

```text
Offset  Size   Field
0       8      magic           "SMSYNC1\0" (ASCII + NUL)
8       2      version         u16 big-endian = 1
10      2      flags           u16 big-endian (bit 0 = 1 表示 payload 经 gzip 压缩；其余保留为 0)
12      32     salt            CSPRNG 随机盐（每次封装刷新）
44      24     nonce           CSPRNG 随机 XChaCha20-Poly1305 nonce（每次封装刷新）
68      N+16   ciphertext_tag  XChaCha20-Poly1305 密文 + 16 字节 Poly1305 认证标签
```

**加解密规则**：

- **密钥派生**：`enc_key = HKDF-SHA256(ikm = cluster_key[32], salt = salt[32], info = b"sm-sync-bundle-v1")`，输出 32 字节，使用完毕立即 `zeroize`。
- **AAD**：整个 68 字节明文头部 `header[0..68]`（`magic || version || flags || salt || nonce`）作为 AEAD 附加认证数据，任何版本降级、标志位篡改或头部比特翻转均直接认证失败。
- **压缩与防炸弹**：封装时 JSON 序列化 `SyncBundle` 后采用 `flate2` gzip 压缩再加密；解包时先验证 AEAD 标签，再在硬上限（如默认 64 MiB 解压上限）内流式解压，拒绝超限包与未知 flags/version。
- **错误密钥 / 篡改 / 截断**：一律返回认证失败错误，**绝不写入本地 vault**。

---

## 5. 唯一双轨多机互联协议：LAN 加密直连 + `sm hub`

已移除受控机器之间的 `git`、`s3` 与 `direct SSH`（`MachineSshEndpoint` / `sm peer-rpc`）同步与传输实现；受控机器之间统一收敛为两个互补通道（共用 `PEER_RPC_ALLOWLIST` 与 `SME2EE1\0` / `SMSYNC1\0` 端到端加密载荷）：

- **LAN 加密自动发现直连（优先，`lan_enabled = true`）**：局域网内节点直接发现并建立端到端加密 TCP 会话，零中转、低延迟。
- **`sm hub` 零信任中控（异地穿透与离线盲存兜底）**：跨网段 / NAT 穿透与离线设备异步盲存同步。

### 5.1 LAN 加密自动发现与直连（优先）

- **自动发现**：启用 `lan_enabled` 时，受控机在局域网内广播/响应经集群标识派生的非敏感发现信标，不泄露 `cluster_key`、机器名明文列表或 vault 元数据。
- **直连会话**：双端基于 `cluster_key` 完成双向挑战-响应鉴权并建立 `XChaCha20-Poly1305` 加密 TCP 通道（复用 `PeerWireRequest` / `PeerWireResponse` 与 `SME2EE1\0` 封装），无需在受控机之间配置 OpenSSH 地址、端口或私钥。
- **承载能力**：双向密文增量同步（`sync_exchange`）、跨机 `workspace.*`、按机器名无感跨机执行 `sm ssh <machine> -- <cmd>`、流式传文件 `sm transfer put/get <machine>:<path>` 以及外部普通服务器 `via_machine` 借道转发；LAN 不可达时自动回退至 `sm hub`。

### 5.2 `sm hub` 模式（零信任盲存储 + E2EE 反向长连接）

单二进制内嵌 `sm hub serve --listen ...`（生产部署建议前置或内置 TLS/WSS），用于处于 NAT / 异地多网段、无法直连的受控机器互通。

#### 零信任与 v2 传输层安全（`HUB_PROTOCOL_VERSION = 2`）

- `sm hub` **仅持有**接入鉴权 Token（`smhub1_`，用于防未授权公网滥用）和不可逆的集群标识 `cluster_id = hex(SHA256(b"sm-cluster-id-v1" || cluster_key))`。
- `sm hub` **绝不持有** `cluster_key`、vault 主口令、恢复密钥或 `master_key`。
- **双向挑战-响应认证（v2）**：服务端发送 32 字节 `server_nonce`；客户端生成独立 32 字节 `client_nonce` 并计算 `sm/hub/client-auth-v2` HMAC-SHA256 绑定角色/集群/机器信息；服务端验证通过后返回 `sm/hub/server-auth-v2` HMAC-SHA256 证明自身持有同一 `HubAuthToken`，彻底防范伪造 Hub 劫持与明文令牌传输。
- **全连接 AEAD 会话加密**：握手完成后双方经 RFC 5869 HKDF-SHA256（`sm/hub/transport-session-v2`）派生独立方向密钥 `c2s_key` / `s2c_key`，后续所有控制帧、盲存储帧、隧道中继帧均采用 `XChaCha20-Poly1305` AEAD 加密并绑定 `sm/hub/frame-v2:{dir}:{seq}` 防篡改与重排；业务跨机 RPC 载荷在此之上继续叠加基于 `cluster_key` 的 `SME2EE1\0` 端到端加密。
- **盲存储退役包 GC**：同步客户端经加密通道提交 `SyncPrune` 清理已退役机器的远端孤儿 `.smsync` 包，并在 `HubSyncReport.pruned_bundles` / `SyncPeerReport.pruned_bundles` 回报。

#### 1. 盲存储同步端点（HTTP/REST over TLS）

- `GET /v1/clusters/{cluster_id}/bundles`：列出集群内各 `machine_id` 的密文包摘要（`machine_id`、`etag`/`sha256`、`updated_at`、`size_bytes`）。
- `GET /v1/clusters/{cluster_id}/bundles/{machine_id}`：下载对应 `SMSYNC1\0` 原始密文字节流。
- `PUT /v1/clusters/{cluster_id}/bundles/{machine_id}`：上传本机 `SMSYNC1\0` 密文包（带包大小硬上限校验）。

#### 2. E2EE 反向长连接实时转发（WSS / TLS）

- **出站注册**：受控机器 daemon 主动向 `sm hub` 建立出站 WebSocket（`wss://.../v1/clusters/{cluster_id}/ws`），携带接入 Token（来自 `auth_token_secret`）与本机 `machine_id`；支持心跳保活与指数退避自动重连，无需暴露本机任何入站端口。
- **端到端加密转发信封（`HubRelayFrame`）**：
  ```json
  {
    "version": 1,
    "cluster_id": "<hex-sha256>",
    "request_id": "<uuid-v4>",
    "kind": "request | response | stream_chunk",
    "from_machine": "m_aaa",
    "to_machine": "m_bbb",
    "timestamp_ms": 1797776562000,
    "salt": "<base64-32B>",
    "nonce": "<base64-24B>",
    "ciphertext": "<base64-aead>"
  }
  ```
- **密码学绑定**：
  - `frame_key = HKDF-SHA256(ikm = cluster_key, salt = salt, info = b"sm-peer-rpc-v1" || from_machine || "|" || to_machine || "|" || request_id)`。
  - `AAD = canonical(version || cluster_id || request_id || kind || from_machine || to_machine || timestamp_ms)`。
  - 明文载荷为 JSON 编码的 `PeerRpcRequest` / `PeerRpcResponse`（或借道 transfer 加密数据块），经 XChaCha20-Poly1305 加密后填入 `ciphertext`。
- **防重放与完整性**：接收端验证 `|now - timestamp_ms| <= 300_000`（±5 分钟窗口）并在内存 LRU 缓存中拒绝重复 `(from_machine, request_id, kind)`；`sm hub` 仅按 `(cluster_id, to_machine)` 盲转发，无法窥探或伪造任何命令、代码片段或传输数据。

---

## 6. 工作区多层沙箱与高危命令拦截规范

### 6.1 与 `use.transfer` 的边界

- **`use.transfer`**：用于大文件、压缩包、日志归档、编译产物等路径级传输；支持本机与外部服务器（及借道）；**文件正文严禁经 RPC/MCP 进入模型上下文**。
- **`workspace.*`**：仅用于受控机器上经人 `sm workspace add` 授权的代码工作区目录；仅处理受限 UTF-8 源码文本与受控开发命令；遇到含 NUL 字节的二进制文件直接拒绝并提示改用 `use.transfer`。

### 6.2 文件原语契约

所有 `workspace.*` 方法均接受可选 `machine` 参数（省略或为本机时本地执行，指定他机时经 `PeerTransport` 转发至目标受控机执行），全部返回内容均经已知 secret `redact_str` 脱敏：

| 方法 | 核心参数 | 核心行为与限制 |
|------|----------|----------------|
| `workspace.list` | `machine?` | 返回受控机已授权工作区列表（`name`、`mode`、`description`；Agent 可见，不回传敏感外部路径信息） |
| `workspace.ls` | `machine?`, `workspace`, `path?`, `max_depth?`, `max_entries?` | 返回 `{ path, kind: "file"\|"dir"\|"symlink", size_bytes, blocked_sensitive }`；绝不跟随指向工作区外的软链接递归 |
| `workspace.search` | `machine?`, `workspace`, `query`, `subpath?`, `glob?`, `max_results?`, `context_lines?` | 优先调系统 `rg --no-config --color=never --line-number`，无 `rg` 自动降级纯 Rust 搜索；跳过 `.git/`、二进制、超大文件及敏感黑名单文件；匹配文本再经路径守卫复查与 `redact` 脱敏 |
| `workspace.read` | `machine?`, `workspace`, `path`, `start_line?`, `end_line?`, `max_bytes?` | 默认单次上限 **256 KiB**、**400 行**（硬上限 **1 MiB**）；检测含 NUL 字节直接返回 `invalid_params`（引导走 `use.transfer`）；返回 `{ path, content, start_line, end_line, total_lines, truncated, sha256 }` |
| `workspace.edit` | `machine?`, `workspace`, `path`, `old_text`, `new_text`, `replace_all?` | `readonly` 返回 `policy_denied`；`old_text` 为空返回 `invalid_params`；匹配 0 次返回 `not_found`；`!replace_all` 且匹配 >1 次返回 `workspace_conflict`；同目录随机临时文件写入并保留权限后原子 `rename`；返回 `{ path, replacements, sha256 }`（不回传全文） |
| `workspace.write` | `machine?`, `workspace`, `path`, `content`, `create_dirs?`, `overwrite?` | `readonly` 返回 `policy_denied`；`!overwrite` 且目标已存在返回 `workspace_conflict`；创建父目录时逐级验证非软链接逃逸；原子写入并返回 `{ path, bytes_written, sha256 }` |
| `workspace.exec` | `machine?`, `workspace`, `cwd?`, `command[]` \| `script`, `env?`, `timeout_ms?`, `max_output_bytes?` | `command` 与 `script` 互斥；经四层纵深沙箱执行，返回 `{ exit_code, stdout, stderr, timed_out, truncated, redacted, sandbox_backend }` |

### 6.3 四层纵深安全防线

#### 层 0：路径规范化与敏感路径硬黑名单（所有档位强制生效）

1. **路径逃逸守卫**：
   - 工作区 `root` 必须 `canonicalize` 为真实目录。
   - 拒绝空路径、含 NUL 字符的路径。
   - 已存在路径：`canonicalize(target)` 必须满足 `starts_with(&canonical_root)`。
   - 待创建新路径：向上定位最近已存在祖先目录并 `canonicalize` 确认位于 `canonical_root` 内，剩余未创建路径段严禁含 `..` 或 `.`，写入前逐级核验沿途不存在指向工作区外的 symlink。
2. **目录级硬黑名单（所有档位拒绝读写与列举内容）**：
   - `$SM_HOME`
   - `$HOME/.sm`、`$HOME/.ssh`、`$HOME/.aws`、`$HOME/.kube`、`$HOME/.gnupg`、`$HOME/.config/gcloud`、`$HOME/.docker`
   - 工作区内部 **`.git/hooks`**（严禁写入/创建/修改）与 **`.git/config`**（严禁写入；若只读亦经全量脱敏）
3. **文件名敏感规则（不区分大小写，所有档位拒绝读写与检索）**：
   - `.env` 及所有 `.env.*`（**仅豁免** `.env.example`、`.env.sample`、`.env.template`）
   - 扩展名：`.pem`、`.key`、`.p12`、`.pfx`、`.kdbx`、`.smpkg`
   - 私钥文件名：`id_rsa*`、`id_ed25519*`、`id_ecdsa*`、`id_dsa*`（**仅豁免** `.pub` 后缀公钥文件）

#### 层 1：三级权限档位、静态命令拦截与环境变量净化

- **环境变量净化（所有档位）**：调用方传入的 `env` 强制剥离并拒绝危险动态加载器与劫持变量：`LD_PRELOAD`、`LD_LIBRARY_PATH`、`LD_AUDIT`、`DYLD_INSERT_LIBRARIES`、`DYLD_LIBRARY_PATH`、`DYLD_FRAMEWORK_PATH`、`BASH_ENV`、`ENV`、`PROMPT_COMMAND`、`ZDOTDIR`。
- **`readonly` 档位**：
  - 拒绝 `workspace.edit`、`workspace.write`；
  - `workspace.exec` 拒绝任意多行 `script`，仅允许 `command[]` argv 白名单：`ls`、`pwd`、`stat`、`wc`、`head`、`tail`、`cat`、`rg`、`grep`、`find`（拒绝含 `-exec`、`-execdir`、`-ok`、`-okdir`、`-delete`、`-fprint`、`-fprintf`、`-fls` 参数）、`git`（仅允许首个非 flag 子命令为 `status`、`diff`、`log`、`show`、`branch`（无 `-d`/`-D`/`-m`/`-M`/`-f`）、`tag`（无 `-d`/`-f`）、`rev-parse`、`ls-files`、`grep`、`blame`）；
  - 校验传入路径参数不得命中敏感路径黑名单。
- **`workspace-dev` 档位（默认）**：
  - 对 `command[]` argv 与 `script` 词法/特征做双重静态拦截：
    - 提权与系统级破坏：`sudo`、`su`、`doas`、`pkexec`、`chown`、`chroot`、`mount`、`umount`、`mkfs*`、`fdisk`、`dd`、`shutdown`、`reboot`、`halt`、`launchctl`、`systemctl`、`crontab`；
    - 破坏性 Git 操作：`git push` 含 `-f` / `--force` / `--force-with-lease`、`git reset --hard`、`git clean` 含 `-f` / `--force`；
    - 递归越权调用 `sm`：`sm get`、`sm migrate`、`sm lock`、`sm unlock`、`sm machine init|join|rm`、`sm workspace add|rm`。
- **`full` 档位**：
  - 仅由人显式配置启用，放宽工作区外写入与普通开发命令拦截，但**仍强制执行**：文件原语的敏感路径硬黑名单、禁止代理 `secret.get`、危险环境变量过滤与输出全量 `redact` 脱敏。

#### 层 2：OS 内核级隔离（macOS Seatbelt & Linux Bubblewrap）

每次 `workspace.exec` 在系统临时目录创建独占私有目录 `exec_tmp_dir`（`0700`），设置子进程 `TMPDIR`/`TMP`/`TEMP` 指向该目录，执行完毕无论成功失败由 RAII Guard 无条件递归清理。

- **macOS（`/usr/bin/sandbox-exec` Seatbelt）**：
  - `readonly` 与 `workspace-dev` 默认强制启用（`require_os_sandbox = true`）。
  - 所有注入 SBPL 规则的路径必须先 `canonicalize`（规避 macOS `/var` → `/private/var`、`/tmp` → `/private/tmp` 软链接导致的规则失配）并对 `\` 与 `"` 做转义。
  - 基线策略：
    - `(version 1)`、`(allow default)`、`(deny file-write*)`；
    - `workspace-dev` 放行 `(allow file-write* (subpath "<canonical_workspace>"))`，同时显式叠加 `(deny file-write* (subpath "<canonical_workspace>/.git/hooks") (literal "<canonical_workspace>/.git/config"))`；
    - `workspace-dev` 放行位于 `$SM_HOME` 之外且通过防软链接校验的**隔离持久化构建缓存根**（映射 `XDG_CACHE_HOME`/`NPM_CONFIG_CACHE`/`PIP_CACHE_DIR`/`UV_CACHE_DIR`/`GOCACHE`/`PYTHONPYCACHEPREFIX`，校验失败自动回退单次临时缓存），并对安全可用的 `CARGO_HOME` 仅定向放行包缓存写，同时内核显式拒绝写 `$CARGO_HOME/bin`、`config*`、`credentials*` 并拦截 Cargo 构建劫持环境变量；
    - 放行独占临时目录与标准伪设备写：`(allow file-write* (subpath "<canonical_exec_tmp>") (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (literal "/dev/dtracehelper"))`；
    - 内核层封锁敏感目录读：对 `$SM_HOME`、`~/.sm`、`~/.ssh`、`~/.aws`、`~/.kube`、`~/.gnupg`、`~/.config/gcloud`、`~/.docker`（已存在路径 canonicalize + 原展开路径双保险）施加 `(deny file-read* (subpath "..."))`。
- **Linux（`bwrap` Bubblewrap）**：
  - 构建隔离参数：`bwrap --ro-bind / / --dev /dev --proc /proc` + 工作区挂载（`workspace-dev` 使用 `--bind <canonical_workspace> <canonical_workspace>`，`readonly` 使用 `--ro-bind`）+ `.git/hooks` / `.git/config` 只读重挂载保护 + `--bind <exec_tmp_dir> /tmp` + 挂载隔离持久化构建缓存（并对 `$CARGO_HOME/bin` 与 `config*` 施加只读保护）+ 对存在的敏感目录施加 `--tmpfs <dir>` 遮蔽使其在沙箱内完全不可见 + `--die-with-parent`。
  - 未安装 `bwrap` 时：默认 `require_os_sandbox = true` 直接返回 `policy_denied`；仅在本地策略显式配置允许降级时回退应用层策略并在响应 `sandbox_backend` 标注 `"policy-only"`。
- **Windows**：遵循仓库 Windows 延期策略，前期标记 `"policy-only"`（应用层四重校验仍全量生效），真实 Windows 内核级隔离纳入后续 Windows 恢复扩展。

#### 层 3：异步超时强杀、输出截断与全量脱敏

- 统一超时控制（默认 60s，可配上限），超时向子进程组发送终止信号并确保无僵尸进程。
- stdout/stderr 独立字节截断上限（默认与 `use.run` 一致），截断时响应 `truncated: true`。
- 若所在受控机处于 unlocked 状态，收集当前 vault 已注册 secret 值（与本次操作上下文相关及全量已知 secret 脱敏集合），通过 `redact_bytes` / `redact_str` 替换为 `[REDACTED]` 并标注 `redacted: true`。

---

## 7. 按机器名无感跨机执行、流式传输与外部借道触达（`via_machine`）

### 7.0 受控机器无感直达契约

- **无感跨机命令执行**：`sm ssh <machine> -- <cmd>` 当 `<machine>` 匹配集群名册中的受控机器名时，自动经 LAN 加密直连（优先）或 `sm hub` 反向长连接（兜底）转发执行受控命令并返回脱敏输出，免配 OpenSSH 端点与私钥。
- **受控机器流式传文件**：`sm transfer put <local> <machine>:<path>` / `sm transfer get <machine>:<path> <local>` 在受控机器间通过 E2EE 分块流式传输文件，不经第三方明文中转、不向 RPC/MCP 响应暴露文件正文。

### 7.1 外部借道路由解析优先级

对于针对外部普通目标的 `use.ssh`、`use.transfer`、`use.http`：

1. 请求参数显式指定 `via`:
   - `via == "local"` 或指向本机 `machine_id`/`name`：本机直接执行；
   - `via == "<peer_name_or_id>"`：从共享名册 `vault/machines/` 解析目标受控机并转发。
2. 请求未指定 `via` 且调用了 `SshProfile`：若 `profile.via_machine` 非空且不指向本机，自动借道该受控机。
3. 均未指定：本机直接执行。

### 7.2 各类借道执行语义

- **`use.ssh`（via 机器 B）**：
  - 机器 A 校验基本参数与目标受控机存在于集群名册，经 `PeerTransport` 转发 `PeerRpcRequest`（保留原 `principal`、`profile`/ad-hoc ref、`command`/`script`、`hop_count: 1`）。
  - 机器 B 验证自身已本地 `unlock`、校验本机策略后，用机器 B 本地同步的同源 vault 解密凭据并发起 OpenSSH 连接外部目标；仅将脱敏后的 `exit_code`/`stdout`/`stderr` 返回给 A。
- **`use.http`（via 机器 B）**：
  - 机器 A **不展开**请求头/体中的 `{{secret:name}}` 占位符，将模板原样经加密通道转发给 B；
  - 机器 B 在本地校验 HTTP host allowlist、展开 `{{secret:name}}` 并发起 HTTP 请求，响应体截断并脱敏后返回给 A。
- **`use.transfer`（via 机器 B，路径级中转清理规则）**：
  - **铁律**：文件正文仅在机器 A 文件系统 ↔ 加密 Peer 流 ↔ 机器 B 私有中转目录 ↔ 外部目标之间流动，**绝不进入 RPC/MCP 响应给模型**。
  - **方向 `put`（A 本机路径 → B 私有中转 → 外部目标）**：
    1. A 校验本地路径策略与大小上限，读取本机文件分块经 `PeerTransport` 加密流写入 B 的独占私有中转目录 `$TMP/sm-relay-<uuid>/`（权限 `0700`，B 端同步校验 `max_bytes` 上限）；
    2. B 复用本机 `use.transfer`（OpenSSH `scp` + ASKPASS / IdentityFile / ProxyJump）将中转文件推送至外部目标；
    3. B 通过 RAII Drop Guard **无论成功、失败、超时还是连接中断，立即递归删除中转目录**；
    4. 仅返回 `{ exit_code, bytes, sha256, stderr_redacted, duration_ms }`。
  - **方向 `get`（外部目标 → B 私有中转 → A 本机路径）**：
    1. B 校验大小上限，从外部目标拉取文件至独占 `0700` 中转目录；
    2. 经 `PeerTransport` 加密流写入 A 侧目标父目录的随机临时文件，完整校验后原子 `rename` 到 A 的 `local_path`；
    3. B 端 RAII Guard 立即清理中转目录，A 端失败路径同步删除未完成临时文件；
    4. 仅返回路径级摘要。

### 7.3 防环与双侧审计

- **防环（`max_hops = 1`）**：跨机请求帧固定携带 `hop_count`（首次发起设为 `1`）。受控机 B 收到 `hop_count >= 1` 的请求时，**禁止再次借道其他受控机**（即使 B 上某 Profile 配置了 `via_machine` 指向 C 或 A，在已跨机上下文中必须直接返回 `policy_denied`，杜绝 `A → B → A` 或隐式多跳反射）。
- **准入限制**：仅允许借道已登记在 `vault/machines/` 中的受控机器，拒绝未准入主机。
- **双侧审计**：
  - 发起机 A 审计：`principal`、`method`、`profile`、`via_machine: B`、`result`；
  - 执行机 B 审计：`principal`、`from_machine: A`、`method`、`profile`、`target_host`、`result`（`transfer` 另含方向、路径与字节数，无正文、无明文秘钥）。

---

## 8. RPC / MCP / CLI 契约增量与错误码

### 8.1 新增 RPC 方法与权限矩阵

| RPC 方法 | human | agent | 说明 |
|----------|:-----:|:-----:|------|
| `machine.list` | ✅ | ✅ | 列出集群受控机器元数据（无 `cluster_key`/明文） |
| `machine.init` / `machine.join` / `machine.rm` | ✅ | ❌ | 受控机器准入、集群密钥初始化与注销（CLI/human 专属） |
| `workspace.list` | ✅ | ✅ | 列出本机或指定受控机授权工作区（不含敏感路径泄漏） |
| `workspace.ls` / `search` / `read` | ✅ | ✅ | 工作区只读原语（全档位硬黑名单 + 脱敏） |
| `workspace.edit` / `write` | ✅ | ✅ | 工作区受控写入（`readonly` 拒绝；硬黑名单） |
| `workspace.exec` | ✅ | ✅ | 工作区四层沙箱执行 |
| `workspace.add` / `workspace.rm` | ✅ | ❌ | 注册/移除工作区及修改沙箱档位（human 专属） |
| `sync.status` | ✅ | ✅（只读摘要） | 查看同步后端启用状态、`auto_sync_on_change` 与连接摘要（无凭据明文） |
| `sync.run` | ✅ | ✅（按需密文同步） | 触发人类已配置后端的密文拉齐/推送，仅返回无敏感计数的合并与 GC 摘要（不可改配置） |
| `sync.config`（本机 CLI） | ✅ | ❌ | 修改 `$SM_HOME/sync.json` 后端与 `auto on|off` 开关（human 专属） |
| `use.ssh` / `use.transfer` / `use.http`（新增可选 `via`） | ✅ | ✅ | 支持按 `via` 或 Profile 默认 `via_machine` 借道 |

### 8.2 MCP 工具映射增量

MCP 适配器以 `principal = agent` 暴露以下新增工具（并给现有 `use_ssh` / `use_transfer` / `use_http` 增加可选 `via` 参数）：

- `machine_list` → `machine.list`
- `workspace_list` → `workspace.list`
- `workspace_ls` → `workspace.ls`
- `workspace_search` → `workspace.search`
- `workspace_read` → `workspace.read`
- `workspace_edit` → `workspace.edit`
- `workspace_write` → `workspace.write`
- `workspace_exec` → `workspace.exec`
- `sync_now` → `sync.run`（可选 `peer` 参数）
- `sync_status` → `sync.status`

**严禁向 MCP 暴露**：`secret_get`、`machine_init/join/rm`、`workspace_add/rm`、`sync_config`、`hub_*`。

### 8.3 错误码约定（`sm_code` 增量）

复用既有错误码（`locked`、`permission_denied`、`policy_denied`、`not_found`、`invalid_params`、`exec_failed`、`already_exists`、`internal`），按需增补多机与工作区可判别错误码：

| `sm_code` | 含义 |
|-----------|------|
| `peer_unreachable` | 目标受控机离线、SSH 不可达或未连接至 Hub |
| `workspace_conflict` | `workspace.edit` 多处匹配未指定 `replace_all`，或 `workspace.write` 在 `overwrite=false` 时目标已存在 |
| `sync_auth_failed` | `SMSYNC1\0` 信封认证失败（`cluster_key` 不匹配或密文遭篡改）或后端凭据拒绝 |
| `sync_conflict` | 后端存储（如 Git push）并发冲突经重试仍未解决 |

---

## 9. 验收标准与暂不纳入

### 9.1 验收标准

完整验收项以 [SPEC.md §8.8](./SPEC.md#88-多机同步工作区沙箱与借道触达) 与 [MILESTONES-MULTI-MACHINE.md](./MILESTONES-MULTI-MACHINE.md) 各阶段 DoD 为准，且必须同时保持 SPEC §8.1–§8.7 零回归。

### 9.2 暂不纳入

- 多用户团队共享 vault、多集群联邦权限与细粒度团队 RBAC；
- 跨机同步解锁态（自动跨机解密）或中控服务器代管主密钥；
- 完整交互式远程 TTY 终端或远程 IDE / LSP / Debugger 代理；
- 第三方云盘（iCloud/Dropbox/OneDrive）裸目录同步。
