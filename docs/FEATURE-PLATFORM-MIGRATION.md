# Feature：三平台支持与安全迁移

**状态：已评审，作为 0.2.0 平台扩展的功能设计**
**权威来源：[SPEC.md](./SPEC.md)**
**实施依据：[IMPLEMENTATION-PLATFORM-MIGRATION.md](./IMPLEMENTATION-PLATFORM-MIGRATION.md)**

本文定义 macOS、Linux、Windows 三平台一致能力，以及使用独立迁移密钥的安全迁移包。本文不替代 SPEC；实现、验收和 Review 与 SPEC 冲突时，必须先修订 SPEC。

## 1. 目标

- macOS、Linux、Windows 均可运行同一套 `sm` CLI、daemon、RPC 和 MCP 语义。
- 三个平台均覆盖 SPEC §8.1–§8.7，包括 vault、run、SSH/jumps、transfer、HTTP、profile/config、策略和 Agent 权限矩阵。
- macOS/Linux/Windows 之间可以迁移同一份 vault、secret、SSH profile、config profile 和可移植策略。
- 迁移包使用独立的 256-bit 随机迁移密钥做包级加密和完整性保护；迁移密钥不复用 vault 主密码或恢复密钥。
- 保持现有 vault 条目格式兼容；迁移包格式与 vault 格式分别版本化。

## 2. 威胁模型与安全边界

### 2.1 本 feature 保护什么

- 迁移包单独丢失时，没有迁移密钥不能解密包内业务内容。
- 错误迁移密钥、包头篡改、payload 篡改、截断和重排必须在写入目标 `SM_HOME` 前失败。
- Agent RPC/MCP 不提供迁移方法，也不得获得迁移密钥、vault 密码或恢复密钥。
- Windows 本地 RPC 必须拒绝远程客户端和其他普通本地用户，并避免可预测 Named Pipe 被抢占后窃取 token。

### 2.2 本 feature 不声称保护什么

- 已取得 human 权限且 vault 已解锁的人主动导出数据。
- 对 `SM_HOME` 有直接读权限的进程复制原始密文 vault。迁移密钥保护的是迁移包，不是本机数据防拷贝机制。
- 本机 root、Windows 管理员，或与用户同权限的任意恶意进程。
- config profile 中由用户自行保存的平台绝对路径或外部服务地址天然可跨平台使用。

导出授权与包加密是两个职责：human 身份和 unlocked 状态授权导出；迁移密钥负责包级加密、完整性校验和导入能力。

## 3. 平台支持矩阵

| 能力 | macOS | Linux | Windows |
|---|---|---|---|
| CLI / vault CRUD / passwd / audit | 现有基线 | PM1 | PM2 |
| daemon 本地 RPC | Unix Domain Socket | Unix Domain Socket | Named Pipe |
| principal / token / MCP | 现有基线 | PM1 | PM2 |
| `use.run` / `use.http` | 现有基线 | PM1 | PM2 |
| SSH remote command / jumps | 系统 OpenSSH | 系统 OpenSSH | OpenSSH for Windows |
| `use.transfer` put/get | 系统 `scp` | 系统 `scp` | OpenSSH for Windows `scp` |
| SSH / config profile | 同一 vault 格式 | 同一 vault 格式 | 同一 vault 格式 |
| 安全迁移 package v2 | PM3 升级 | PM3 + PM4 | PM3 + PM4 |
| 完整验收 | PM3 + PM4 | PM1 + PM4 | PM2 + PM4 |

Windows 的 RPC 方法名、JSON schema、principal 权限矩阵与 Unix 完全一致；仅本机 transport、路径、权限和进程控制 adapter 不同。

## 4. 平台设计要求

### 4.1 路径与本机状态

- macOS/Linux 默认：`$HOME/.sm`。
- Windows 默认：`%USERPROFILE%\.sm`。
- 三个平台都支持 `SM_HOME` 覆盖；测试必须使用临时 `SM_HOME`。
- vault 内不得保存 sm 自身生成的源机器绝对运行时路径。
- `runtime/` 只存 session、token、PID、lock、RPC endpoint descriptor 等本机状态，绝不进入迁移包。
- Windows 下 vault、runtime、临时目录和迁移 staging 不得是 reparse point；Unix 下不得跟随非预期 symlink。

### 4.2 本地 RPC

- macOS/Linux：`$SM_HOME/runtime/smd.sock`，由 `0700` runtime 目录和仅当前用户可访问的 socket 保护。
- Windows：`\\.\pipe\sm-<user-id>-<random-endpoint-id>`。
- Windows endpoint id 使用至少 128-bit CSPRNG 生成，写入仅当前用户可读的 `runtime/rpc-endpoint.json`；不得只由 `SM_HOME` 或用户名可预测地派生。
- Named Pipe 使用 protected DACL，仅允许当前用户 SID 和 `SYSTEM`；关闭继承，设置 `PIPE_REJECT_REMOTE_CLIENTS` 和 first-instance 语义。
- Windows 客户端在发送 bearer token 前，必须校验 pipe server PID、server 用户 SID 和实际可执行文件身份；之后再执行 `rpc.hello` 与 API/build 兼容性校验。
- 三个平台都保留 human/agent token 校验；本机 transport 不能替代 principal 鉴权。

### 4.3 私有文件与临时材料

- Unix 使用目录 `0700`、敏感文件 `0600` 和当前 uid 所有权检查。
- Windows 使用 protected DACL，仅允许当前用户 SID 和 `SYSTEM`；不得把 Unix mode bit 当成 Windows 安全实现。
- session、token、迁移 key file、迁移 staging、SSH 临时私钥和 ASKPASS 材料必须通过统一 private filesystem interface 创建。
- 所有敏感写入使用同目录随机临时文件、flush/必要时 sync、原子 replace，并在失败路径清理。
- key file 必须是普通文件、不得是 symlink/reparse point；权限不安全时拒绝读取。

### 4.4 SSH 与 transfer

- 执行后端继续使用系统 `ssh` / `scp`，不复制第二套 SSH 认证逻辑。
- macOS/Linux 默认使用 `$HOME/.ssh/known_hosts`。
- Windows 默认使用 `%USERPROFILE%\.ssh\known_hosts`。
- `SM_KNOWN_HOSTS` 可覆盖默认路径；它是目标机本地配置，不进入迁移包。
- profile 中只保存 secret 引用；host、user、port、jumps 和 host-key 策略跨平台保持相同语义。
- 迁移不包含源机器的 `known_hosts`、系统 OpenSSH 配置或环境变量。

## 5. 安全迁移设计

### 5.1 密钥职责

| 密钥 | 用途 | 是否随包保存 |
|---|---|---|
| vault 主密码 / 恢复密钥 | 导入后解锁 vault | 否 |
| 迁移密钥 | package v2 加密、认证和导入 | 否 |

- 迁移密钥为 32 字节 CSPRNG，文本格式为 `smk1_` 前缀加 RFC 4648 Base32（无 padding）。
- 迁移密钥不是低熵口令；v2 使用 HKDF-SHA-256 做上下文隔离，不使用由包头控制成本的密码 KDF。
- 派生密钥和迁移密钥用后必须 zeroize，不得进入日志、audit、错误信息或崩溃上下文。

### 5.2 CLI 输入

- 交互式 export 默认生成一次性迁移密钥；只有 package 原子安装成功后才在 TTY 完整显示一次。
- export 可使用 `--migration-key-file <path>` 读取预先安全保存的迁移密钥。
- import 通过隐藏输入读取迁移密钥，或使用同一 `--migration-key-file`。
- `sm migrate keygen <path>` 可原子创建权限合格的 key file，目标已存在时拒绝覆盖。
- 非 TTY export/import 不得打印或读取普通 stdin 中的 key，必须使用 private key file。
- 自动化仅允许权限合格的 key file；禁止 `--key <明文>`、环境变量明文和普通 argv 明文。
- key file 路径可以进入 argv，但 key file 内容不得进入 argv。

### 5.3 Package v2 envelope

v2 使用 `.smpkg`，压缩发生在加密前，外层不是 `tar.gz`：

```text
magic: "SMMIGR2\0"
header_length: u32 big-endian
header_json: UTF-8 bytes
encrypted_stream: authenticated chunks
```

`header_json` 至少包含：

- `package_format_version`；
- `vault_format_version`；
- `kdf`、随机 salt 和 key context；
- `cipher`、stream 算法和随机 stream nonce；
- `compression`、chunk size 和预期 payload 大小；
- `source_platform` 与创建时间等非敏感元数据。

magic、header length 和 header 原始字节必须作为每个加密 chunk 的 AAD。解析器在密钥派生前先校验 magic、header 长度、算法 allowlist、chunk size 和文件大小硬上限；任何未知算法或超限参数直接拒绝。

外层会暴露 package/vault version、算法、源平台、创建时间和大致 payload 大小；这些被定义为可接受的非敏感迁移元数据，secret/profile/policy/audit 内容仍必须全部加密。

### 5.4 Payload 内容

默认包含：

- `config.toml`；
- `vault/manifest.json`；
- `vault/master.wrap`；
- `vault/entries/`；
- `vault/profiles/`；
- `vault/policy.json`；
- payload manifest 与版本标记。

默认不包含：

- `runtime/` 全部内容；
- `known_hosts`、系统 OpenSSH 配置和环境变量；
- daemon endpoint、PID、lock、human/agent token 和解锁 session；
- `audit.log`。只有 human 显式使用 `--include-audit` 时才包含，并提示可能含主机名、路径和操作元数据。

policy 和 config profile 原样迁移。已知结构字段（如 `transfer.local_path_prefixes`）出现源平台绝对路径时，import 必须逐项 warning，且不得静默放宽策略；不匹配的路径 allowlist 保持安全拒绝。config profile 是任意 JSON，跨平台 import 时统一提示用户复核其中可能存在的路径，sm 不猜测任意字符串是否为路径。

### 5.5 Export 与 import

Export：

1. 仅 human CLI 提供；Agent RPC/MCP 无对应方法。
2. vault 必须已初始化且当前 human session 已解锁。
3. 导出目标必须位于 `SM_HOME` 之外；取得与 vault/profile/policy/config/passwd 写操作共用的跨进程快照锁。
4. 在锁内按 allowlist 复制出一致的私有 payload staging；快照完成后释放锁，再压缩和加密，避免长时间阻塞正常写操作。
5. 使用迁移密钥加密到目标目录的随机临时文件。
6. 完成认证 stream、flush 和校验后原子 rename；失败删除临时文件。

Import：

1. 目标 `SM_HOME` 必须不存在，或是经 private filesystem interface 验证为当前用户私有、无 symlink/reparse point 的空目录。
2. 取得 daemon/import 排他锁，拒绝 symlink/reparse point 和并发 import。
3. 在目标同一父目录创建随机私有 staging。
4. 先完整验证 envelope 和所有加密 chunk，再解析内部归档。
5. 归档只允许 regular file/directory；拒绝绝对路径、`..`、link、device、重复路径、Windows ADS/保留名和大小写碰撞。
6. 对总大小、单文件大小和条目数量执行硬上限。
7. 校验 package/vault 版本、必需文件和 payload manifest 后，整目录原子 rename 到目标 `SM_HOME`。
8. import 成功前在 staging 中创建目标机 runtime 和全新 token；vault 保持 locked，RPC endpoint 在第一次启动 daemon 时生成；失败不得留下可识别为已初始化的 vault。

### 5.6 Legacy v1

- v1 是“无包级加密”的旧 tar.gz，但其 vault entry 和 `master.wrap` 仍是密文，不得描述为明文包。
- `sm migrate import` 不静默导入 v1，而返回 `legacy_package_requires_conversion`。
- 提供 `sm migrate convert-v1 <old.tgz> <new.smpkg>`：在私有 staging 中解析 v1，要求原 vault 密码或恢复密钥成功解锁，并验证每个密文 entry 与结构化元数据后，再使用新的迁移密钥生成 v2。
- v1 没有 package 级认证，转换只能验证归档安全性、vault 可解锁性和现有密文的认证标签，不能证明 plaintext profile/policy/config 的来源；只应转换来自可信保管链的 v1 包，并向 human 明确提示这一限制。
- 用户仍持有原 vault 时，优先使用新版本直接重新 export。

## 6. 验收标准

### 6.1 平台能力

- Linux 和 Windows 分别通过 SPEC §8.1–§8.7，而不是只验证 build 或 RPC hello。
- 三个平台均验证 init/unlock/CRUD、run、SSH 直连+jumps、transfer put/get、HTTP、profile/config、policy、audit、daemon、RPC、MCP 和 principal 权限矩阵。
- Windows 额外验证 Named Pipe 防远程、防其他用户、防抢占及 token 在 server 身份校验前不发送。

### 6.2 迁移安全

- macOS/Linux/Windows 三个平台各自 round-trip 通过，六个跨平台方向全部通过。
- 正确迁移密钥可导入；错误密钥、篡改 header/payload、截断、重排、超限包和 v1 直接导入均拒绝。
- 任一失败路径都不产生已初始化目标 vault，不覆盖非空目标，不遗留迁移密钥或明文 staging。
- package 解密前看不到 secret、私钥、profile 数据、policy 或 audit 内容；解密后的内部归档仍不得出现 secret 明文或私钥 PEM，因为这些数据保持 vault 层加密。
- 导入后必须使用原 vault 主密码或恢复密钥解锁，且 SSH/profile/config/secret 引用保持一致。

## 7. 暂不纳入

- 多用户团队共享 vault、云同步或远程迁移服务。
- Windows Service、Linux systemd 和 macOS launchd 之外的系统服务产品化。
- 交互式 SSH TTY、端口转发和完整 SFTP 会话。
- 自动迁移 `known_hosts`、系统 OpenSSH 配置或任意平台环境变量。
- 防止同一 OS 用户权限下的任意恶意进程读取本地文件或内存。
