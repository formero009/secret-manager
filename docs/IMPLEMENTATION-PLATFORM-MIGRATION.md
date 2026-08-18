# 三平台支持与安全迁移实施方案

**状态：0.2.0 实施基线**
**需求来源：[SPEC.md](./SPEC.md)、[FEATURE-PLATFORM-MIGRATION.md](./FEATURE-PLATFORM-MIGRATION.md)**
**执行看板：[MILESTONES-PLATFORM.md](./MILESTONES-PLATFORM.md)**

本文是后续实现的直接依据。代码提交、测试和验收按 PM1 → PM5 推进；若实现需要改变本文定义的外部行为、安全边界或包格式，必须先修订 SPEC 和本文。

## 1. 当前基线与完成定义

### 1.1 当前基线

- 当前分支已完成 macOS 0.1.x 主线，包括 vault、daemon/UDS、run、SSH/jumps、transfer、HTTP、profile/config、policy、MCP 和 v1 迁移包。
- 代码仍有多处 `std::os::unix`、Unix socket、Unix mode、signal 和 `HOME` 直连，Windows 不能构建。
- 当前 v1 迁移包是未做包级加密的 tar.gz；entry 和 `master.wrap` 仍由 vault 主密钥体系加密。
- 当前 `MigrateManifest.format_version` 混用了 package version 与 vault version，必须在 v2 拆分。

### 1.2 完成定义

只有同时满足以下条件，才算三平台工作完成：

1. macOS、Linux、Windows 均通过 SPEC §8.1–§8.7。
2. 三个平台的 RPC 方法名、schema、principal 权限和错误语义一致。
3. package v2 在三平台各自 round-trip 和全部六个跨平台方向通过。
4. v1 有明确、可验证的数据恢复路径。
5. Windows Named Pipe、DACL、临时文件和 server 身份校验通过安全负向测试。
6. README、安装文档和发布说明只宣称已经验收的能力。

## 2. 总体架构

```text
CLI / MCP
   │
   ├── MigrationCli ───────────────► MigrationPackage
   │                                  │ envelope / archive / legacy
   │                                  ▼
   │                               PrivateFs
   │
   └── RpcClient ─► LocalRpcTransport ◄─ RpcServer
                         │
              UnixSocketAdapter / NamedPipeAdapter

Vault / Session / Profile / AuthToken / SSH temp
                         │
                         ▼
                     PrivateFs
                UnixAdapter / WindowsAdapter

Daemon lifecycle ─► ProcessControl
                   UnixAdapter / WindowsAdapter
```

设计原则：

- 平台差异只出现在 adapter 内，调用方只依赖小 interface。
- `MigrationPackage` 是深模块：调用方只提供路径、迁移密钥和选项，不接触 tar、压缩、AEAD、staging 或版本判断。
- 测试以 module interface 为测试面；不得为了测试把内部 nonce、ACL helper 或 tar parser 暴露成公共 interface。
- macOS 与 Linux 共用 Unix adapter；Windows 使用独立 adapter。两个真实 adapter 证明这些 seam 是必要的。

## 3. Module、interface 与代码位置

| Module | 建议位置 | 外部 interface | Adapter / implementation |
|---|---|---|---|
| `PlatformPaths` | `crates/sm-core/src/platform/paths.rs` | 默认 SM_HOME、known_hosts、runtime 路径 | Unix / Windows cfg implementation |
| `PrivateFs` | `crates/sm-core/src/platform/private_fs.rs` | 私有目录、原子私有写、私有临时文件、权限校验、原子目录安装 | Unix mode/uid；Windows DACL/reparse |
| `LocalRpcTransport` | `crates/sm/src/platform/rpc_transport.rs` | bind、accept、connect、probe、server identity | UDS；Named Pipe |
| `ProcessControl` | `crates/sm/src/platform/process.rs` | singleton lock、spawn detached、is_alive、terminate | flock/signal；Windows file lock/process API |
| `OpenSshEnvironment` | `crates/sm-actions/src/platform_ssh.rs` | ssh/scp 路径、known_hosts、临时 helper 形态 | POSIX shell helper；Windows helper |
| `MigrationPackage` | `crates/sm-core/src/migrate/` | export、import、convert_legacy | envelope、archive、validation、atomic install |
| `MigrationCli` | `crates/sm/src/migration_cli.rs` | CLI key source、TTY UX、human-only guard | prompt / generated key / keygen file |

### 3.1 PrivateFs

建议 interface：

```rust
pub(crate) trait PrivateFs {
    fn ensure_private_dir(&self, path: &Path) -> Result<()>;
    fn atomic_write_private(&self, path: &Path, bytes: &[u8]) -> Result<()>;
    fn create_private_temp(&self, parent: &Path, prefix: &str) -> Result<PrivateTemp>;
    fn validate_private_regular_file(&self, path: &Path) -> Result<()>;
    fn acquire_lock(&self, path: &Path) -> Result<PrivateLock>;
    fn atomic_install_dir(&self, staging: &Path, target: &Path) -> Result<()>;
}
```

要求：

- `PrivateTemp` 和 `PrivateLock` 使用 RAII；Drop 必须做尽力清理/解锁。
- 原子写临时文件名必须随机，不能继续使用固定 `.tmp` 或固定 `.sm-import-stage`。
- Unix adapter 校验 owner uid，目录 `0700`、文件 `0600`。
- Windows adapter 创建 protected DACL，仅允许当前用户 SID 和 `SYSTEM`，并拒绝 reparse point。
- Vault、session、token、profile、migration、SSH temp 逐步迁移到此 interface，删除重复权限 helper。

### 3.2 LocalRpcTransport

建议 interface：

```rust
pub(crate) enum RpcEndpoint {
    UnixSocket(PathBuf),
    WindowsPipe { name: String, descriptor: PathBuf },
}

pub(crate) trait LocalRpcTransport {
    type Listener;
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    async fn bind(&self, paths: &SmPaths) -> Result<(RpcEndpoint, Self::Listener)>;
    async fn accept(&self, listener: &mut Self::Listener) -> Result<Self::Stream>;
    async fn connect(&self, endpoint: &RpcEndpoint) -> Result<Self::Stream>;
    fn probe(&self, endpoint: &RpcEndpoint) -> Result<ServerIdentity>;
}
```

`daemon.rs` 和 `rpc_client.rs` 不再直接引用 `UnixListener`、`UnixStream` 或 Named Pipe 类型。

### 3.3 ProcessControl

interface 只暴露 daemon 所需行为：

- 获取单实例锁；
- 后台启动当前二进制；
- 判断 PID 是否存活且属于预期可执行文件；
- 优雅终止，超时后强制终止；
- 清理已确认 stale 的 endpoint descriptor。

不要把 signal 编号、Windows handle 或 `taskkill` 命令暴露给调用方。

### 3.4 MigrationPackage

建议 interface：

```rust
pub struct ExportOptions {
    pub include_audit: bool,
}

pub struct ExportSummary {
    pub package_format_version: u32,
    pub vault_format_version: u32,
    pub bytes_written: u64,
    pub warnings: Vec<MigrationWarning>,
}

pub struct ImportSummary {
    pub source_platform: PlatformId,
    pub warnings: Vec<MigrationWarning>,
}

pub fn export_package(
    paths: &SmPaths,
    dest: &Path,
    key: &MigrationKey,
    options: ExportOptions,
) -> Result<ExportSummary>;

pub fn import_package(
    src: &Path,
    target: &SmPaths,
    key: &MigrationKey,
) -> Result<ImportSummary>;

pub fn convert_legacy_v1(
    src: &Path,
    dest: &Path,
    vault_credential: &VaultCredential,
    migration_key: &MigrationKey,
) -> Result<ExportSummary>;
```

`MigrationKey` 和 `VaultCredential` 都是禁止明文 `Debug` / `Display`、用后 zeroize 的领域类型。调用方不得自行解压、解密或复制 payload 文件。

## 4. Windows RPC 安全流程

### 4.1 Endpoint 创建

1. daemon 先通过 `PrivateFs` 创建并验证 private runtime 目录。
2. 生成 128-bit 随机 endpoint id。
3. pipe 名为 `\\.\pipe\sm-<user-sid-hash>-<endpoint-id>`；SID hash 仅用于诊断分组，安全性依赖随机 endpoint id 和 DACL。
4. 使用 first-instance、`PIPE_REJECT_REMOTE_CLIENTS` 和 protected DACL 创建 listener。
5. listener 创建成功后，原子写入 `runtime/rpc-endpoint.json`，内容仅含 transport、pipe name、daemon PID 和非敏感版本信息。

若 pipe bind 失败，不得留下 endpoint descriptor。

### 4.2 Client 连接

1. 通过 `PrivateFs` 校验 endpoint descriptor 所有权/DACL，拒绝 reparse point。
2. 打开 Named Pipe 时使用限制 impersonation 的 security QoS。
3. 调用 Windows API 获取 server PID。
4. 校验 server process token SID 等于当前用户 SID。
5. 校验 server image 指向预期 `sm` 可执行文件；无法验证时拒绝发送 token。
6. 完成上述校验后才发送带 token 的 `rpc.hello`。
7. 再校验 RPC server id、API version 和 build fingerprint。

build fingerprint 是兼容性检查，不替代 server 身份验证。

### 4.3 负向测试

- 预先占用可预测 pipe 名，客户端不得连接或发送 token。
- 伪造 descriptor 指向其他用户 server，客户端拒绝。
- server image 不匹配，客户端拒绝。
- remote client 被 `PIPE_REJECT_REMOTE_CLIENTS` 拒绝。
- DACL 含 `Everyone`、`Authenticated Users` 或继承的宽权限时测试失败。

## 5. Migration package v2

### 5.1 迁移密钥

- 生成 32 字节 CSPRNG。
- 文本编码：`smk1_` + RFC 4648 Base32，无 padding，ASCII；解析可接受大小写，但输出统一大写。
- 只去除结尾 CR/LF，不忽略中间空格或其他字符。
- `MigrationKey` 禁止实现会输出内容的 `Debug` / `Display`，内部使用 `Zeroizing<[u8; 32]>`。
- 交互式 export 默认生成；package 成功原子安装后才显示一次。key file 模式读取已有 key，import 必须取得同一 key。

### 5.2 Key file

- CLI 只接受 `--migration-key-file <path>`，不接受明文参数或环境变量。
- `sm migrate keygen <path>` 使用 `PrivateFs::atomic_write_private` 创建 key file，已存在时拒绝覆盖，命令不打印 key。
- 非 TTY export/import 没有 key file 时返回 `migration_key_required`，不得从普通 stdin 或 stdout 传 key。
- Unix：普通文件、当前 uid、无 symlink、mode 不宽于 `0600`。
- Windows：普通文件、非 reparse point、protected DACL，不允许其他普通用户读取。
- 权限检查失败返回 `migration_key_file_insecure`。

### 5.3 Envelope

固定常量：

| 项 | v2 值 |
|---|---|
| magic | `SMMIGR2\0` |
| package version | `2` |
| key derivation | HKDF-SHA-256 |
| AEAD | XChaCha20-Poly1305 authenticated stream |
| compression | gzip，位于加密层内 |
| chunk size | 1 MiB |
| max header | 64 KiB |
| max package | 1 GiB |
| max expanded payload | 2 GiB |
| max single entry | 512 MiB |
| max archive entries | 100,000 |

这些是解析安全上限，不从不可信 header 任意放大；修改上限必须经过安全 Review。

Header schema：

```json
{
  "package": "sm-migrate",
  "package_format_version": 2,
  "vault_format_version": 1,
  "source_platform": "macos",
  "created_at": "2026-08-17T00:00:00Z",
  "kdf": {
    "name": "hkdf-sha256",
    "salt": "<base64>",
    "info": "sm/migrate/package-v2"
  },
  "cipher": {
    "name": "xchacha20poly1305-stream-be32",
    "nonce": "<base64>",
    "chunk_size": 1048576
  },
  "compression": "gzip",
  "payload": {
    "compressed_size": 123456,
    "expanded_size": 234567,
    "entry_count": 42
  }
}
```

编码要求：

- header 先序列化一次，写入的原始 UTF-8 bytes 即认证对象；不依赖重新序列化得到相同顺序。
- inner gzip staging 完成后再生成 header，因此 `compressed_size`、`expanded_size` 和 `entry_count` 是已知且受 AAD 保护的值。
- `magic || header_length || header_bytes` 作为每个 stream chunk 的 AAD。
- 使用 `aead::stream` 的标准 Encryptor/Decryptor construction；禁止自行设计 counter rollover 或 nonce 重用规则。
- 除最后一块外，明文 chunk 固定为 1 MiB；chunk 数和最终明文长度由 `compressed_size` 推导。解析器据此读取 `plaintext_len + AEAD_TAG_LEN`，尾部追加字节必须拒绝。
- 必须出现 final chunk；截断、尾部追加或 chunk 重排均失败。

### 5.4 Inner archive

内部归档使用相对 POSIX 路径和固定 allowlist。创建时只跟随 sm 自己明确列出的普通文件/目录，不递归跟随 symlink。

导入拒绝：

- 绝对路径、Windows prefix、`..`；
- symlink、hardlink、FIFO、socket、device；
- 重复路径；
- Windows reserved names、alternate data stream `:`；
- Unicode/大小写归一后碰撞；
- 超过文件数、单文件或总展开大小上限；
- allowlist 之外的顶层路径。

解析完成后再校验 payload manifest、vault manifest、master.wrap 和 profile/policy JSON。

### 5.5 原子 export

1. 校验 human CLI、TTY/key file 规则和 unlocked session。
2. canonicalize 已存在的目标父目录与 `SM_HOME`，确认最终目标和临时 package 都位于 `SM_HOME` 之外，避免自包含或把 package 混入 allowlist。
3. 获取跨进程 migration snapshot lock；所有 vault entry、profile、policy、config 和 passwd 写路径必须使用同一把 mutation lock，冲突返回 `migration_in_progress`。
4. 在锁内将 allowlist 内容复制到 private inner staging，并完成必需文件和引用一致性检查；形成快照后立即释放锁。
5. 在目标目录创建 private temp package，对快照执行压缩和 stream encrypt。
6. flush；对发布构建执行必要的 file sync。
7. 关闭文件后原子 rename 到最终目标；目标已存在则拒绝。
8. 删除 inner staging，zeroize key。

### 5.6 原子 import

1. package 路径必须是普通文件。
2. 目标 `SM_HOME` 必须不存在，或是由 `PrivateFs` 验证为当前用户私有、无 symlink/reparse point 的空目录；已有 manifest/master.wrap 时返回 `already_initialized`，存在其他文件时返回 `import_target_not_empty`。
3. 在目标父目录获取 sibling import lock；lock 不能依赖目标目录已经存在。
4. 创建随机 private staging directory。
5. 验证 header、解密全部 chunk 到 private inner staging。
6. 严格解析归档并执行 allowlist/limit/版本校验。
7. 确保 payload 没有 `runtime/`；在 staging 内创建目标平台的空 runtime、全新 human/agent token，但不创建 session 或 RPC endpoint descriptor。
8. 若目标是已验证的空目录，先安全移除该空目录；关闭所有 handle 后，将 staging 整目录原子 rename 为目标 `SM_HOME`。
9. vault 保持 locked；RPC endpoint descriptor 在目标机第一次成功启动 daemon 时生成。

若平台不支持跨父目录原子 rename，staging 必须创建在目标同一父目录；不得退化为逐文件复制后宣称原子。

### 5.7 Legacy v1

`convert-v1` 流程：

1. 识别旧 `sm-migrate.json` 和 tar.gz。
2. 在 private staging 解包，使用与 v2 相同的归档安全校验。
3. `convert-v1` 必须在 human TTY 中通过隐藏输入取得原密码或恢复密钥；非 TTY 不接受 argv/env 明文凭据。
4. 加载临时 vault并解锁，逐个验证密文 entry 的认证标签、必需文件和 profile/policy/config schema。
5. 立即 lock，删除临时 session/runtime。
6. 使用新的迁移密钥写出 v2 package。
7. 无论成功失败都清理 staging 和解锁材料。

不允许把 v1 内容直接写入真实目标 `SM_HOME` 后再转换。
v1 不具备 package 级认证，因此转换不能证明 plaintext profile/policy/config 的来源；CLI 必须提示只转换来自可信保管链的旧包。

### 5.8 错误码

新增稳定错误语义：

| code | 含义 |
|---|---|
| `migration_key_invalid` | key 格式正确但认证失败，或无法区分错误 key/篡改包 |
| `migration_key_required` | 非交互模式未提供 private key file |
| `migration_key_file_insecure` | key file 类型、owner、mode 或 DACL 不安全 |
| `unsupported_package` | magic、package version、算法或 vault version 不支持 |
| `legacy_package_requires_conversion` | v1 必须先 convert-v1 |
| `unsafe_migration_archive` | 路径、entry type、碰撞或大小限制失败 |
| `import_target_not_empty` | 目标存在非允许内容 |
| `migration_in_progress` | export/import 锁冲突 |

错误消息不得区分“key 错误”和“密文被篡改”的密码学细节。

## 6. 分阶段实施

### PM1 / P9：平台 seam 与 Linux

#### 修改范围

- 新建 `crates/sm-core/src/platform/`。
- 迁移 `paths.rs`、`vault.rs`、`session.rs`、`profile.rs`、`auth_tokens.rs` 和 SSH temp 权限操作到 `PrivateFs`。
- 新建 `crates/sm/src/platform/rpc_transport.rs`、`process.rs`。
- `daemon.rs`、`rpc_client.rs` 只依赖 interface。
- 为 Unix-only integration tests 增加 `cfg(unix)`，并补充平台无关测试。
- 增加 Linux CI 和 `scripts/smoke-linux.sh` 或等价跨平台 Rust integration test。

#### 推荐小步提交

1. `重构：集中平台路径与私有文件操作`
2. `重构：抽象本地 RPC 与守护进程控制`
3. `更新：增加 Linux 平台验收`

#### 验证

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build
```

CI 在 macOS 与 Linux 分别运行全套命令，测试使用临时 `SM_HOME`。

### PM2 / P10：Windows

状态（2026-08-18）：**延期，未完成**。候选实现保留，待迁移到真实 Windows 环境后
按 [WINDOWS-DEFERRED.md](./WINDOWS-DEFERRED.md) 修复并验收；本节定义的安全要求不变。

#### 修改范围

- 增加 `windows-sys` 所需 `Win32_Foundation`、`Win32_Security`、`Win32_Storage_FileSystem`、`Win32_System_Pipes`、`Win32_System_Threading` 等最小 features。
- 实现 Windows `PrivateFs`、`LocalRpcTransport`、`ProcessControl` 和 `OpenSshEnvironment` adapter。
- Windows 测试使用临时目录和 fake `ssh.exe` / `scp.exe`，不依赖真实凭据或网络。
- 增加 Windows CI；对 Unix-only test fixture 使用明确 cfg，不通过删除测试逃避覆盖。

#### 推荐小步提交

1. `新功能：增加 Windows 私有文件与路径适配`
2. `新功能：增加 Windows Named Pipe 本地 RPC`
3. `新功能：增加 Windows 守护进程与 OpenSSH 适配`
4. `更新：增加 Windows 平台验收`

### PM3 / P12：Migration v2

PM2 延期不阻塞 package v2 的 macOS/Linux 实现。当前先完成平台无关格式、安全解析、
一致性锁和原子导入，并在 macOS/Linux 验证；Windows 专属证据恢复 PM2 后补齐。

#### 修改范围

- 将 `crates/sm-core/src/migrate.rs` 拆为：

```text
migrate/
├── mod.rs
├── key.rs
├── envelope.rs
├── archive.rs
├── install.rs
└── legacy.rs
```

- `crates/sm/src/migration_cli.rs` 负责 TTY、keygen、key file 和一次性展示。
- 增加跨进程 migration snapshot/mutation lock，并让现有 vault/profile/policy/config/passwd 写路径共同遵守。
- 直接依赖现有 `chacha20poly1305`、`zeroize`、`data-encoding`；为 `chacha20poly1305` 启用 `stream` feature，新增 `hkdf`、`sha2`。不再引入第二套 envelope crypto 库。
- 更新 CLI help、错误码、SPEC、README 计划状态和迁移测试。

#### 推荐小步提交

1. `新功能：增加迁移密钥与加密包格式`
2. `新功能：增加安全原子导入`
3. `新功能：增加旧迁移包转换`

### PM4 / P13：互操作

可以提前执行 macOS/Linux 四格子矩阵，但九格矩阵和 PM4 DoD 必须等待 Windows 恢复。

#### CI 设计

- 每个平台生成同一逻辑 fixture：password、token、private key 测试值、SSH profile+jump、config profile、policy。
- 迁移密钥写入 CI 临时 private file，不打印到日志。
- 每个平台 export package artifact；其余两个平台下载并 import。
- 所有数据均为明确测试值，不使用用户 `~/.sm` 或真实凭据。
- 每个 import job 输出机器可读 JSON 结果，汇总九格矩阵。

#### 验证内容

- 解锁与逻辑条目一致；
- profile/config 引用不变；
- runtime/token 重新生成，endpoint 在导入后第一次启动 daemon 时生成；
- 源平台绝对 path warning；
- 已知 policy 路径逐项 warning，任意 config profile 只给通用复核提示，不猜测 JSON 字符串类型；
- SSH、transfer、run、HTTP 使用 fake adapter/fixture 成功；
- 错误 key 的负向 job 不产生目标 manifest。

### PM5 / P14：发布

- 更新根 README 的“当前支持状态”和 v2 命令示例。
- 提供 `MIGRATION-0.1-TO-0.2.md`。
- 发布三平台二进制与 checksum。
- macOS 本机部署仍使用 `scripts/install-local.sh`；Linux/Windows 提供不依赖 system service 的本机安装和 daemon 命令说明。
- 发布前重新执行敏感字符串扫描和所有 PM4 artifact matrix。

## 7. 测试策略

### 7.1 Module interface 测试

- `PrivateFs`：从调用方观察权限、原子性、拒绝不安全文件和失败清理，不断言内部 helper。
- `LocalRpcTransport`：同一套 transport contract test 分别运行 Unix/Windows adapter。
- `MigrationPackage`：只通过 export/import/convert interface 构造正负样本；内部 parser 可有补充 fuzz/property test。

### 7.2 安全测试

- fuzz header length、JSON 字段、chunk 边界和 tar entry。
- property test：任一 bit flip 必须失败或产生明确 unsupported/unsafe 错误，不能成功导入不同数据。
- fault injection：在 export/import 每个 I/O 阶段失败，目标状态仍满足原子性。
- concurrency：导出快照期间并发 set/rm/passwd/profile/policy/config 写入必须被序列化；导出的包只能对应锁前或锁后的完整状态，不能混合。
- secret sentinel：扫描 package 外层、日志、audit、错误串和测试输出，不出现测试 secret 或 PEM。
- Windows ACL 测试必须检查实际 ACE，不只检查 API 返回成功。

### 7.3 回归测试

- 每个 PM 都运行 macOS 现有 P0–P11 tests。
- 任何平台 adapter 改动必须同时运行 transport contract 和 migration atomicity tests。
- 任何 package header/schema 改动必须增加固定版本 fixture 或显式 conversion test。

## 8. 兼容、升级与回滚

- vault `format_version=1` 在本 feature 中保持不变；只有 package format 升级到 2。
- 0.2 默认只 export v2。
- 0.2 import v1 时不写目标，提示 convert-v1。
- convert-v1 生成全新 v2，不修改原 v1 文件。
- PM1/PM2 平台 refactor 不得改变 macOS vault 文件字节语义。
- 某阶段失败时回滚该阶段代码提交，不回滚或改写用户已有 Git 历史；已生成的 v2 package 在 package version 未变时必须继续可读。

## 9. 实施纪律

- 先完成 PM1 的 seam，再写 Windows adapter，禁止在调用方散落 `cfg(windows)`。
- 先完成 PM3 同平台安全测试，再进入 PM4 跨平台矩阵。
- 不使用真实 `~/.sm` 做测试；所有测试使用临时 `SM_HOME`。
- 不在 argv、日志、RPC/MCP、CI artifact 名或测试输出中放迁移密钥和真实 secret。
- 每个阶段完成并通过 DoD 后提交；只 commit，不自动 push。
- PM5 完成前，README 和发布说明不得宣称三平台完整支持。
