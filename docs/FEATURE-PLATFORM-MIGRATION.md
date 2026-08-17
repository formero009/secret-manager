# Feature：三平台支持与安全迁移

**状态：方案草案，作为实现前置评审文档**
**适用版本：0.2.0 及以后**

本文把 Linux、Windows 支持和跨平台迁移定义成一个完整 feature。实现必须先满足本文的验收标准；如与 [SPEC.md](./SPEC.md) 冲突，先修订 SPEC，再改代码。

## 1. 目标

- macOS、Linux、Windows 均可运行同一套 `sm` CLI + daemon 能力。
- macOS/Linux/Windows 之间可以迁移同一份 vault、secret、SSH profile、config profile 和策略。
- 迁移包即使被单独复制，也不能被任意导入或解密；导出和导入都必须提供独立的迁移密钥。
- 不改变 Agent 权限边界：迁移密钥、vault 密码和 secret 明文都不得进入 Agent RPC/MCP 响应。
- 保持现有 vault 条目格式兼容；迁移包安全升级单独使用 package format version。

## 2. 平台支持矩阵

| 能力 | macOS | Linux | Windows |
|---|---|---|---|
| CLI / vault CRUD | 已有 | M1 | M2 |
| daemon 本地 RPC | Unix Domain Socket | Unix Domain Socket | Named Pipe |
| SSH remote command | 系统 OpenSSH | 系统 OpenSSH | OpenSSH for Windows |
| SSH 跳板 / 私钥 | 已有 | 与 macOS 同语义 | 与 OpenSSH 能力对齐 |
| config / profile | 已有 | 同一 vault 格式 | 同一 vault 格式 |
| 安全迁移包 | 现有格式需升级 | M3 | M3 |
| 完整验收 | P8 | M1 + M4 | M2 + M4 |

Windows 的 RPC 方法名、JSON schema、principal 权限矩阵与 Unix 完全一致；仅传输层和本机路径不同。

## 3. 平台抽象要求

### 3.1 路径

- macOS/Linux 默认：`$HOME/.sm`。
- Windows 默认：`%USERPROFILE%\\.sm`。
- 三个平台都支持 `SM_HOME` 覆盖，迁移和测试不得依赖真实用户目录。
- vault 内不得保存带源机器绝对路径的 secret/profile 数据。
- `runtime/` 只存本机运行状态，不能进入迁移包。

### 3.2 本地 RPC

- macOS/Linux：`$SM_HOME/runtime/smd.sock`，权限目标为仅当前用户可读写。
- Windows：`\\.\\pipe\\sm-<stable-id>` Named Pipe。
- Windows Named Pipe 必须拒绝远程客户端；创建时使用当前用户可继承的安全描述符/ACL。
- 三个平台都保留 human/agent token 校验；Named Pipe 不能因为是本机对象而跳过 token。
- 客户端必须校验 daemon API 标识和构建指纹，防止旧 daemon 被新 CLI 复用。

### 3.3 文件权限与临时材料

- Unix 使用目录 `0700`、敏感文件 `0600` 等价策略。
- Windows 使用用户 profile 默认 ACL，并对自定义 `SM_HOME` 设置仅当前用户可访问的 ACL；不能把 Unix mode bit 当成 Windows 安全实现。
- session、token、迁移临时文件、SSH 临时私钥都必须原子写入、最小权限创建、使用后清理。
- Windows SSH 临时私钥也不得写入公共目录或通过命令行传递。

### 3.4 SSH

- 执行后端继续使用系统 `ssh` / `scp`，不复制第二套 SSH 认证逻辑。
- Linux 使用用户 `~/.ssh/known_hosts`。
- Windows 使用 `%USERPROFILE%\\.ssh\\known_hosts`，允许 `SM_KNOWN_HOSTS` 覆盖。
- profile 中只保存 secret 引用；目标机、用户、跳板和选项可跨平台复用。
- 迁移不包含源机器的 `known_hosts`；是否复制主机信任记录由用户单独决定。

## 4. 安全迁移设计

### 4.1 两层密钥职责

迁移使用独立的“迁移密钥”，不复用 vault 主密码或恢复密钥：

| 密钥 | 用途 | 是否随包保存 |
|---|---|---|
| vault 主密码 / 恢复密钥 | 导入后解锁 vault | 否 |
| 迁移密钥 | 授权导出、加密/解密迁移包 | 否 |

这样可以把迁移包和 vault 解锁凭据分开传递。迁移密钥建议为 32 字节随机值的 base32 表示。

### 4.2 导出规则

1. 只有 human CLI 可以导出；Agent RPC/MCP 没有迁移方法。
2. 导出前必须确认 vault 已初始化且当前会话已解锁。
3. CLI 通过隐藏输入或受保护 key file 获取迁移密钥；禁止把迁移密钥放入 argv。
4. 未提供迁移密钥时可生成一次性随机密钥，并明确提示用户离线保存；程序不得把它写入 vault、日志或迁移包。
5. 导出的逻辑内容包括 `config.toml`、密文 entries、profiles、policy、audit 元数据和版本标记。
6. 不包含 session、RPC socket、token、PID、daemon lock、源机器绝对运行时路径。

### 4.3 包格式

迁移包升级为 package format v2。外层只暴露无敏感版本元数据，业务内容全部加密：

```text
outer.tar.gz
├── sm-migrate.json       # package/vault version、KDF、salt、cipher、nonce
└── payload.bin           # XChaCha20-Poly1305 密文
```

`payload.bin` 解密后才是内部归档，内部归档才包含 vault 文件。具体要求：

- KDF：Argon2id，随机 salt，参数写入 `sm-migrate.json`。
- AEAD：XChaCha20-Poly1305，随机 nonce；AAD 至少绑定 package format 和 vault format。
- 认证失败必须在写入目标 `SM_HOME` 前返回 `migration_key_invalid`。
- 旧的未加密 package format v1 不得静默兼容导入；必须明确提示重新导出。
- 导入必须先解密、校验版本、校验路径，再原子落盘；失败不得留下可被当作已导入的半成品 vault。

### 4.4 导入规则

目标 `SM_HOME` 必须为空或未初始化，已初始化时拒绝覆盖。

```text
机器 A:
  sm unlock
  sm migrate export ./sm-backup.smpkg
  # 单独保存迁移密钥

机器 B:
  sm migrate import ./sm-backup.smpkg
  # 输入同一迁移密钥
  sm unlock
  # 输入原 vault 主密码或恢复密钥
```

导入成功后：

- vault 必须保持 locked；
- 必须重新生成目标机 runtime token；
- daemon 必须使用目标平台自己的 RPC endpoint；
- SSH profile、secret 引用和 config profile 名称保持不变；
- `known_hosts`、系统 OpenSSH、目标机环境变量等平台外部状态不自动覆盖。

## 5. CLI 方案

最终命令以实现时的 CLI 设计为准，但必须满足以下语义：

```text
sm migrate export <package>
sm migrate import <package>
```

- 交互模式：隐藏输入迁移密钥；生成密钥时只展示一次。
- 自动化模式：使用权限收紧的 key file 或等价安全输入；禁止 `--key <明文>`。
- 错误信息只能说明“迁移密钥无效/包认证失败”，不得输出 KDF 派生材料、密文内容或 vault 明文。

## 6. 验收标准

### Linux

- `cargo build/test/clippy/fmt` 通过 Linux CI。
- 临时 `SM_HOME` 完成 init、unlock、set/get/list、daemon、RPC、profile、SSH mock、migrate。
- macOS 导出包可在 Linux 导入；Linux 导出包可在 macOS 导入。
- 错误迁移密钥、篡改 payload、旧 v1 包均拒绝，目标目录不产生已初始化 vault。

### Windows

- Windows CI 完成 build/test/clippy/fmt 或等价静态检查。
- Named Pipe 可完成 daemon 启停、human/agent hello、RPC 调用和构建指纹校验。
- 非当前用户的远程 Named Pipe 客户端被拒绝；错误 token 仍被拒绝。
- 临时 `SM_HOME` 完成 init、unlock、profile、SSH 直连 mock、迁移导入导出。
- macOS/Linux/Windows 三端互相迁移同一 package，且错误迁移密钥不会写入目标 vault。

### 安全阻断项

- 迁移包业务内容出现明文 secret、私钥 PEM、profile 中的 secret 值：阻断。
- export/import 不要求迁移密钥：阻断。
- Agent 能调用 export/import 或拿到迁移密钥：阻断。
- Windows 使用公共 ACL 或允许远程 Named Pipe：阻断。
- 导入失败后目标 `SM_HOME` 看起来已初始化：阻断。

## 7. 暂不纳入本 feature

- 多用户团队共享 vault / 云端同步。
- Windows 服务注册、Linux systemd 集成、macOS launchd 以外的系统服务管理。
- 交互式 SSH TTY、端口转发和完整 SFTP 会话。
- 自动迁移 `known_hosts` 和系统 OpenSSH 配置。
