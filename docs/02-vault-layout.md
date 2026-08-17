# `~/.sm` 与 Vault 格式 v1（草案）

> 状态：草案，实现前可改字段名；**改已发布格式必须升 `format_version`**。

## 目录布局

```text
~/.sm/                          # $SM_HOME 可覆盖
  config.toml                   # 全局偏好（daemon 地址、默认策略开关）
  vault/
    manifest.json               # 明文元数据：版本、KDF 参数、盐、条目索引
    master.wrap                 # 主密钥的包装形式（口令 / 恢复密钥）
    entries/
      <entry_id>.bin            # 单条 AEAD 密文
    profiles/
      <profile_id>.json         # SSH/HTTP 等 profile（可含 secret_ref，不含明文）
    policy.json                 # human/agent 能力、确认规则、allowlist
    audit.log                   # 追加写；无 secret 明文
  runtime/                      # 可选：socket、pid、会话状态（勿纳入迁移包）
    smd.sock
    smd.pid
```

Windows 后续：`SM_HOME` 默认仍可落在用户 profile 下等价路径；**逻辑布局与 macOS/Linux 相同**。

## 主密钥与恢复

- 随机生成 `master_key`（如 32 bytes）
- **口令**：Argon2id 派生 key → 包装 `master_key` → 写入 `master.wrap`（slot: password）
- **恢复密钥**：一长串 **base32**，生成时完整展示一次；独立 slot 包装同一 `master_key`
- 解锁：任一 slot 成功即可得到 `master_key`，在 daemon 会话内持有（TTL 可配）
- 改口令：用 master_key 重包 password slot，恢复密钥 slot 可保留

生物识别：仅本机再包装一层会话密钥（后做），**不得作为唯一解锁方式**。

## 条目类型（entry）

`manifest` 中每条索引示例：

```json
{
  "id": "01J...",
  "name": "ssh/prod",
  "kind": "password | private_key | token | blob",
  "labels": ["ssh", "prod"],
  "created_at": "...",
  "updated_at": "..."
}
```

密文 payload（解密后逻辑结构）：

```json
{
  "kind": "password",
  "value": "..."
}
```

```json
{
  "kind": "private_key",
  "format": "openssh",
  "value": "-----BEGIN OPENSSH PRIVATE KEY-----\n...",
  "passphrase": null
}
```

```json
{
  "kind": "token",
  "value": "ghp_..."
}
```

- `name` 全局唯一（逻辑名，给人/agent 引用）
- `id` 稳定 ULID/UUID，重命名不改 id

## Profile（与 secret 分离）

Profile **不存明文 secret**，只存引用与连接参数。

### SSH profile 示例

```json
{
  "id": "p_prod",
  "name": "prod-jumper",
  "action": "ssh",
  "host": "10.0.0.5",
  "port": 22,
  "user": "deploy",
  "auth": {
    "type": "password",
    "secret": "ssh/prod"
  },
  "jumps": [
    {
      "host": "jumper.example.com",
      "port": 22,
      "user": "jump",
      "auth": {
        "type": "private_key",
        "secret": "ssh/jumper-key"
      }
    }
  ],
  "options": {
    "strict_host_key_checking": "accept-new"
  }
}
```

跳板顺序：`jumps[0]` → `jumps[1]` → … → 最终 `host`（与 OpenSSH ProxyJump 链一致）。

### HTTP profile 示例（可选，ad-hoc 也可）

```json
{
  "name": "github-api",
  "action": "http",
  "base_url": "https://api.github.com",
  "auth": {
    "type": "header",
    "header": "Authorization",
    "template": "Bearer {{secret}}",
    "secret": "api/github"
  },
  "allowed_hosts": ["api.github.com"]
}
```

> 注：HTTP 专用 profile 存盘形态仍为草案；当前实现里 HTTP 多用 ad-hoc `use.http`。
> **整套业务/模型配置**请用下方 **config profile**（一等能力）。

### Config profile（通用配置包，agent 可读）

用于存放 **非敏感** 的整套配置（如 LLM 的 `base_url` / `model`、服务 host 等），敏感字段只写 **引用**：

```json
{
  "id": "…",
  "name": "llm/openai",
  "action": "config",
  "labels": ["llm", "openai"],
  "data": {
    "base_url": "https://api.openai.com/v1",
    "model": "gpt-4o",
    "api_key": { "$secret": "llm/openai" }
  },
  "created_at": "…",
  "updated_at": "…"
}
```

规则：

- `data` 为任意 JSON（推荐 object）
- 敏感叶节点必须是 **纯** 对象 `{"$secret":"<secret-name>"}`（不得夹带其它键，不得用 `$value` 塞明文）
- `profile.get` **永不展开** `$secret`；agent 用返回的 ref 走 `use.http` / `use.run`
- 人写入：`sm profile set … --action config --data '…'` 或 `--file` JSON

## 迁移

```bash
sm migrate export ./sm-backup.smpkg
sm migrate import ./sm-backup.smpkg
```

- package v2 使用独立 256-bit 随机迁移密钥做包级认证加密；导入后仍需原口令或恢复密钥 `unlock`
- 默认包含 `config.toml`、manifest、`master.wrap`、密文 entries、profiles、policy；`audit.log` 仅显式选择时包含
- **不包含** session、socket/pipe、token、PID、lock、RPC endpoint、known_hosts 和本机环境
- `package_format_version` 与 vault `format_version` 分开校验
- import 目标必须不存在或为空，先在同父目录 private staging 完成校验，再整目录原子安装
- v1 tar.gz 不静默导入，使用 `sm migrate convert-v1` 显式转换

完整格式与安全限制见 `FEATURE-PLATFORM-MIGRATION.md` 和 `IMPLEMENTATION-PLATFORM-MIGRATION.md`。

## 加密算法（建议，实现可微调）

| 用途 | 建议 |
|------|------|
| vault 口令 KDF | Argon2id |
| 数据 AEAD | XChaCha20-Poly1305 或 AES-256-GCM |
| 主密钥长度 | 256-bit |
| 条目 nonce | 每条每次写入刷新 |
| 迁移 key derivation | HKDF-SHA-256 |
| 迁移 package AEAD | XChaCha20-Poly1305 authenticated stream |

vault 条目算法若调整必须升级 vault format；迁移 envelope 算法只升级 package format。**需求是可审计、可迁移、无网络默认**。
