# 产品决策冻结（2026-07-13；三平台与安全迁移修订 2026-08-17）

## 目标

本地 CLI 工具统一管理敏感数据；人与各类 agent 共用。  
**LLM / agent 只接触引用与执行结果摘要，不接触 secret 明文。**

## 已定

| 项 | 决策 |
|----|------|
| 用户 | 通用：人 + 各种 agent |
| 权限 | 人可 `get`；agent 默认不可 `get` |
| 语言 | Rust，单二进制 |
| 架构 | 本地 RPC 内核；MCP 只是 client |
| 主密钥 | 口令 + 恢复密钥 |
| 路径 | `~/.sm`（可用环境变量覆盖） |
| 平台 | macOS 为现有基线；Linux、Windows 最终与 SPEC §8 同语义 |
| 执行 | `run` + `use.ssh` + **`use.transfer`** + `use.http` |
| SSH | 密码 + 私钥；**必须支持跳板 / ProxyJump** |
| known_hosts | **复用 `~/.ssh/known_hosts`** |
| SSH command | 非交互 remote command；**不要求**完整交互 TTY |
| 文件传输 | **Agent 必备**：路径级 put/get（`use.transfer`），正文不进模型 |
| 主用户 | **Agent**；人用 CLI 管理 vault / 排障 |
| 恢复密钥 | **一长串 base32** |
| 迁移密钥 | 独立 256-bit 随机 key，只保护 package v2；不复用 vault 密码/恢复密钥 |
| 迁移兼容 | package/vault 分别版本化；v1 显式 convert，不静默导入 |
| Windows RPC | 随机 Named Pipe endpoint + protected DACL + server 身份验证 |
| 命令名 | **`sm`** |

## 能力优先级

1. 可迁移 vault + 人用 CRUD/`get`
2. daemon + principal（human/agent）
3. `run --with` + 输出脱敏
4. **SSH** remote command（password / private_key / jump）
5. HTTP action + config profile + MCP
6. **`use.transfer` put/get（Agent 运维闭环）**
7. 平台 seam + Linux / Windows adapter
8. 安全迁移 package v2 + 三平台互操作
9. 临时 ssh-agent / 传输策略打磨

## 明确非目标

- 团队 RBAC / 多租户
- 同步盘多端同时写
- 完整交互式 SSH TTY（后置；**非** Agent 必备）
- 经 RPC/MCP 回传文件正文或 secret 明文
- 生物识别快捷解锁（可后做）
- 第三方密码库后端（可后做）
