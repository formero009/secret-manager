# 产品决策冻结（2026-07-13）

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
| 平台 | macOS 优先；Windows 后做；抽象预留跨平台 |
| 执行 | `run --with` + `action:ssh` + `action:http` |
| SSH | 密码 + 私钥；**必须支持跳板 / ProxyJump** |
| known_hosts | **复用 `~/.ssh/known_hosts`** |
| SSH MVP | remote command 即可，不要求完整交互 TTY |
| 恢复密钥 | **一长串 base32** |
| 命令名 | **`sm`** |

## 能力优先级

1. 可迁移 vault + 人用 CRUD/`get`
2. daemon + principal（human/agent）
3. `run --with` + 输出脱敏
4. **SSH action**（password / private_key / jump）
5. HTTP action
6. MCP 适配层（RPC 稳定后）

## 明确非目标（MVP）

- 团队 RBAC / 多租户
- 同步盘多端同时写
- 完整交互式 SSH TTY（可后做）
- 生物识别快捷解锁（可后做）
- 第三方密码库后端（可后做）
