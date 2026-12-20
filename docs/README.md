# secret-manager 设计文档

本地 Rust CLI / daemon：统一管理敏感数据；人对明文可 `get`，agent 默认只能 `use`/`run`。

## 主规格与实施计划

| 文档 | 内容 |
|------|------|
| **[SPEC.md](./SPEC.md)** | **综合规格：目标、最终效果、权限、验收标准（Review 以之为准）** |
| **[IMPLEMENTATION-PLAN.md](./IMPLEMENTATION-PLAN.md)** | **P0→Pn 完整实施计划、DoD、里程碑、排期** |
| [FEATURE-PLATFORM-MIGRATION.md](./FEATURE-PLATFORM-MIGRATION.md) | 三平台支持、安全边界与迁移 package v2 功能设计 |
| **[IMPLEMENTATION-PLATFORM-MIGRATION.md](./IMPLEMENTATION-PLATFORM-MIGRATION.md)** | **P9/P10/P12–P14 的 module、interface、实施步骤和测试方案** |
| [MILESTONES-PLATFORM.md](./MILESTONES-PLATFORM.md) | PM0–PM5 执行看板、依赖与 DoD |
| [FEATURE-MULTI-MACHINE.md](./FEATURE-MULTI-MACHINE.md) | 多机密文同步、跨机代码工作区沙箱与外部借道触达功能与协议设计 |
| [MILESTONES-MULTI-MACHINE.md](./MILESTONES-MULTI-MACHINE.md) | MM0–MM6 多机特性执行看板、依赖与 DoD |
| [WINDOWS-DEFERRED.md](./WINDOWS-DEFERRED.md) | Windows 延期状态、恢复口令、已知问题与真实环境验收顺序 |

## 分册草案（细节参考；与 SPEC 冲突时以 SPEC 为准）

| 文档 | 内容 |
|------|------|
| [00-decisions.md](./00-decisions.md) | 产品决策冻结 |
| [01-threat-model.md](./01-threat-model.md) | 威胁模型与非目标 |
| [02-vault-layout.md](./02-vault-layout.md) | `~/.sm` 与 vault v1 |
| [03-rpc-and-cli.md](./03-rpc-and-cli.md) | 本地 RPC、权限矩阵、CLI |
| [04-ssh-action.md](./04-ssh-action.md) | SSH（密码/私钥/跳板） |

状态：PM1/Linux 已完成；PM2/Windows 候选实现延期；当前继续 PM3 的 macOS/Linux
安全迁移 package v2，完整三平台发布仍等待 Windows 恢复验收。
