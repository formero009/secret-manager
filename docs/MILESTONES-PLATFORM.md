# 平台支持与安全迁移里程碑

本文是 `FEATURE-PLATFORM-MIGRATION.md` 的执行看板。每个里程碑完成后单独提交，并通过对应 DoD 后再进入下一阶段。

## 路线图

```text
M0  方案冻结
 ├──► M1  Linux 对齐 ───────┐
 ├──► M2  Windows 对齐 ─────┼──► M4 三平台互操作验收 ──► M5 发布
 └──► M3 安全迁移 v2 ───────┘
```

## M0：方案与验收冻结

状态：本次完成。

交付：

- 平台矩阵、RPC 传输、路径和权限策略；
- 迁移密钥职责与 package format v2；
- 错误迁移密钥、篡改包、旧包的阻断验收；
- 实现任务、测试矩阵和提交边界。

DoD：

- [x] `FEATURE-PLATFORM-MIGRATION.md` 完成；
- [x] 本文完成；
- [ ] 用户确认迁移密钥交互和兼容策略。

## M1：Linux 对齐

目标：Linux 与 macOS 使用同一 vault/RPC/SSH 语义。

交付：

- 路径、文件权限、daemon lock、进程生命周期抽象；
- Unix Domain Socket RPC 在 Linux 可用；
- Linux OpenSSH / known_hosts 行为回归；
- Linux CI 和临时 `SM_HOME` 冒烟。

DoD：

- [ ] Linux build/test/clippy/fmt 通过；
- [ ] P0–P8 核心流程在 Linux 通过；
- [ ] macOS ↔ Linux vault/package 互操作通过；
- [ ] 无新增明文日志、argv 或 RPC 泄漏。

## M2：Windows 对齐

目标：Windows 使用 Named Pipe 和 Windows 本地安全边界运行完整 CLI/daemon。

交付：

- `%USERPROFILE%\\.sm` 与 `SM_HOME`；
- Named Pipe transport，拒绝远程客户端；
- token、ACL、session、临时文件和 daemon lock 适配；
- OpenSSH for Windows、路径和 known_hosts 适配；
- Windows CI。

DoD：

- [ ] Windows build/test 通过；
- [ ] daemon start/status/stop 与 RPC hello 通过；
- [ ] human/agent 权限矩阵一致；
- [ ] 非法 ACL、远程 pipe、错误 token 测试通过。

## M3：安全迁移 package v2

目标：迁移包必须使用独立迁移密钥，未授权无法导出/导入。

交付：

- export 前要求 human + unlocked vault + migration key；
- import 前要求 migration key；
- Argon2id + XChaCha20-Poly1305 加密 payload；
- 旧 v1 未加密包明确拒绝；
- 解密校验完成后原子落盘，失败无半成品；
- CLI 交互和安全 key file 输入。

DoD：

- [ ] 正确密钥可导入；
- [ ] 错误密钥、篡改包、旧包均拒绝；
- [ ] 包内无明文 secret、私钥、runtime/token；
- [ ] 目标 vault 导入后 locked，原密码/恢复密钥仍可解锁；
- [ ] 三平台 package 互操作。

## M4：三平台互操作验收

矩阵：

| 导出 | 导入 | 结果 |
|---|---|---|
| macOS | Linux | 必须通过 |
| Linux | macOS | 必须通过 |
| macOS | Windows | 必须通过 |
| Windows | macOS | 必须通过 |
| Linux | Windows | 必须通过 |
| Windows | Linux | 必须通过 |

每格至少验证：secret、private key、SSH profile、jumps、config profile、policy、错误密钥和 locked 状态。

## M5：发布

- [ ] README 与安装文档按实际平台能力更新；
- [ ] 三平台构建产物和校验信息明确；
- [ ] 已知限制与不支持场景明确；
- [ ] 只在 M1–M4 DoD 全部完成后宣称三平台支持。
