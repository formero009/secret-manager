# Windows 延期与恢复清单

## 当前状态

- 决策日期：2026-08-18。
- PM2 / P10 的 Windows 候选实现已保留在 `claude-changes`，对应提交：
  `56d2828`、`c2fa901`、`a2a141c`、`caa372b`。
- Windows runtime、PowerShell 验收、真实 ACL、Named Pipe 多用户场景和真实
  OpenSSH for Windows 尚未执行，因此 PM2 **未完成**，DoD 保持未勾选。
- 本次延期不降低 `docs/SPEC.md` 的最终要求；PM4 三平台互操作和 PM5 三平台发布
  仍必须在 Windows 验收完成后才能完成。

## 恢复口令

当用户明确说出：

> 已经迁移到win了，继续之前的任务

应视为恢复 PM2 的明确指令。恢复时无需让用户重新描述背景，先读取本文、
`AGENTS.md`、`docs/MILESTONES-PLATFORM.md` 和当前代码，再从下述清单继续。

## 已知待修问题

1. 修正 Windows LocalSystem SID 构造；使用 `CreateWellKnownSid(WinLocalSystemSid)`，
   不再手写 SID 字节，并验证当前用户与 `SYSTEM` ACE。
2. 修正 Named Pipe 生命周期：避免固定 16 个实例导致 daemon 退出；处理
   `WaitNamedPipeW` 与实际打开之间的 `ERROR_PIPE_BUSY` 竞态。
3. 强化 daemon stop：进程 identity 加入 creation time，在同一固定进程句柄上完成
   身份确认与终止；先优雅关闭，超时后再强杀，避免临时材料残留。
4. 按 OpenSSH config 语法引用和转义 `IdentityFile`、known_hosts 等 Windows 路径，
   覆盖包含空格和非 ASCII 字符的 `USERPROFILE`、`SM_HOME`、`SM_KNOWN_HOSTS`。
5. 强化 fake OpenSSH fixture：必须解析 `-F` 配置、校验 ProxyJump/IdentityFile、
   实际调用 ASKPASS，并在操作后检查私钥、pwmap、helper/config 已清理。
6. 补齐 Named Pipe 安全负向矩阵：first-instance 抢占、其他用户 SID、server image
   mismatch、宽 DACL、远程客户端、错误 token，以及身份验证前不得发送 token。

## Windows 环境恢复后的验证顺序

1. 先确认当前分支不是 `main`，测试使用临时 `SM_HOME`，不使用真实凭据。
2. 修复上述 P0/P1 问题，并运行 Windows 本机 `fmt`、`clippy`、`test`、`build`。
3. 执行 `scripts/windows-acceptance.ps1`，不得用 GNU 交叉编译代替运行时结果。
4. 在两个本地 Windows 用户或等价隔离账户下验证 DACL、Named Pipe SID 和拒绝行为。
5. 使用真实 OpenSSH for Windows 验证密码、私钥、jumps、transfer put/get 和清理。
6. 复验 RPC/MCP、principal、run、HTTP、profile/config、policy、audit 和无泄漏断言。
7. 只有所有证据通过后，才勾选 PM2 DoD，并继续 Windows 相关的 PM3/PM4 验收。

## 延期期间允许继续的工作

- 继续 PM3 / P12：在 macOS/Linux 实现并验证安全迁移 package v2。
- 提前记录 PM4 的非 Windows 子集：macOS→macOS、Linux→Linux、macOS→Linux、
  Linux→macOS；这些结果不能用于把完整 PM4 标为完成。
- 不宣称 Windows 已支持，不勾选 PM2，不发布三平台 0.2.0。
