# 平台支持与安全迁移里程碑

本文是 [IMPLEMENTATION-PLATFORM-MIGRATION.md](./IMPLEMENTATION-PLATFORM-MIGRATION.md) 的执行看板。使用 `PM` 前缀，避免与 `IMPLEMENTATION-PLAN.md` 既有 M0–M8 能力关卡混淆。

每个 PM 完成后单独提交；必须通过对应 DoD，才能进入依赖它的后续阶段。

## 路线图

```text
PM0 规格与方案冻结
  │
  ▼
PM1 平台 seam + Linux 对齐
  ├──────────────► PM2 Windows 对齐（延期）──┐
  └──────────────► PM3 迁移 package v2 ├──► PM4 三平台互操作 ──► PM5 发布
                                      ┘
```

阶段映射：

| 平台里程碑 | IMPLEMENTATION-PLAN 阶段 |
|---|---|
| PM0 | 文档基线 |
| PM1 | P9 |
| PM2 | P10 |
| PM3 | P12 |
| PM4 | P13 |
| PM5 | P14 |

当前推进策略（2026-08-18）：PM2 保留候选实现但延期到真实 Windows 环境；现在继续
PM3 的 macOS/Linux 实现。PM4 可先记录四个非 Windows 格子的结果，但必须等待 PM2
及全部 Windows 格子完成后才能勾选。

## PM0：规格与方案冻结

状态：已完成。

交付：

- SPEC 中明确迁移密钥的真实职责和安全边界；
- Windows Named Pipe 防抢占、ACL 与 server 身份验证要求；
- package/vault 双版本、v1 转换策略和原子 import 规则；
- 平台 module、interface、seam 与 adapter 设计；
- P9/P10/P12–P14 的实施顺序、测试矩阵和提交边界。

DoD：

- [x] `SPEC.md` 同步三平台和 package v2 最终效果；
- [x] `FEATURE-PLATFORM-MIGRATION.md` 完成安全评审修订；
- [x] `IMPLEMENTATION-PLATFORM-MIGRATION.md` 可直接驱动实现；
- [x] v1 兼容策略、迁移密钥输入和平台验收口径明确；
- [x] 后续阶段不再复用 M0–M8 编号。

## PM1 / P9：平台 seam 与 Linux 对齐

目标：把 Unix 特有逻辑收口到平台 adapter，并让 Linux 达到与 macOS 相同的非迁移业务能力。

状态：已完成（三轮修复后复验通过，2026-08-17）。

交付：

- `PrivateFs`、`LocalRpcTransport`、`ProcessControl`、`PlatformPaths` interface；
- Unix adapter 覆盖 macOS/Linux；
- 清理核心调用方中的 `std::os::unix`、Unix socket 和 signal 直连；
- Linux CI、临时 `SM_HOME` 集成测试和系统 OpenSSH mock；
- macOS 全量回归。

DoD：

- [x] macOS/Linux build、test、clippy、fmt 通过；
- [x] Linux 通过 SPEC §8.1、§8.3–§8.7；
- [x] Linux daemon start/status/stop、RPC、MCP 和 principal 权限矩阵通过；
- [x] Linux SSH 直连+jumps、transfer put/get、run、HTTP、profile/config、policy、audit 通过；
- [x] 无新增 secret 日志、argv、RPC 或临时路径泄漏；
- [x] macOS 行为和现有 vault 格式无回归。

三轮复验：Linux Docker 验收同时通过 root 与非 root 用户场景；验收环境固定包含
OpenSSH client/server 和 SFTP subsystem，覆盖真实私钥、混合认证、Agent RPC/MCP
transfer、超大小限制及响应无文件正文；Vault init/import 共享 sibling publication
lock 并通过跨进程并发验收；运行中 daemon socket 改名/删除时 stop 拒绝清理并保留
PID bookkeeping；transfer put 通过远端文件大小与 SHA-256 校验；泄漏断言覆盖原始
secret、JSON 转义 secret、PEM marker/core，并通过转义 PEM 负向自测。

## PM2 / P10：Windows 对齐

目标：Windows 使用 Named Pipe、protected DACL 和 OpenSSH for Windows 运行完整业务能力。

状态：**延期，未完成**。候选实现已提交，但没有 Windows runtime 证据，静态审计仍有
阻断项。恢复口令、已知问题和验证顺序见
[WINDOWS-DEFERRED.md](./WINDOWS-DEFERRED.md)。DoD 保持未勾选。

交付：

- Windows 默认 `SM_HOME`、known_hosts 和临时目录；
- Windows `PrivateFs` adapter：DACL、原子 replace、reparse-point 检查；
- Named Pipe listener/client、随机 endpoint descriptor、server PID/SID/image 校验；
- Windows daemon lock、进程启动/终止和 status；
- OpenSSH for Windows 的 SSH/jumps/transfer 适配；
- Windows CI 和安全负向测试。

DoD：

- [ ] Windows build、test、clippy、fmt 或等价静态检查通过；
- [ ] Windows 通过 SPEC §8.1、§8.3–§8.7；
- [ ] daemon start/status/stop、human/agent hello 和 build 兼容校验通过；
- [ ] 远程 pipe、其他本地用户、可预测名称抢占和错误 token 均被拒绝；
- [ ] 客户端在 server 身份验证前不发送 bearer token；
- [ ] SSH 直连+jumps、transfer put/get、run、HTTP、profile/config、policy、audit 通过；
- [ ] 临时私钥、key file、session 和 token 的 DACL 与清理测试通过。

## PM3 / P12：安全迁移 package v2

目标：实现独立迁移密钥、流式认证加密、严格归档校验和 legacy v1 转换。

状态：**已完成 macOS/Linux 范围（2026-08-18）**。Windows 专属 DACL、reparse point、
Named Pipe 和 Windows runtime round-trip 证据继续延期；本阶段未进入 PM4，不宣称三平台
PM3 或完整三平台支持。

交付：

- `MigrationPackage` 深模块及 export/import/convert-v1 interface；
- `smk1_` 迁移密钥生成、隐藏输入、private key file 和 zeroize；
- HKDF-SHA-256 + XChaCha20-Poly1305 authenticated stream；
- package/vault 双版本 header 和 header AAD；
- payload allowlist、压缩、大小/条目限制和特殊路径拒绝；
- 与所有 mutation 写路径共用的跨进程快照锁；
- 同父目录私有 staging、排他锁和整目录原子安装；
- v1 显式转换命令和错误码。

DoD：

- [x] macOS/Linux 正确迁移密钥 round-trip 通过；
- [x] 错误密钥、header/payload 篡改、截断、重排和超限包均拒绝；
- [x] v1 直接 import 返回明确转换错误，convert-v1 成功；
- [x] 非空目标、Unix symlink/special file、重复路径、ADS/保留名/大小写碰撞均拒绝；Windows
  reparse point 真实验收延期；
- [x] 任一失败路径无已初始化目标 vault、无明文 staging、无迁移密钥残留；
- [x] 并发 set/rm/passwd/profile/policy/config 时，export 只产生单一一致状态的快照；
- [x] 导入后 locked，原密码和恢复密钥仍可解锁；
- [x] 本阶段只验证同平台 round-trip，不提前宣称跨平台互操作完成。

## PM4 / P13：三平台互操作验收

目标：验证同一个 package v2 和 vault 语义在三平台之间可迁移并可继续使用。

延期期间可先执行并留存 macOS→macOS、Linux→Linux、macOS→Linux、Linux→macOS
四格结果；完整 PM4 仍以九格矩阵全部通过为准。

矩阵：

| 导出 | 导入 | 结果 |
|---|---|---|
| macOS | macOS | 必须通过 |
| Linux | Linux | 必须通过 |
| Windows | Windows | 必须通过 |
| macOS | Linux | 必须通过 |
| Linux | macOS | 必须通过 |
| macOS | Windows | 必须通过 |
| Windows | macOS | 必须通过 |
| Linux | Windows | 必须通过 |
| Windows | Linux | 必须通过 |

每格至少验证：

- password、token、private key 类型条目；
- SSH profile、不同认证的 jumps、config profile 和 secret 引用；
- policy 保持安全语义，已知绝对路径字段产生 warning 而不静默放宽；跨平台 config profile 产生通用复核提示；
- import 后 locked，原密码和恢复密钥均可解锁；
- runtime、token、RPC endpoint 和 known_hosts 未从源机器迁移；token 在目标生成，endpoint 在首次 daemon 启动时生成；
- 导入后目标平台可执行 profile list/get、SSH mock、transfer mock、run 和 HTTP mock；
- 错误迁移密钥不会写入目标 vault。

DoD：

- [ ] 九格矩阵全部通过并留存机器可读结果；
- [ ] Linux 和 Windows 完整通过 SPEC §8.1–§8.7；
- [ ] 包格式、错误码和 warning 在三平台一致；
- [ ] 不存在仅在某一平台可生成、另一平台无法读取的路径或编码。

## PM5 / P14：发布

目标：在能力和安全验收完成后，发布三平台 0.2.0。

交付：

- README、安装、迁移、legacy 转换和已知限制文档；
- macOS/Linux/Windows 构建产物和校验信息；
- Linux/Windows 本机 daemon 启动说明；
- 从 0.1.x v1 package 升级到 0.2.0 v2 的操作手册；
- 发布前安全复核记录。

DoD：

- [ ] PM1–PM4 全部完成；
- [ ] 三平台 release 构建和最小安装验证通过；
- [ ] README 不再把计划能力写成已实现能力，也不遗漏已知限制；
- [ ] 只有本阶段完成后才能宣称“三平台完整支持”和“安全迁移 v2 可用”。

## 提交边界

- PM1、PM2、PM3、PM4、PM5 各自至少一个清晰提交，不跨阶段混合。
- 阶段内若包含独立 bug 修复，使用单独 `修复：` 提交。
- 文档、代码、测试可以在同一阶段提交，但必须共同满足该阶段 DoD。
- 不允许为了通过下一阶段测试而提前把未完成能力标记为已支持。
