# 威胁模型与非目标（MVP）

## 资产

- Secret 明文：密码、API token、SSH 私钥、连接串等
- Master key / 恢复密钥
- 独立迁移密钥
- 解锁后的会话状态（daemon 内存）
- 审计日志（应无明文）
- Vault 密文包（可被拷贝，但应不可离线直接读）

## 信任边界

```
[ LLM / 远程服务 ]  ──不可信──  不得见 secret 明文
[ Agent 进程 ]      ──半可信──  可发起 use/run，不可 get
[ 本机用户 / TTY ]  ──可信操作者──  可 get / 管理策略
[ smd + vault ]     ──可信计算基（TCB）──
[ 本机 root / 恶意已解锁进程 ]  ──超出 MVP 强保证──
```

## 要防的（In scope）

| ID | 威胁 | 缓解 |
|----|------|------|
| T1 | Secret 进入 LLM 上下文 / 会话记录 | agent 无 `get`；工具返回脱敏；禁止在 RPC 响应中回传 secret |
| T2 | Agent 诱导 `sm get` / 读 vault 文件 | 通道身份 principal=agent；策略强制 deny get |
| T3 | Secret 出现在 argv / 进程列表 | SSH/HTTP 专用注入；避免 `sshpass` 式命令行塞密码 |
| T4 | Secret 进入 stdout 被 agent 回收 | redactor（已知值 + 高熵启发式）；SSH/HTTP 输出同样过滤 |
| T5 | 日志 / audit 落明文 | audit 只记 ref、action、结果码、目标 host 等元数据 |
| T6 | 磁盘上 vault 被直接读取 | KDF（口令/恢复密钥）+ AEAD；条目级加密 |
| T7 | package v2 丢失或被篡改 | 独立迁移密钥 + authenticated encryption；错误 key/篡改在写目标前失败；导入后仍需原口令/恢复密钥 |
| T8 | 本机程序误将凭据原值打印至标准输出或标准错误 | daemon 在返回执行结果前脱敏，只审计引用和执行元数据 |
| T9 | 跳板链路上多跳凭据泄漏 | jump 每跳独立 secret ref；材料只在 sm 控制的 ssh 调用中注入 |
| T10 | Windows Named Pipe 被抢占并窃取 token | 随机 endpoint、protected DACL、拒绝远程客户端；发送 token 前验证 server PID/SID/image |
| T11 | 恶意迁移归档做路径逃逸或资源耗尽 | 严格 allowlist、entry type/碰撞检查、大小上限、同父目录私有 staging 和原子安装 |

## 缓解但不根治（Accept residual）

- **本机执行**。本地 CLI 和 MCP 均能启动用户权限下的任意程序。程序及其子进程能读取注入的凭据，可能自行保存、转发或变换输出。调用方和程序必须可信。工作区沙箱只约束工作区接口。
- **本机恶意软件在 vault 已解锁时读内存**：MVP 不防 root；可文档化为威胁假设
- **同一 OS 用户权限下的任意进程**：可直接复制密文 vault；迁移密钥保护 package，不是本机 DLP
- **用户主动 `get` 后粘贴进聊天**：产品无法阻止人；可在 `get` 时警告

## 非目标（Out of scope for MVP）

- 远程攻击者在未获本机权限时的供应链/侧信道硬防
- 多用户 ACL、企业 SSO
- 防用户自己导出后泄露恢复密钥
- 对 agent 提示词注入的「语义级」防御（靠接口能力收缩，不靠 NLP）
- 保证 SSH 远端机器本身安全

## 安全原则（实现时检查清单）

1. **引用而非传值**：跨边界只传 `secret_ref` / profile 名
2. **最小回传**：成功/失败/脱敏摘要，默认截断长度
3. **默认拒绝**：agent get=deny；未知 action=deny；未知 host（http/ssh 策略开启时）=deny
4. **短暂持有**：解密材料用完即清；临时 key 文件 0600 且 defer 删除
5. **可迁移 ≠ 可明文同步**：package payload 做包级加密，内部 secret 仍保持 vault 层密文
6. **人机分权写死在协议层**，不靠系统提示词
