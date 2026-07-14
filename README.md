# sm — local secret manager

本地 Rust CLI + daemon：统一保管密码、Token、SSH 私钥等敏感数据。  
规格见 [`docs/SPEC.md`](docs/SPEC.md)。当前进度：**P0 + P1**（vault、daemon、本地 RPC、人/agent 分权）。

## Build / Test

```bash
source "$HOME/.cargo/env"   # 若尚未配置 cargo
cargo build -p sm
cargo test
```

## 快速试用（临时目录）

```bash
export SM_HOME="$(mktemp -d)"
cargo run -p sm -- init          # 或 SM_PASSWORD=... cargo run -p sm -- init
echo 'my-password' | cargo run -p sm -- set ssh/prod --kind password
cargo run -p sm -- list
cargo run -p sm -- get ssh/prod
cargo run -p sm -- lock
cargo run -p sm -- unlock
cargo run -p sm -- status
cargo run -p sm -- daemon status
```

CLI 默认会 **自动拉起 daemon** 并走本地 RPC。仅用进程内会话（无 daemon）时：

```bash
export SM_NO_DAEMON=1
```

## Daemon / Agent

```bash
cargo run -p sm -- daemon start   # 或 CLI 自动 start
# socket: $SM_HOME/runtime/smd.sock
# human token: $SM_HOME/runtime/human.token
# agent token: $SM_HOME/runtime/agent.token
```

Agent 连接：先 `rpc.hello`（`principal=agent` + agent token），再 `secret.list` / 后续 `use.*`。  
**`secret.get` 对 agent 恒为 `permission_denied`。**

## 命令

| 命令 | 说明 |
|------|------|
| `sm init` | 创建 vault，口令 + base32 恢复密钥 |
| `sm unlock` / `lock` / `status` | 会话 |
| `sm set` / `get` / `list` / `rm` | 人用 CRUD（get 仅 human） |
| `sm daemon run\|start\|stop\|status` | 守护进程 |

## Workspace

```text
crates/sm-core/   # vault、crypto、session
crates/sm-rpc/    # JSON-RPC 类型与权限矩阵
crates/sm/        # CLI + daemon
```

后续阶段见 [`docs/IMPLEMENTATION-PLAN.md`](docs/IMPLEMENTATION-PLAN.md)。
