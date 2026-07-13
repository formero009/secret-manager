# sm — local secret manager

本地 Rust CLI：统一保管密码、Token、SSH 私钥等敏感数据。  
规格见 [`docs/SPEC.md`](docs/SPEC.md)；当前实现阶段 **P0**（vault + 人用 CRUD）。

## Build / Run

```bash
source "$HOME/.cargo/env"   # 若尚未配置 cargo
cargo build -p sm
cargo test
```

使用临时目录（**不要**用真实 `~/.sm` 做实验时可显式指定）：

```bash
export SM_HOME="$(mktemp -d)"
cargo run -p sm -- init
# 按提示设置口令；保存一次性展示的 base32 恢复密钥

echo 'my-password' | cargo run -p sm -- set ssh/prod --kind password
cargo run -p sm -- list
cargo run -p sm -- get ssh/prod
cargo run -p sm -- lock
cargo run -p sm -- unlock
cargo run -p sm -- status
```

非交互初始化（测试/脚本）：

```bash
SM_HOME=/tmp/sm-demo SM_PASSWORD='secret' cargo run -p sm -- init
```

## 命令（P0）

| 命令 | 说明 |
|------|------|
| `sm init` | 创建 vault，设置口令，展示恢复密钥一次 |
| `sm unlock` / `sm lock` / `sm status` | 会话管理 |
| `sm set <name> --kind password\|private_key\|token\|blob` | 从 stdin/TTY 读值（不进 argv） |
| `sm get <name>` / `sm list` / `sm rm <name>` | 读取 / 列表 / 删除 |

路径：默认 `~/.sm`，环境变量 `SM_HOME` 可覆盖。

## Workspace

```text
crates/sm-core/   # vault、crypto、types
crates/sm/        # 二进制 CLI
```
