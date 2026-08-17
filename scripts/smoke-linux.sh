#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "smoke-linux.sh requires Linux" >&2
  exit 2
fi

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

export SM_HOME="$work_dir/sm-home"
mkdir -p "$SM_HOME"

run_sm() {
  cargo run --quiet -p sm -- "$@"
}

if ! cargo test --workspace --quiet >"$work_dir/cargo-test.log" 2>&1; then
  echo "Linux workspace tests failed" >&2
  exit 1
fi

SM_PASSWORD="pm1-linux-password-fixture" run_sm init >"$work_dir/init.log"
printf '%s\n' 'pm1-linux-secret-fixture' |
  SM_NO_DAEMON=1 run_sm set api/linux --kind token >"$work_dir/set.log"

run_sm daemon start >"$work_dir/start.log"
run_sm daemon status >"$work_dir/status.log"
grep -q '^alive: true$' "$work_dir/status.log"

SM_PASSWORD="pm1-linux-password-fixture" run_sm unlock >"$work_dir/unlock.log"
run_sm profile set linux-target --action ssh --host 127.0.0.1 --user fixture \
  --auth-type password --secret api/linux >"$work_dir/profile.log"

run_sm run --with api/linux=PM1_TOKEN -- sh -c 'printf "%s" "$PM1_TOKEN"' >"$work_dir/run.log"
grep -q '\*\*\*REDACTED\*\*\*' "$work_dir/run.log"
! grep -q 'pm1-linux-secret-fixture' "$work_dir/run.log"

printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"linux-smoke","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' |
  run_sm mcp >"$work_dir/mcp.log"
grep -q 'use_transfer' "$work_dir/mcp.log"

run_sm audit --json -n 20 >"$work_dir/audit.log"
! grep -q 'pm1-linux-secret-fixture' "$work_dir/audit.log"

run_sm daemon stop >"$work_dir/stop.log"
