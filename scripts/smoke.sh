#!/usr/bin/env bash
# sm macOS/Linux smoke:
# temporary local Hub -> init --hub -> set(--desc) -> list/describe -> policy list
# -> run(printenv blocked, no plaintext leak)
# -> workspace CLI + MCP (files/write/read/edit/search/exec, .env block, redact)
# -> migrate v2 -> sync status / lan config -> completions.
# Uses temporary SM_HOME and SM_DEVICE_KEYSTORE_DIR only; never touches ~/.sm or login keychain.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck source=/dev/null
  source "$HOME/.cargo/env"
fi

echo "==> build sm"
cargo build -q -p sm

SM_BIN="${SM_BIN:-$ROOT/target/debug/sm}"
if [[ ! -x "$SM_BIN" ]]; then
  echo "sm binary not found: $SM_BIN" >&2
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/sm-smoke.XXXXXX")"
HOME_A="$TMP/home-a"
HOME_B="$TMP/home-b"
KS_A="$TMP/ks-a"
KS_B="$TMP/ks-b"
HUB_DIR="$TMP/hub"
HUB_TOKEN="$HUB_DIR/hub.token"
HUB_PID=""

cleanup() {
  SM_HOME="$HOME_A" SM_DEVICE_KEYSTORE_DIR="$KS_A" "$SM_BIN" daemon stop >/dev/null 2>&1 || true
  SM_HOME="$HOME_B" SM_DEVICE_KEYSTORE_DIR="$KS_B" "$SM_BIN" daemon stop >/dev/null 2>&1 || true
  if [[ -n "$HUB_PID" ]]; then
    kill "$HUB_PID" >/dev/null 2>&1 || true
    wait "$HUB_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

mkdir -m 0700 -p "$HOME_A" "$KS_A" "$KS_B" "$HUB_DIR"
ROOT_PW="${SM_SMOKE_PASSWORD:-smoke-test-password-123}"

HUB_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
HUB_ADDR="127.0.0.1:$HUB_PORT"
HUB_URL="smhub://$HUB_ADDR"

echo "==> start temporary sm hub ($HUB_URL)"
printf '%s\n' "$ROOT_PW" | "$SM_BIN" hub init --data-dir "$HUB_DIR" -k "$HUB_TOKEN" --root-password-stdin >/dev/null
"$SM_BIN" hub run -l "$HUB_ADDR" --data-dir "$HUB_DIR" -k "$HUB_TOKEN" >"$TMP/hub.log" 2>&1 &
HUB_PID=$!

for _ in $(seq 1 50); do
  if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', $HUB_PORT), 0.2); s.close()" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

export SM_HOME="$HOME_A"
export SM_DEVICE_KEYSTORE_DIR="$KS_A"

echo "==> init node smoke-a with temporary hub"
printf '%s\n' "$ROOT_PW" | "$SM_BIN" init --name smoke-a --hub "$HUB_URL" -k "$HUB_TOKEN" --password-stdin >/dev/null
"$SM_BIN" daemon start >/dev/null

for _ in $(seq 1 50); do
  if "$SM_BIN" status --json 2>/dev/null | grep -q '"unlocked": true'; then
    break
  fi
  sleep 0.1
done

echo "==> policy list (read-only)"
"$SM_BIN" policy list --json | grep -q '"max_bytes_human"'

echo "==> set api/tok with --desc"
SECRET_VAL="smoke-token-value-DO-NOT-LEAK"
printf '%s\n' "$SECRET_VAL" | "$SM_BIN" set api/tok --kind password --desc "smoke API credential" >/dev/null

echo "==> list & describe (expect metadata, no plaintext)"
LIST_OUT="$("$SM_BIN" list)"
echo "$LIST_OUT" | grep -q 'api/tok'
echo "$LIST_OUT" | grep -q 'smoke API credential'
if echo "$LIST_OUT" | grep -q "$SECRET_VAL"; then
  echo "PLAINTEXT LEAK in list output" >&2
  exit 1
fi
DESC_OUT="$("$SM_BIN" secret describe api/tok)"
echo "$DESC_OUT" | grep -q 'smoke API credential'
if echo "$DESC_OUT" | grep -q "$SECRET_VAL"; then
  echo "PLAINTEXT LEAK in secret describe output" >&2
  exit 1
fi

echo "==> run --with printenv (expect denied by policy and no leak)"
RUN_OUT="$("$SM_BIN" run --with api/tok=SMOKE_TOK -- printenv SMOKE_TOK 2>&1 || true)"
if echo "$RUN_OUT" | grep -q "$SECRET_VAL"; then
  echo "PLAINTEXT LEAK in run output" >&2
  exit 1
fi

echo "==> workspace CLI + MCP checks"
WS_DIR="$TMP/smoke-workspace"
mkdir -p "$WS_DIR/src"
printf 'hello smoke workspace\n' > "$WS_DIR/src/hello.txt"
printf 'TOP_SECRET_ENV=do-not-expose\n' > "$WS_DIR/.env"
printf 'leaked=%s\n' "$SECRET_VAL" > "$WS_DIR/src/diag.txt"

"$SM_BIN" workspace add "$WS_DIR" --name demo --mode workspace-dev --desc "smoke workspace" >/dev/null
"$SM_BIN" workspace list | grep -q 'demo'
"$SM_BIN" workspace files demo src | grep -q 'hello.txt'
printf 'line-one\nline-two\n' | "$SM_BIN" workspace write demo src/note.txt --create-dirs >/dev/null
"$SM_BIN" workspace edit demo src/note.txt --old line-two --new line-2 >/dev/null
"$SM_BIN" workspace read demo src/note.txt | grep -q 'line-2'
"$SM_BIN" workspace search demo line-2 | grep -q 'note.txt'
EXEC_OUT="$("$SM_BIN" workspace exec demo -- cat src/diag.txt)"
if echo "$EXEC_OUT" | grep -q "$SECRET_VAL"; then
  echo "PLAINTEXT LEAK in workspace exec output" >&2
  exit 1
fi
echo "$EXEC_OUT" | grep -q 'REDACTED'

MCP_OUT="$(
  "$SM_BIN" mcp <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"workspace_read","arguments":{"workspace":"demo","path":".env"}}}
EOF
)"
echo "$MCP_OUT" | grep -q 'policy_denied'
if echo "$MCP_OUT" | grep -qE '"name"[[:space:]]*:[[:space:]]*"(secret_get|peer_exec|peer_transfer|machine_invite|policy_)'; then
  echo "FORBIDDEN tool leaked in MCP tools/list: $MCP_OUT" >&2
  exit 1
fi
if echo "$MCP_OUT" | grep -q 'do-not-expose'; then
  echo "PLAINTEXT LEAK of .env in MCP output" >&2
  exit 1
fi

echo "==> sync config lan + sync status"
"$SM_BIN" sync config lan on >/dev/null
"$SM_BIN" sync status --json | grep -q '"lan_enabled": true'

echo "==> migrate v2 keygen/export/import into second isolated SM_HOME"
MIGRATION_KEY="$TMP/migration.key"
BACKUP="$TMP/backup.smpkg"
"$SM_BIN" migrate keygen "$MIGRATION_KEY" >/dev/null
"$SM_BIN" migrate export "$BACKUP" -k "$MIGRATION_KEY" >/dev/null
[[ -f "$BACKUP" ]]
SM_HOME="$HOME_B" SM_DEVICE_KEYSTORE_DIR="$KS_B" "$SM_BIN" migrate import "$BACKUP" -k "$MIGRATION_KEY" >/dev/null

echo "==> completions check"
COMP_OUT="$("$SM_BIN" completions zsh)"
echo "$COMP_OUT" | grep -q 'private-key'
echo "$COMP_OUT" | grep -q 'offline-unlock'
echo "$COMP_OUT" | grep -q 'files'
echo "$COMP_OUT" | grep -q 'exec'

echo "OK smoke passed"
