#!/usr/bin/env bash
# sm macOS/Linux smoke:
# init → set(--desc) → list → run(redacted) → workspace sandbox(read/.env block/exec redact)
# → migrate v2 → dual SM_HOME encrypted Git sync (temp SM_HOME only, never touches ~/.sm).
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
HOME_A="$TMP/home"
HOME_B="$TMP/import-home"

cleanup() {
  SM_HOME="$HOME_A" "$SM_BIN" daemon stop >/dev/null 2>&1 || true
  SM_HOME="$HOME_B" "$SM_BIN" daemon stop >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

export SM_HOME="$HOME_A"
export SM_PASSWORD="${SM_PASSWORD:-smoke-test-password}"
mkdir -p "$SM_HOME"

echo "==> SM_HOME=$SM_HOME"
echo "==> init"
"$SM_BIN" init >/dev/null

echo "==> set api/tok with --desc"
SECRET_VAL="smoke-token-value-DO-NOT-LEAK"
printf '%s\n' "$SECRET_VAL" | "$SM_BIN" set api/tok --kind password --desc "smoke API credential" >/dev/null

echo "==> list (expect name + description, no plaintext)"
LIST_OUT="$("$SM_BIN" list)"
echo "$LIST_OUT" | grep -q 'api/tok' || {
  echo "list missing api/tok: $LIST_OUT" >&2
  exit 1
}
echo "$LIST_OUT" | grep -q 'smoke API credential' || {
  echo "list missing description: $LIST_OUT" >&2
  exit 1
}
if echo "$LIST_OUT" | grep -q "$SECRET_VAL"; then
  echo "PLAINTEXT LEAK in list output: $LIST_OUT" >&2
  exit 1
fi

echo "==> run --with (expect redacted stdout)"
RUN_OUT="$("$SM_BIN" run --with api/tok=SMOKE_TOK -- printenv SMOKE_TOK 2>&1 || true)"
if echo "$RUN_OUT" | grep -q "$SECRET_VAL"; then
  echo "PLAINTEXT LEAK in run output: $RUN_OUT" >&2
  exit 1
fi
if ! echo "$RUN_OUT" | grep -q 'REDACTED'; then
  echo "expected redaction marker in: $RUN_OUT" >&2
  exit 1
fi

echo "==> workspace sandbox add, read, .env block, and exec redaction (via MCP)"
WS_DIR="$TMP/smoke-workspace"
mkdir -p "$WS_DIR/src"
printf 'hello smoke workspace\n' > "$WS_DIR/src/hello.txt"
printf 'TOP_SECRET_ENV=do-not-expose\n' > "$WS_DIR/.env"
printf 'leaked=%s\n' "$SECRET_VAL" > "$WS_DIR/src/diag.txt"

"$SM_BIN" workspace add "$WS_DIR" --name demo --mode workspace-dev --desc "smoke workspace" >/dev/null
WS_LIST="$("$SM_BIN" workspace list)"
echo "$WS_LIST" | grep -q 'demo' || {
  echo "workspace list missing demo: $WS_LIST" >&2
  exit 1
}

MCP_OUT="$(
  SM_HOME="$HOME_A" "$SM_BIN" mcp <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"workspace_read","arguments":{"workspace":"demo","path":"src/hello.txt"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"workspace_read","arguments":{"workspace":"demo","path":".env"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"workspace_exec","arguments":{"workspace":"demo","command":["cat","src/diag.txt"]}}}
EOF
)"

echo "$MCP_OUT" | grep -q 'hello smoke workspace' || {
  echo "workspace_read failed: $MCP_OUT" >&2
  exit 1
}
echo "$MCP_OUT" | grep -q 'policy_denied' || {
  echo "expected policy_denied for .env read: $MCP_OUT" >&2
  exit 1
}
if echo "$MCP_OUT" | grep -q 'do-not-expose'; then
  echo "PLAINTEXT LEAK of .env in MCP output: $MCP_OUT" >&2
  exit 1
fi
if echo "$MCP_OUT" | grep -q "$SECRET_VAL"; then
  echo "PLAINTEXT LEAK of vault secret in workspace_exec output: $MCP_OUT" >&2
  exit 1
fi
echo "$MCP_OUT" | grep -q 'REDACTED' || {
  echo "expected redaction in workspace_exec output: $MCP_OUT" >&2
  exit 1
}

MIGRATION_KEY="$TMP/migration.key"
BACKUP="$TMP/backup.smpkg"
echo "==> migrate keygen"
"$SM_BIN" migrate keygen "$MIGRATION_KEY" >/dev/null
echo "==> migrate export $BACKUP"
"$SM_BIN" migrate export "$BACKUP" -k "$MIGRATION_KEY" >/dev/null
[[ -f "$BACKUP" ]] || {
  echo "export missing $BACKUP" >&2
  exit 1
}

echo "==> migrate import into second SM_HOME"
export SM_HOME="$HOME_B"
"$SM_BIN" migrate import "$BACKUP" -k "$MIGRATION_KEY" >/dev/null
echo "==> unlock + list after import"
"$SM_BIN" unlock >/dev/null
LIST2="$("$SM_BIN" list)"
echo "$LIST2" | grep -q 'api/tok' || {
  echo "import list missing api/tok: $LIST2" >&2
  exit 1
}

echo "==> dual SM_HOME encrypted sync via local bare Git repository"
CLUSTER_KEY="$TMP/cluster.key"
BARE_GIT="$TMP/sync-bare.git"
mkdir -p "$BARE_GIT"
git -C "$BARE_GIT" init --bare -q

SM_HOME="$HOME_A" "$SM_BIN" machine init smoke-a --cluster-key-out "$CLUSTER_KEY" >/dev/null
SM_HOME="$HOME_B" "$SM_BIN" machine join smoke-b --cluster-key-file "$CLUSTER_KEY" >/dev/null

SM_HOME="$HOME_A" "$SM_BIN" sync config git \
  --enable \
  --repo "$TMP/git-a" \
  --remote "$BARE_GIT" \
  --branch main >/dev/null
SM_HOME="$HOME_B" "$SM_BIN" sync config git \
  --enable \
  --repo "$TMP/git-b" \
  --remote "$BARE_GIT" \
  --branch main >/dev/null

SYNC_SECRET="sync-secret-only-on-a-DO-NOT-LEAK"
printf '%s\n' "$SYNC_SECRET" | SM_HOME="$HOME_A" "$SM_BIN" set sync/from-a --kind token --desc "synced via git" >/dev/null

# Sync from A while locked, then pull on B
SM_HOME="$HOME_A" "$SM_BIN" lock >/dev/null
SM_HOME="$HOME_A" "$SM_BIN" sync >/dev/null
SM_HOME="$HOME_B" "$SM_BIN" sync >/dev/null

GOT_SYNC="$(SM_HOME="$HOME_B" "$SM_BIN" get sync/from-a)"
if [[ "$GOT_SYNC" != "$SYNC_SECRET" ]]; then
  echo "dual SM_HOME sync mismatch: got='$GOT_SYNC'" >&2
  exit 1
fi
if git -C "$BARE_GIT" cat-file --batch-all-objects --batch | grep -q "$SYNC_SECRET"; then
  echo "PLAINTEXT LEAK in bare git sync repository!" >&2
  exit 1
fi

echo "==> secret describe + completions smoke"
DESC_OUT="$(SM_HOME="$HOME_A" "$SM_BIN" secret describe api/tok)"
echo "$DESC_OUT" | grep -q 'smoke API credential' || {
  echo "secret describe missing description: $DESC_OUT" >&2
  exit 1
}
if echo "$DESC_OUT" | grep -q "$SECRET_VAL"; then
  echo "PLAINTEXT LEAK in secret describe output: $DESC_OUT" >&2
  exit 1
fi
COMP_OUT="$("$SM_BIN" completions zsh)"
echo "$COMP_OUT" | grep -q 'private-key' || {
  echo "completions zsh missing private-key" >&2
  exit 1
}

SM_HOME="$HOME_A" "$SM_BIN" daemon stop >/dev/null 2>&1 || true
SM_HOME="$HOME_B" "$SM_BIN" daemon stop >/dev/null 2>&1 || true
echo "OK smoke passed"
