#!/usr/bin/env bash
# sm 0.1.0 macOS PM3 smoke: init → set → list → run → migrate v2 (temp SM_HOME).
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
cleanup() {
  "$SM_BIN" daemon stop >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

export SM_HOME="$TMP/home"
export SM_PASSWORD="${SM_PASSWORD:-smoke-test-password}"
mkdir -p "$SM_HOME"

echo "==> SM_HOME=$SM_HOME"
echo "==> init"
"$SM_BIN" init >/dev/null

echo "==> set api/tok"
printf 'smoke-token-value-DO-NOT-LEAK\n' | "$SM_BIN" set api/tok --kind password >/dev/null

echo "==> list"
LIST_OUT="$("$SM_BIN" list)"
echo "$LIST_OUT" | grep -q 'api/tok' || {
  echo "list missing api/tok: $LIST_OUT" >&2
  exit 1
}

echo "==> run --with (expect redacted stdout)"
RUN_OUT="$("$SM_BIN" run --with api/tok=SMOKE_TOK -- printenv SMOKE_TOK 2>&1 || true)"
if echo "$RUN_OUT" | grep -q 'smoke-token-value-DO-NOT-LEAK'; then
  echo "PLAINTEXT LEAK in run output: $RUN_OUT" >&2
  exit 1
fi
if ! echo "$RUN_OUT" | grep -q 'REDACTED'; then
  echo "expected redaction marker in: $RUN_OUT" >&2
  exit 1
fi

MIGRATION_KEY="$TMP/migration.key"
BACKUP="$TMP/backup.smpkg"
echo "==> migrate keygen"
"$SM_BIN" migrate keygen "$MIGRATION_KEY" >/dev/null
echo "==> migrate export $BACKUP"
"$SM_BIN" migrate export "$BACKUP" --migration-key-file "$MIGRATION_KEY" >/dev/null
[[ -f "$BACKUP" ]] || {
  echo "export missing $BACKUP" >&2
  exit 1
}

# import into a fresh home
IMPORT_HOME="$TMP/import-home"
export SM_HOME="$IMPORT_HOME"
echo "==> migrate import"
"$SM_BIN" migrate import "$BACKUP" --migration-key-file "$MIGRATION_KEY" >/dev/null
echo "==> unlock + list after import"
"$SM_BIN" unlock >/dev/null
LIST2="$("$SM_BIN" list)"
echo "$LIST2" | grep -q 'api/tok' || {
  echo "import list missing api/tok: $LIST2" >&2
  exit 1
}

"$SM_BIN" daemon stop >/dev/null 2>&1 || true
echo "OK smoke passed"
