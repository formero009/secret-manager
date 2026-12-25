#!/usr/bin/env bash
# Build, atomically install, and restart exactly one local sm daemon.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SM_HOME="${SM_HOME:-$HOME/.sm}"
INSTALL_PATH="${SM_INSTALL_PATH:-$HOME/.cargo/bin/sm}"
LAUNCH_LABEL="${SM_LAUNCH_LABEL:-com.formero.sm-daemon}"
LAUNCH_MODE="${SM_LAUNCHD:-auto}"
INSTALL_SKILLS="${SM_INSTALL_SKILLS:-1}"
RUNTIME_DIR="$SM_HOME/runtime"
PID_FILE="$RUNTIME_DIR/smd.pid"
SOCKET_FILE="$RUNTIME_DIR/smd.sock"
RELEASE_BIN="$ROOT/target/release/sm"

case "$LAUNCH_MODE" in
  auto | 0 | 1) ;;
  *)
    echo "SM_LAUNCHD must be auto, 0, or 1" >&2
    exit 2
    ;;
esac

case "$INSTALL_SKILLS" in
  0 | 1) ;;
  *)
    echo "SM_INSTALL_SKILLS must be 0 or 1" >&2
    exit 2
    ;;
esac

INSTALL_DIR="$(dirname "$INSTALL_PATH")"
mkdir -p "$INSTALL_DIR"
if [[ ! -w "$INSTALL_DIR" ]]; then
  echo "install directory is not writable: $INSTALL_DIR" >&2
  echo "Choose a user-owned SM_INSTALL_PATH; do not run this script with sudo." >&2
  exit 1
fi

echo "==> build release"
cargo build --manifest-path "$ROOT/Cargo.toml" --release -p sm
"$RELEASE_BIN" --version >/dev/null

daemon_command() {
  ps -p "$1" -o command= 2>/dev/null || true
}

validate_daemon_pid() {
  local pid="$1"
  local command
  [[ "$pid" =~ ^[0-9]+$ ]] || {
    echo "invalid daemon pid: $pid" >&2
    exit 1
  }
  kill -0 "$pid" 2>/dev/null || return 0
  command="$(daemon_command "$pid")"
  if [[ "$command" != *"sm daemon run"* ]]; then
    echo "refusing to stop pid $pid because it is not an sm daemon: $command" >&2
    exit 1
  fi
}

stop_daemon_pid() {
  local pid="$1"
  local attempt
  local command
  kill -0 "$pid" 2>/dev/null || return 0
  command="$(daemon_command "$pid")"
  [[ -n "$command" ]] || return 0
  validate_daemon_pid "$pid"
  echo "==> stop daemon pid $pid"
  kill -TERM "$pid" 2>/dev/null || return 0
  for attempt in {1..50}; do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.1
  done
  echo "==> force stop daemon pid $pid"
  kill -KILL "$pid"
  for attempt in {1..20}; do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.1
  done
  echo "daemon pid $pid did not exit" >&2
  exit 1
}

daemon_pid=""
if [[ -f "$PID_FILE" ]]; then
  daemon_pid="$(tr -d '[:space:]' < "$PID_FILE")"
  validate_daemon_pid "$daemon_pid"
fi

socket_pid=""
if [[ -S "$SOCKET_FILE" ]] && command -v lsof >/dev/null 2>&1; then
  socket_pid="$(lsof -t "$SOCKET_FILE" 2>/dev/null | head -n 1 || true)"
  if [[ -n "$socket_pid" ]]; then
    validate_daemon_pid "$socket_pid"
  fi
fi

use_launchd=0
launch_domain="gui/$(id -u)"
if [[ "$(uname -s)" == "Darwin" && "$LAUNCH_MODE" != "0" ]]; then
  if launchctl print "$launch_domain/$LAUNCH_LABEL" >/dev/null 2>&1; then
    use_launchd=1
  elif [[ "$LAUNCH_MODE" == "1" ]]; then
    use_launchd=1
  fi
fi

if [[ "$use_launchd" == "1" ]]; then
  echo "==> unload launchd job $LAUNCH_LABEL"
  launchctl remove "$LAUNCH_LABEL" 2>/dev/null || true
fi

if [[ -n "$daemon_pid" ]]; then
  stop_daemon_pid "$daemon_pid"
fi
if [[ -n "$socket_pid" && "$socket_pid" != "$daemon_pid" ]]; then
  stop_daemon_pid "$socket_pid"
fi

# The pid file covers the reachable daemon. The launchd removal above covers a
# second, unlinked daemon from older releases. Only remove these exact runtime
# files after both shutdown paths have completed.
rm -f "$SOCKET_FILE" "$PID_FILE"

install_tmp="$(mktemp "$INSTALL_PATH.tmp.XXXXXX")"
cleanup_tmp() {
  if [[ -n "${install_tmp:-}" && -e "$install_tmp" ]]; then
    rm -f "$install_tmp"
  fi
  return 0
}
trap cleanup_tmp EXIT
install -m 0755 "$RELEASE_BIN" "$install_tmp"
mv -f "$install_tmp" "$INSTALL_PATH"
install_tmp=""

if [[ "$use_launchd" == "1" ]]; then
  echo "==> start launchd job $LAUNCH_LABEL"
  if [[ "$SM_HOME" == "$HOME/.sm" ]]; then
    launchctl submit -l "$LAUNCH_LABEL" -- "$INSTALL_PATH" daemon run
  else
    launchctl submit -l "$LAUNCH_LABEL" -- /usr/bin/env "SM_HOME=$SM_HOME" "$INSTALL_PATH" daemon run
  fi
else
  echo "==> start daemon"
  SM_HOME="$SM_HOME" "$INSTALL_PATH" daemon start >/dev/null
fi

status=""
for attempt in {1..80}; do
  status="$(SM_HOME="$SM_HOME" "$INSTALL_PATH" daemon status 2>&1 || true)"
  if grep -q '^alive: true$' <<<"$status" \
    && grep -q '^server: sm-daemon-api/' <<<"$status" \
    && grep -q '^build: fnv1a64:' <<<"$status"; then
    break
  fi
  sleep 0.1
done

if ! grep -q '^alive: true$' <<<"$status" \
  || ! grep -q '^server: sm-daemon-api/' <<<"$status" \
  || ! grep -q '^build: fnv1a64:' <<<"$status"; then
  echo "new daemon failed compatibility checks:" >&2
  echo "$status" >&2
  exit 1
fi

new_pid="$(tr -d '[:space:]' < "$PID_FILE")"
new_command="$(daemon_command "$new_pid")"
if [[ "$new_command" != *"$INSTALL_PATH daemon run"* ]]; then
  echo "new daemon uses an unexpected executable: $new_command" >&2
  exit 1
fi

daemon_processes="$(ps -axo command= | awk '$0 ~ /(^|\/)sm daemon run$/ { print }')"
daemon_count="$(awk 'NF { count++ } END { print count + 0 }' <<<"$daemon_processes")"
if [[ "$daemon_count" != "1" ]]; then
  echo "expected exactly one sm daemon, found $daemon_count:" >&2
  echo "$daemon_processes" >&2
  exit 1
fi

echo "==> installed $INSTALL_PATH"
echo "$status"

if [[ "$INSTALL_SKILLS" == "1" ]]; then
  echo "==> sync embedded sm skill"
  "$INSTALL_PATH" skill install
else
  echo "==> skip embedded sm skill install (SM_INSTALL_SKILLS=0)"
fi
