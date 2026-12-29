#!/usr/bin/env bash
# Standalone GitHub Release installer. Keep compatible with macOS Bash 3.2.
set -euo pipefail

die() { echo "sm installer: $*" >&2; exit 1; }

usage() {
  cat <<'HELP'
Usage: bash installer.sh [--version vX.Y.Z | --ref BRANCH | --from-source | --binary PATH] [--bin-dir DIR] [--no-skills]
       sudo bash installer.sh --hub [--listen IPv4:PORT] [--version vX.Y.Z]

Install or upgrade sm for the current user (macOS/Linux).
  --version       Pin a GitHub Release instead of the latest stable version.
  --ref           Clone a GitHub branch or tag, then build with Cargo.
  --binary        Use a trusted local sm binary (no download).
  --from-source   Build this checkout with Cargo and Cargo.lock.
  --bin-dir       Directory for sm (default ~/.local/bin, reuse ~/.cargo/bin/sm).
  --no-skills     Skip installation of the embedded Agent Skill.
  --hub           Install a Linux systemd service as smhub. First setup needs a TTY.
  --listen        Hub address (new service default 127.0.0.1:18443).
HELP
}

asset_name() {
  local arch os
  case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) die "unsupported CPU: $(uname -m)" ;;
  esac
  case "$(uname -s)" in
    Darwin) os=apple-darwin ;;
    Linux)
      getconf GNU_LIBC_VERSION >/dev/null 2>&1 || die "Linux downloads require glibc. Use a local build instead."
      os=unknown-linux-gnu ;;
    *) die "only Linux and macOS are supported" ;;
  esac
  echo "sm-$arch-$os"
}

download_release() {
  local url asset expected actual
  asset=$(asset_name)
  url=https://github.com/formero009/secret-manager/releases
  if [[ "$version" == latest ]]; then
    url="$url/latest/download"
  else
    url="$url/download/$version"
  fi
  echo "==> Download $asset ($version)"
  local curl_opts=(-q -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 300)
  curl "${curl_opts[@]}" "$url/SHA256SUMS" -o "$work/SHA256SUMS"
  expected=$(awk -v file="$asset" '$2 == file && NF == 2 {print $1}' "$work/SHA256SUMS")
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || die "missing or invalid checksum for $asset"
  curl "${curl_opts[@]}" "$url/$asset" -o "$work/sm"
  if command -v sha256sum >/dev/null; then
    actual=$(sha256sum < "$work/sm")
  else
    actual=$(shasum -a 256 < "$work/sm")
  fi
  [[ "${actual%% *}" == "$expected" ]] || die "SHA-256 mismatch for $asset"
  chmod 755 "$work/sm"
}

check_vault() {
  local root=$1
  if [[ -e "$root/vault" && ( ! -f "$root/device_capsule.json" || ! -s "$root/device_capsule.json" ) ]]; then
    die "vault at $root has no device binding. Keep the old sm and migrate or recover the vault before upgrading."
  fi
}

prepare_client() {
  export SM_HOME="${SM_HOME:-$HOME/.sm}"
  check_vault "$SM_HOME"
  if [[ -z "$dest" ]]; then
    dest="$HOME/.local/bin/sm"
    if [[ ! -e "$dest" && -e "$HOME/.cargo/bin/sm" ]]; then
      dest="$HOME/.cargo/bin/sm"
    fi
  fi
  if [[ "$dest" -ef "$HOME/.cargo/bin/sm" || "$dest" -ef "$HOME/.local/bin/sm" ]]; then
    check_vault "$HOME/.sm"
  fi
  case "$skills" in 0|1) ;; *) die "SM_INSTALL_SKILLS must be 0 or 1" ;; esac
  case "$launch_mode" in auto|0|1) ;; *) die "SM_LAUNCHD must be auto, 0 or 1" ;; esac
  if [[ "$(uname -s)" == Darwin && "$launch_mode" != 0 ]]; then
    if [[ "$SM_HOME" != "$HOME/.sm" && -z "${SM_LAUNCH_LABEL:-}" ]]; then
      [[ "$launch_mode" == auto ]] || die "set SM_LAUNCH_LABEL for a separate SM_HOME"
    elif launchctl print "gui/$(id -u)/$label" >/dev/null 2>&1; then
      launch_loaded=1
      launch=1
    elif [[ "$launch_mode" == 1 ]]; then
      launch=1
    fi
  fi
}

stop_client() {
  if [[ "$launch_loaded" == 1 ]]; then
    launchctl remove "$label" || return 1
    launch_loaded=0
    for _ in {1..50}; do
      [[ ! -S "$SM_HOME/runtime/smd.sock" ]] && break
      sleep 0.1
    done
  fi
  if [[ -S "$SM_HOME/runtime/smd.sock" || -f "$SM_HOME/runtime/smd.pid" ]]; then
    # The daemon command checks the peer identity before signalling any PID.
    "$dest" daemon stop >/dev/null || return 1
  fi
}

start_client() {
  if [[ "$launch" == 1 ]]; then
    launchctl submit -l "$label" -- /usr/bin/env "SM_HOME=$SM_HOME" "$dest" daemon run || return 1
    launch_loaded=1
  else
    "$dest" daemon start >/dev/null || return 1
  fi
}

check_client() {
  local status pid cmd count
  status=$("$dest" daemon status) || return 1
  grep -qx 'alive: true' <<<"$status" || return 1
  grep -q '^server: sm-daemon-api/' <<<"$status" || return 1
  grep -q '^build: fnv1a64:' <<<"$status" || return 1
  pid=$(awk '/^pid: / {print $2}' <<<"$status")
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  cmd=$(ps -ww -p "$pid" -o command=) || return 1
  [[ "$cmd" == "$dest daemon run" ]] || return 1
  count=$(ps -axww -o command= | awk -v cmd="$dest daemon run" '$0 == cmd {n++} END {print n+0}')
  [[ "$count" == 1 ]] || return 1
  echo "$status"
}

activate_client() {
  if [[ "$replaced" == 0 ]] && check_client; then
    return
  fi
  start_client
  for _ in {1..80}; do
    if check_client; then return; fi
    sleep 0.1
  done
  die "new sm daemon failed RPC, build or process checks"
}

prepare_hub() {
  [[ "$(uname -s)" == Linux && "$EUID" == 0 ]] || die "--hub requires root on Linux with systemd"
  [[ -d /run/systemd/system ]] || die "systemd is not running"
  dest=/usr/local/bin/sm
  unit=/etc/systemd/system/sm-hub.service
  data=/var/lib/sm-hub
  [[ ! -L "$data" && ! -L "$unit" ]] || die "refusing symlinked Hub paths"
  if [[ -e "$unit" ]]; then
    # Never replace a hand-maintained unit or silently reset its listen address.
    if ! grep -Fxq 'User=smhub' "$unit" || ! grep -Fq "ExecStart=$dest hub run " "$unit" ||
       ! grep -Fq -- "--data-dir $data" "$unit" || ! grep -Fq -- "--token-file $data/hub.token" "$unit"; then
      die "unrecognized sm-hub.service"
    fi
    if [[ -n "$listen" ]]; then
      grep -Fq -- "--listen $listen " "$unit" || die "edit the existing unit to change its address"
    fi
  elif systemctl cat sm-hub.service >/dev/null 2>&1; then
    die "sm-hub.service is already managed elsewhere"
  fi
  [[ -n "$listen" ]] || listen=127.0.0.1:18443
  [[ "$listen" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}:[1-9][0-9]{0,4}$ ]] || die "expected IPv4:PORT"
  local ip port part
  ip=${listen%:*}
  port=${listen##*:}
  (( port >= 1024 && port <= 65535 )) || die "port must be 1024-65535"
  for part in ${ip//./ }; do
    (( 10#$part < 256 )) || die "invalid IPv4 address"
  done
  if [[ -L "$data/hub_state.json" || -L "$data/hub.token" ]]; then
    die "refusing symlinked Hub state or token"
  fi
  if systemctl is-active --quiet sm-hub; then hub_running=1; fi
  if [[ -e "$data/hub_state.json" ]]; then
    [[ -s "$data/hub_state.json" && -s "$data/hub.token" ]] || die "incomplete Hub state; restore the original files"
  elif [[ ! -t 0 || ! -t 1 ]]; then
    # An already running, token-only Hub can upgrade without creating a new trust anchor.
    if [[ "$hub_running" != 1 || ! -f "$unit" || ! -s "$data/hub.token" ]]; then
      die "initial Hub setup needs a terminal. Download installer.sh first, then run sudo bash installer.sh --hub"
    fi
    echo "Existing Hub has no root trust anchor. Device binding still requires sm hub init." >&2
    keep_pending=1
  fi
  if systemctl is-enabled --quiet sm-hub; then hub_enabled=1; fi
}

activate_hub() {
  if ! id smhub >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir "$data" --shell /usr/sbin/nologin smhub
  fi
  [[ "$(id -u smhub)" != 0 && "$(id -gn smhub)" == smhub ]] || die "unsafe smhub account"
  case "$(getent passwd smhub | cut -d: -f7)" in
    */nologin|*/false) ;;
    *) die "smhub must be a dedicated non-login account" ;;
  esac
  if [[ -d "$data" ]]; then
    [[ "$(stat -c %u "$data")" == "$(id -u smhub)" ]] || die "unexpected owner of $data"
  else
    install -d -o smhub -g smhub -m 0700 "$data"
  fi
  if [[ "$keep_pending" == 0 && ! -e "$data/hub_state.json" ]]; then
    runuser -u smhub -- "$dest" hub init --data-dir "$data"
    initialized=1
  fi
  if [[ ! -e "$unit" ]]; then
    cat >"$work/service" <<UNIT
[Unit]
Description=sm Hub
After=network.target

[Service]
User=smhub
Group=smhub
ExecStart=$dest hub run --listen $listen --data-dir $data --token-file $data/hub.token
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=$data

[Install]
WantedBy=multi-user.target
UNIT
    install -m 0644 "$work/service" "$unit"
    created_unit=1
    systemctl daemon-reload
  fi
  systemctl enable sm-hub.service
  if [[ "$replaced" == 1 || "$hub_running" == 0 || "$initialized" == 1 ]]; then
    systemctl restart sm-hub.service
  fi
  sleep 1
  systemctl is-active --quiet sm-hub.service || die "sm-hub failed to start (see journalctl -u sm-hub)"
  echo "==> sm-hub active. Keep $data/hub.token private."
}

cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [[ "$rollback" == 1 ]]; then
    echo "==> Installation failed, restoring previous executable" >&2
    if [[ "$hub" == 1 ]]; then
      if [[ "$hub_running" == 0 ]]; then systemctl stop sm-hub >/dev/null 2>&1; fi
      if [[ "$hub_enabled" == 0 ]]; then systemctl disable sm-hub >/dev/null 2>&1; fi
      if [[ "$created_unit" == 1 ]]; then rm -f "$unit"; systemctl daemon-reload; fi
    elif [[ "$replaced" == 1 ]]; then
      stop_client
    fi
    if [[ -e "$work/previous" ]]; then
      mv -f "$work/previous" "$dest" || { echo "Recover sm from $work/previous" >&2; exit 1; }
      if [[ "$hub_running" == 1 ]]; then systemctl restart sm-hub; fi
      if [[ "$client_running" == 1 ]]; then start_client; fi
    elif [[ "$replaced" == 1 ]]; then
      rm -f "$dest"
    fi
  fi
  rm -rf "$work"
  exit "$rc"
}

main() {
  version=latest
  source_dir="" ref="" binary="" listen=""
  hub=0 hub_running=0 hub_enabled=0 created_unit=0 initialized=0 keep_pending=0
  launch=0 launch_loaded=0 client_running=0
  replaced=0 rollback=0
  dest="${SM_INSTALL_PATH:-}"
  skills="${SM_INSTALL_SKILLS:-1}"
  launch_mode="${SM_LAUNCHD:-auto}"
  label="${SM_LAUNCH_LABEL:-com.formero.sm-daemon}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --help|-h) usage; return ;;
      --hub) hub=1 ;;
      --listen) listen="${2:?--listen requires IPv4:PORT}"; shift ;;
      --version) version="${2:?--version requires vX.Y.Z}"; shift ;;
      --bin-dir) dest="${2:?--bin-dir requires an absolute path}/sm"; shift ;;
      --no-skills) skills=0 ;;
      --ref) ref="${2:?--ref requires a branch or tag}"; shift ;;
      --binary) binary="${2:?--binary requires a trusted local executable}"; shift ;;
      --from-source)
        [[ -n "${BASH_SOURCE[0]:-}" ]] || die "use --from-source from a checkout"
        source_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd) ;;
      *) die "unknown argument: $1 (try --help)" ;;
    esac
    shift
  done
  [[ "$version" == latest || "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "expected --version vX.Y.Z"
  local mode modes=0
  for mode in "$ref" "$source_dir" "$binary"; do
    if [[ -n "$mode" ]]; then modes=$((modes + 1)); fi
  done
  if [[ "$version" != latest ]]; then modes=$((modes + 1)); fi
  (( modes <= 1 )) || die "select only one of --version, --binary, --ref and --from-source"
  if [[ "$hub" == 1 ]]; then
    [[ -z "$dest" ]] || die "Hub installs to /usr/local/bin/sm"
    [[ -z "$source_dir$ref" ]] || die "build as a regular user and pass --binary PATH"
    prepare_hub
  else
    [[ -z "$listen" ]] || die "--listen requires --hub"
    prepare_client
  fi
  [[ "$dest" == /*/sm && ! -L "$dest" && ( ! -e "$dest" || -f "$dest" ) ]] || die "expected an absolute, non-symlink sm path: $dest"
  local dir built
  dir=$(dirname "$dest")
  mkdir -p "$dir"
  # sm resolves the physical executable path before spawning its daemon.
  dir=$(cd "$dir" && pwd -P)
  dest="$dir/sm"
  work=$(mktemp -d "$dir/.sm-install.XXXXXXXX")
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM

  if [[ -n "$ref" ]]; then
    source_dir="$work/src"
    git clone --depth 1 --single-branch --branch "$ref" https://github.com/formero009/secret-manager.git "$source_dir"
  fi
  if [[ -n "$source_dir" ]]; then
    local target="${CARGO_TARGET_DIR:-$source_dir/target}"
    cargo build --release --locked --manifest-path "$source_dir/Cargo.toml" --target-dir "$target" -p sm
    binary="$target/release/sm"
  fi
  if [[ -n "$binary" ]]; then
    install -m 0755 "$binary" "$work/sm"
  else
    download_release
  fi
  built=$("$work/sm" --version)
  [[ "$built" =~ ^sm\ [0-9]+\.[0-9]+\.[0-9]+$ ]] || die "unexpected executable version"
  [[ "$version" == latest || "$built" == "sm ${version#v}" ]] || die "download does not match $version"

  if ! cmp -s "$work/sm" "$dest"; then
    if [[ -e "$dest" ]]; then
      ln "$dest" "$work/previous"
      if [[ "$hub" == 0 && ( -S "$SM_HOME/runtime/smd.sock" || "$launch_loaded" == 1 ) ]]; then
        client_running=1
        stop_client
      fi
    fi
    rollback=1
    mv -f "$work/sm" "$dest"
    replaced=1
  fi
  if [[ "$hub" == 1 ]]; then
    rollback=1
    activate_hub
  else
    activate_client
  fi
  rollback=0
  echo "==> Installed $built at $dest"
  if [[ "$hub" == 0 ]]; then
    if [[ "$skills" == 1 ]]; then "$dest" skill install; fi
    if [[ "$(command -v sm || true)" != "$dest" ]]; then
      printf "Add to your shell profile: export PATH=%q:\$PATH\n" "$dir"
    fi
  fi
}

main "$@"
