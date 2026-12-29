#!/usr/bin/env bash
# Use the real Release binary and a local stand-in for GitHub's download endpoint.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
src=${1:-$root/target/release/sm}
version=$("$src" --version)
tag=v${version#sm }
tmp=$(mktemp -d /tmp/sm-inst.XXXXXXXX)
export HOME="$tmp/home" SM_LAUNCHD=0 SM_INSTALL_SKILLS=0
export SM_HOME="$HOME/.sm" SM_DEVICE_KEYSTORE_DIR="$tmp/keys"
unset SM_INSTALL_PATH
bin="$HOME/.local/bin/sm"
cleanup() {
  if [[ -x "$bin" ]]; then "$bin" daemon stop >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

case "$(uname -m)" in arm64|aarch64) arch=aarch64 ;; *) arch=x86_64 ;; esac
case "$(uname -s)" in Darwin) asset=sm-$arch-apple-darwin ;; Linux) asset=sm-$arch-unknown-linux-gnu ;; esac
export fixtures="$tmp/downloads"
mkdir -p "$fixtures" "$tmp/tools" "$SM_HOME/vault"
cp "$src" "$fixtures/$asset"
(cd "$fixtures" && shasum -a 256 "$asset" > SHA256SUMS)
cat > "$tmp/tools/curl" <<'CURL'
#!/usr/bin/env bash
set -eu
while [[ $# -gt 0 && $1 != https://* ]]; do shift; done
[[ "$1" == "https://github.com/formero009/secret-manager/releases/$channel/"* && "$2" == -o ]]
cp "$fixtures/${1##*/}" "$3"
CURL
chmod +x "$tmp/tools/curl"
export PATH="$tmp/tools:$PATH" channel=latest/download

reject() {
  if "$root/installer.sh" "$@" >"$tmp/error" 2>&1; then
    echo "unexpected install success: $*" >&2
    exit 1
  fi
}

# A missing device binding must not replace an old sm or touch the vault.
mkdir -p "$(dirname "$bin")"
echo original > "$bin"
touch "$SM_HOME/vault/master.wrap"
reject
grep -q 'no device binding' "$tmp/error"
grep -qx original "$bin"
[[ -e "$SM_HOME/vault/master.wrap" ]]
mv "$SM_HOME/vault" "$tmp/legacy"
mv "$bin" "$tmp/original"
reject --version ../main
reject --listen 127.0.0.1:18443
reject --binary "$src" --version "$tag"
[[ ! -e "$bin" ]]

# Exercise the stdin entry point, then repeat with a pinned version.
bash -s -- --no-skills < "$root/installer.sh"
cmp "$src" "$bin"
pid=$(cat "$SM_HOME/runtime/smd.pid")
# Only test data. Keep both the vault and the device store under the temporary HOME.
openssl rand -hex 32 | "$bin" init --name installer-test --password-stdin >/dev/null
cp "$SM_HOME/device_capsule.json" "$tmp/capsule"
export channel=download/$tag
"$root/installer.sh" --version "$tag"
[[ "$pid" == "$(cat "$SM_HOME/runtime/smd.pid")" ]]

# Neither a corrupt download nor a mismatched version may stop the daemon.
echo corrupt >> "$fixtures/$asset"
reject --version "$tag"
grep -q 'SHA-256 mismatch' "$tmp/error"
cp "$src" "$fixtures/$asset"
export channel=download/v99.99.99
reject --version v99.99.99
grep -q 'does not match' "$tmp/error"
[[ "$pid" == "$(cat "$SM_HOME/runtime/smd.pid")" ]]

# Simulate a release that passes --version but cannot start its daemon.
cat > "$tmp/broken" <<'BROKEN'
#!/usr/bin/env bash
[[ "$1" == --version ]] || exit 1
echo "sm 99.0.0"
BROKEN
chmod +x "$tmp/broken"
reject --binary "$tmp/broken"
grep -q 'restoring previous executable' "$tmp/error"
cmp "$src" "$bin"
grep -q '^alive: true$' <<<"$("$bin" daemon status)"
[[ "$pid" != "$(cat "$SM_HOME/runtime/smd.pid")" ]]
cmp "$tmp/capsule" "$SM_HOME/device_capsule.json"
echo "installer checks passed ($asset)"
