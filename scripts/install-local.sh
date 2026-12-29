#!/usr/bin/env bash
# Keep the developer entry point and the Cargo path for fresh source installs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ ! -e "$HOME/.local/bin/sm" ]]; then
  export SM_INSTALL_PATH="${SM_INSTALL_PATH:-$HOME/.cargo/bin/sm}"
fi
exec "$ROOT/installer.sh" --from-source "$@"
