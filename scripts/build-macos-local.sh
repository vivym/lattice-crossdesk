#!/usr/bin/env bash
# Build CrossDesk for macOS on a local Mac (no GitHub Actions).
#
# Usage:
#   scripts/build-macos-local.sh [arm64|x86_64]
#
# Requires: macOS 14+, Xcode command line tools (or full Xcode), xmake >= 3.1.1.
# Produces crossdesk-macos-<arch>-<version>.pkg in the repository root.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "this script must run on macOS; use the Linux/container build for host binaries" >&2
  exit 2
fi

host_arch=$(uname -m)
case "${1:-$host_arch}" in
  arm64|aarch64) ARCH=arm64 ;;
  x86_64|amd64) ARCH=x86_64 ;;
  *) echo "unsupported architecture: ${1:-$host_arch}" >&2; exit 2 ;;
esac
if [[ "$ARCH" != "$host_arch" && ! ( "$ARCH" == "x86_64" && "$host_arch" == "amd64" ) ]]; then
  echo "warning: cross-building $ARCH on $host_arch is not supported by this script; building host arch" >&2
  ARCH="$host_arch"
fi

VERSION=${CROSSDESK_VERSION:-$(python3 scripts/version.py show desktop --field version)}
MINVER=${MACOSX_DEPLOYMENT_TARGET:-14.0}
export MACOSX_DEPLOYMENT_TARGET="$MINVER"

command -v xmake >/dev/null 2>&1 || { echo "xmake not found" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "python3 not found" >&2; exit 2; }

echo "== CrossDesk macOS local build: arch=$ARCH version=$VERSION minver=$MINVER =="
git submodule update --init --recursive
xmake repo -u
xmake f --target_minver="$MINVER" --CROSSDESK_VERSION="$VERSION" --USE_CUDA=false -vyD
xmake b -vy crossdesk

case "$ARCH" in
  arm64) pkg="./apps/desktop/scripts/macos/pkg_arm64.sh" ;;
  x86_64) pkg="./apps/desktop/scripts/macos/pkg_x64.sh" ;;
esac
chmod +x "$pkg"
"$pkg" "$VERSION"

artifact="crossdesk-macos-${ARCH}-${VERSION}.pkg"
[[ -f "$artifact" ]] || { echo "package script did not produce $artifact" >&2; exit 1; }
if [[ -x ./apps/desktop/scripts/macos/verify_app.sh ]]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  pkgutil --expand-full "$artifact" "$tmp/expanded"
  app=$(find "$tmp/expanded" -type d -name 'CrossDesk.app' -print -quit)
  [[ -n "$app" ]] && ./apps/desktop/scripts/macos/verify_app.sh "$app" "$ARCH" || true
fi
echo
echo "artifact: $ROOT/$artifact"
shasum -a 256 "$artifact"
