#!/usr/bin/env bash
# Build and install release dropcatd, dropcat, and shared web-ui into ~/.local
# with safe inode replacement (prevents macOS arm64 vnode signature SIGKILL)
# and automatic Developer ID signing (prevents repeated macOS Keychain prompts).

set -euo pipefail

PREFIX="${PREFIX:-${HOME}/.local}"
SKIP_BUILD="false"
SKIP_WEB="false"
SIGN_IDENTITY="${APPLE_SIGN_IDENTITY:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)        PREFIX="${2:-}"; shift 2 ;;
    --skip-build)    SKIP_BUILD="true"; shift 1 ;;
    --skip-web)      SKIP_WEB="true"; shift 1 ;;
    --sign-identity) SIGN_IDENTITY="${2:-}"; shift 2 ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/install-runtime-local.sh [--prefix ~/.local] [--skip-build] [--skip-web] [--sign-identity <ID>]
EOF
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [[ "${SKIP_BUILD}" != "true" ]]; then
  if [[ "${SKIP_WEB}" != "true" ]]; then
    npm --prefix apps/windows run build
  fi
  cargo build --release --locked --manifest-path crates/dropcat-runtime/Cargo.toml --bin dropcatd
  cargo build --release --locked --manifest-path crates/dropcat-cli/Cargo.toml --bin dropcat
fi

mkdir -p "${PREFIX}/bin" "${PREFIX}/share/dropcat"

# Always unlink before copying so macOS arm64 never reuses a cached vnode CS_BLOB.
rm -f "${PREFIX}/bin/dropcatd" "${PREFIX}/bin/dropcat"
cp crates/dropcat-runtime/target/release/dropcatd "${PREFIX}/bin/dropcatd"
cp crates/dropcat-cli/target/release/dropcat "${PREFIX}/bin/dropcat"
chmod 0755 "${PREFIX}/bin/dropcatd" "${PREFIX}/bin/dropcat"

if [[ -d apps/windows/dist ]]; then
  rm -rf "${PREFIX}/share/dropcat/web-ui"
  cp -R apps/windows/dist "${PREFIX}/share/dropcat/web-ui"
fi

if [[ "$(uname -s)" == "Darwin" ]]; then
  if [[ -z "${SIGN_IDENTITY}" ]]; then
    SIGN_IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Developer ID Application:[^"]*\)".*/\1/p' | head -n 1 || true)"
  fi
  if [[ -n "${SIGN_IDENTITY}" ]]; then
    echo "Signing with: ${SIGN_IDENTITY}"
    codesign --force --sign "${SIGN_IDENTITY}" --identifier com.dropcat.runtime --options runtime --timestamp "${PREFIX}/bin/dropcatd"
    codesign --force --sign "${SIGN_IDENTITY}" --identifier com.dropcat.cli --options runtime --timestamp "${PREFIX}/bin/dropcat"
    codesign --verify --strict "${PREFIX}/bin/dropcatd"
    codesign --verify --strict "${PREFIX}/bin/dropcat"
    codesign -dr - "${PREFIX}/bin/dropcatd"
  else
    echo "Warning: no Developer ID Application certificate found; binaries remain ad-hoc signed."
  fi
fi

echo "Installed:"
"${PREFIX}/bin/dropcatd" --version
"${PREFIX}/bin/dropcat" --version
