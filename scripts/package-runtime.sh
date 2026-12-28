#!/usr/bin/env bash
# Package DropCat headless Runtime Core (dropcatd), CLI (dropcat), and shared web-ui/
# into a self-contained .tar.gz archive + .sha256 checksum file.
#
# Layout inside archive:
#   dropcat-runtime-<version>-<target-label>/
#     bin/dropcatd
#     bin/dropcat
#     share/dropcat/web-ui/...
#     README.txt
#     LICENSE (if present in repo root)

set -euo pipefail

usage() {
  cat <<'EOF' >&2
Usage:
  scripts/package-runtime.sh \
    --version <VERSION> \
    --target-label <LABEL> \
    --dropcatd <PATH> \
    --dropcat <PATH> \
    --web-ui <DIR> \
    [--out-dir <DIR>] \
    [--sign-identity <APPLE_IDENTITY>] \
    [--adhoc-sign]
EOF
  exit 2
}

VERSION=""
TARGET_LABEL=""
DROPCATD_BIN=""
DROPCAT_BIN=""
WEB_UI_DIR=""
OUT_DIR="dist/runtime"
SIGN_IDENTITY=""
ADHOC_SIGN="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)        VERSION="${2:-}"; shift 2 ;;
    --target-label)   TARGET_LABEL="${2:-}"; shift 2 ;;
    --dropcatd)       DROPCATD_BIN="${2:-}"; shift 2 ;;
    --dropcat)        DROPCAT_BIN="${2:-}"; shift 2 ;;
    --web-ui)         WEB_UI_DIR="${2:-}"; shift 2 ;;
    --out-dir)        OUT_DIR="${2:-}"; shift 2 ;;
    --sign-identity)  SIGN_IDENTITY="${2:-}"; shift 2 ;;
    --adhoc-sign)     ADHOC_SIGN="true"; shift 1 ;;
    -h|--help)        usage ;;
    *)                echo "Unknown argument: $1" >&2; usage ;;
  esac
done

if [[ -z "${VERSION}" || -z "${TARGET_LABEL}" || -z "${DROPCATD_BIN}" || -z "${DROPCAT_BIN}" || -z "${WEB_UI_DIR}" ]]; then
  echo "Error: missing required arguments." >&2
  usage
fi

if [[ ! -f "${DROPCATD_BIN}" ]]; then
  echo "Error: dropcatd binary not found: ${DROPCATD_BIN}" >&2
  exit 1
fi
if [[ ! -f "${DROPCAT_BIN}" ]]; then
  echo "Error: dropcat binary not found: ${DROPCAT_BIN}" >&2
  exit 1
fi
if [[ ! -f "${WEB_UI_DIR}/index.html" ]]; then
  echo "Error: web-ui index.html not found under: ${WEB_UI_DIR}" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PKG_NAME="dropcat-runtime-${VERSION}-${TARGET_LABEL}"
ARCHIVE_NAME="${PKG_NAME}.tar.gz"
mkdir -p "${OUT_DIR}"
OUT_DIR_ABS="$(cd "${OUT_DIR}" && pwd)"

STAGE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/dropcat-runtime-pkg.XXXXXX")"
trap 'rm -rf "${STAGE_ROOT}"' EXIT

STAGE_DIR="${STAGE_ROOT}/${PKG_NAME}"
mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/share/dropcat/web-ui"

cp "${DROPCATD_BIN}" "${STAGE_DIR}/bin/dropcatd"
cp "${DROPCAT_BIN}" "${STAGE_DIR}/bin/dropcat"
chmod 0755 "${STAGE_DIR}/bin/dropcatd" "${STAGE_DIR}/bin/dropcat"
cp -R "${WEB_UI_DIR}/." "${STAGE_DIR}/share/dropcat/web-ui/"

if [[ -f "${REPO_ROOT}/LICENSE" ]]; then
  cp "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/LICENSE"
fi

cat > "${STAGE_DIR}/README.txt" <<EOF
抛猫（DropCat）Runtime Core + CLI + Web (${VERSION} / ${TARGET_LABEL})

目录结构：
  bin/dropcatd             无界面后台核心（内置动态 Web 模块）
  bin/dropcat              命令行控制工具
  share/dropcat/web-ui/    共享浏览器端静态资源

快速使用：
  1. 将 bin/ 加入 PATH，或整体拷贝到 ~/.local/（bin/ 与 share/ 同级）
  2. 启动后台核心：   dropcat daemon start
  3. 查看状态：       dropcat status
  4. 打开 Web 界面：  dropcat web open
  5. 查看命令帮助：   dropcat --help

注意：请始终以当前普通用户身份运行 dropcatd，不要使用 sudo/root。
EOF

if [[ "$(uname -s)" == "Darwin" ]]; then
  if [[ -n "${SIGN_IDENTITY}" ]]; then
    codesign --force --sign "${SIGN_IDENTITY}" --identifier com.dropcat.runtime --options runtime --timestamp "${STAGE_DIR}/bin/dropcatd"
    codesign --force --sign "${SIGN_IDENTITY}" --identifier com.dropcat.cli --options runtime --timestamp "${STAGE_DIR}/bin/dropcat"
    codesign --verify --strict --verbose=2 "${STAGE_DIR}/bin/dropcatd"
    codesign --verify --strict --verbose=2 "${STAGE_DIR}/bin/dropcat"
    codesign -dr - "${STAGE_DIR}/bin/dropcatd"
    codesign -dr - "${STAGE_DIR}/bin/dropcat"
  elif [[ "${ADHOC_SIGN}" == "true" ]]; then
    codesign --force --sign - --identifier com.dropcat.runtime "${STAGE_DIR}/bin/dropcatd"
    codesign --force --sign - --identifier com.dropcat.cli "${STAGE_DIR}/bin/dropcat"
    codesign --verify --strict "${STAGE_DIR}/bin/dropcatd"
    codesign --verify --strict "${STAGE_DIR}/bin/dropcat"
  fi
fi

ARCHIVE_PATH="${OUT_DIR_ABS}/${ARCHIVE_NAME}"
COPYFILE_DISABLE=1 tar -C "${STAGE_ROOT}" -czf "${ARCHIVE_PATH}" "${PKG_NAME}"

if command -v shasum >/dev/null 2>&1; then
  SHA256="$(shasum -a 256 "${ARCHIVE_PATH}" | awk '{print $1}')"
else
  SHA256="$(sha256sum "${ARCHIVE_PATH}" | awk '{print $1}')"
fi

printf '%s  %s\n' "${SHA256}" "${ARCHIVE_NAME}" > "${ARCHIVE_PATH}.sha256"

echo "Packaged: ${ARCHIVE_PATH}"
echo "SHA-256:  ${SHA256}"
