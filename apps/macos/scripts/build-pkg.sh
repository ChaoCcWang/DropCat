#!/bin/bash
set -euo pipefail

# 用法：build-pkg.sh <DropCat.app路径> <输出.pkg路径> <版本号> [Developer ID Installer签名身份]
if [[ "$#" -lt 3 ]]; then
  echo "Usage: $0 <app-bundle-path> <output-pkg-path> <version> [installer-sign-identity]" >&2
  exit 1
fi

APP_PATH="$1"
OUTPUT_PKG="$2"
APP_VERSION="$3"
INSTALLER_IDENTITY="${4:-}"

if [[ ! -d "${APP_PATH}" ]]; then
  echo "App bundle not found: ${APP_PATH}" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dropcat-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

PAYLOAD_ROOT="${WORK_DIR}/payload"
SCRIPTS_DIR="${WORK_DIR}/scripts"
COMPONENT_PLIST="${WORK_DIR}/components.plist"
UNSIGNED_PKG="${WORK_DIR}/DropCat-unsigned.pkg"

mkdir -p "${PAYLOAD_ROOT}" "${SCRIPTS_DIR}" "$(dirname "${OUTPUT_PKG}")"
ditto "${APP_PATH}" "${PAYLOAD_ROOT}/DropCat.app"

# 关闭 BundleIsRelocatable，确保 installer 始终安装/覆盖到 /Applications/DropCat.app，
# 避免被系统中其他目录（如 ~/Downloads 或构建目录）里的旧副本劫持安装路径。
pkgbuild --analyze --root "${PAYLOAD_ROOT}" "${COMPONENT_PLIST}" >/dev/null

set_component_key() {
  local key="$1"
  local type="$2"
  local value="$3"
  /usr/libexec/PlistBuddy -c "Set :0:${key} ${value}" "${COMPONENT_PLIST}" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :0:${key} ${type} ${value}" "${COMPONENT_PLIST}"
}

set_component_key BundleIsRelocatable bool false
set_component_key BundleHasStrictIdentifier bool true
set_component_key BundleOverwriteAction string upgrade

# postinstall：清理可能的 quarantine 扩展属性并刷新应用时间戳以更新 LaunchServices/图标缓存。
cat > "${SCRIPTS_DIR}/postinstall" <<'POSTINSTALL'
#!/bin/bash
set -e
APP_TARGET="/Applications/DropCat.app"
if [[ -d "${APP_TARGET}" ]]; then
  /usr/bin/xattr -dr com.apple.quarantine "${APP_TARGET}" 2>/dev/null || true
  /usr/bin/touch "${APP_TARGET}"
fi
exit 0
POSTINSTALL
chmod 755 "${SCRIPTS_DIR}/postinstall"

pkgbuild \
  --root "${PAYLOAD_ROOT}" \
  --component-plist "${COMPONENT_PLIST}" \
  --scripts "${SCRIPTS_DIR}" \
  --identifier "com.dropcat.desktop.pkg" \
  --version "${APP_VERSION}" \
  --install-location "/Applications" \
  "${UNSIGNED_PKG}"

rm -f "${OUTPUT_PKG}"
if [[ -n "${INSTALLER_IDENTITY}" ]]; then
  productsign --sign "${INSTALLER_IDENTITY}" --timestamp "${UNSIGNED_PKG}" "${OUTPUT_PKG}"
  pkgutil --check-signature "${OUTPUT_PKG}"
else
  mv "${UNSIGNED_PKG}" "${OUTPUT_PKG}"
fi
