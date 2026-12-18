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
set_component_key BundleIsVersionChecked bool false
set_component_key BundleHasStrictIdentifier bool true
set_component_key BundleOverwriteAction string upgrade

# postinstall：清理可能的 quarantine 扩展属性、刷新应用时间戳，
# 并以当前登录的图形用户身份（降权）强制重启抛猫，避免安装后仍运行旧进程。
cat > "${SCRIPTS_DIR}/postinstall" <<'POSTINSTALL'
#!/bin/bash
# 记录每一步结果，便于安装后排查（PackageKit 沙箱允许写 /tmp）。
exec >>/tmp/dropcat-postinstall.log 2>&1
echo "===== $(/bin/date '+%F %T') postinstall start ====="
APP_TARGET="/Applications/DropCat.app"
if [[ -d "${APP_TARGET}" ]]; then
  /usr/bin/xattr -dr com.apple.quarantine "${APP_TARGET}" 2>/dev/null
  echo "xattr exit=$?"
  /usr/bin/touch "${APP_TARGET}"
  /usr/bin/touch "${APP_TARGET}/Contents/Resources/AppIcon.icns" 2>/dev/null
fi

# postinstall 以 root 运行：先用 $USER，若为 root 则从 ConsoleUser 取当前登录用户。
CONSOLE_USER="${USER:-}"
if [[ -z "${CONSOLE_USER}" || "${CONSOLE_USER}" == "root" ]]; then
  CONSOLE_USER="$(/usr/sbin/scutil <<< "show State:/Users/ConsoleUser" | /usr/bin/awk '/Name :/ && ! /loginwindow/ { print $3 }')"
fi
echo "console_user=${CONSOLE_USER}"

if [[ -n "${CONSOLE_USER}" && "${CONSOLE_USER}" != "root" && "${CONSOLE_USER}" != "loginwindow" ]]; then
  # 刷新 LaunchServices/Dock 的图标缓存。
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "${APP_TARGET}" 2>/dev/null
  echo "lsregister exit=$?"
  /usr/bin/sudo -u "${CONSOLE_USER}" /usr/bin/killall Dock 2>/dev/null
  echo "killall Dock exit=$?"

  # 强制退出旧进程并等待完全退出，避免新进程触发单实例检测而退回旧进程。
  /usr/bin/pkill -x DropCat 2>/dev/null
  echo "pkill exit=$?"
  for _ in 1 2 3 4 5 6; do
    if ! /usr/bin/pgrep -x DropCat >/dev/null 2>&1; then
      break
    fi
    /bin/sleep 0.5
  done
  if /usr/bin/pgrep -x DropCat >/dev/null 2>&1; then
    /usr/bin/pkill -9 -x DropCat 2>/dev/null
    echo "pkill -9 exit=$?"
    /bin/sleep 0.5
  fi
  /usr/bin/sudo -u "${CONSOLE_USER}" /usr/bin/open -a "${APP_TARGET}"
  echo "open exit=$?"
  /bin/sleep 2
  # 兜底：sudo 方式失败时尝试 launchctl asuser。
  if ! /usr/bin/pgrep -x DropCat >/dev/null 2>&1; then
    CONSOLE_UID="$(/usr/bin/id -u "${CONSOLE_USER}" 2>/dev/null)"
    if [[ -n "${CONSOLE_UID}" ]]; then
      /bin/launchctl asuser "${CONSOLE_UID}" /usr/bin/open -a "${APP_TARGET}" 2>/dev/null
      echo "launchctl asuser open exit=$?"
    fi
  fi
fi
echo "===== $(/bin/date '+%F %T') postinstall end ====="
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
