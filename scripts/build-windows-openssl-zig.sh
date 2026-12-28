#!/usr/bin/env bash
# 用 zig 为 x86_64-pc-windows-msvc 构建静态 OpenSSL，避免 macOS 交叉编译
# 时依赖 Visual Studio 的 nmake。产物供 `prebuilt-sqlcipher-openssl` feature 使用。
set -euo pipefail

OUT_DIR="${1:-$PWD/.openssl-win64}"
XWIN_DIR="${XWIN_CACHE:-$HOME/Library/Caches/cargo-xwin/xwin}"
SRC_ROOT=$(ls -d "$HOME"/.cargo/registry/src/*/openssl-src-*/openssl 2>/dev/null | tail -1 || true)

if [[ -z "$SRC_ROOT" || ! -d "$SRC_ROOT" ]]; then
  echo "未找到 openssl-src 源码；请先运行 cargo fetch --manifest-path crates/dropcat-storage/Cargo.toml" >&2
  exit 1
fi
if [[ ! -d "$XWIN_DIR/crt/include" ]]; then
  echo "未找到 cargo-xwin 缓存；请先运行一次 cargo xwin build/check 以下载 MSVC CRT 与 Windows SDK" >&2
  exit 1
fi
if ! command -v zig >/dev/null 2>&1; then
  echo "需要 zig（brew install zig）" >&2
  exit 1
fi

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT
mkdir -p "$OUT_DIR"
cp -R "$SRC_ROOT" "$WORK_DIR/openssl"
cd "$WORK_DIR/openssl"

export CC="zig cc -target x86_64-windows-msvc -fno-sanitize=undefined -isystem $XWIN_DIR/crt/include -isystem $XWIN_DIR/sdk/include/ucrt -isystem $XWIN_DIR/sdk/include/um -isystem $XWIN_DIR/sdk/include/shared"
export AR="zig ar"
export RANLIB="zig ar s"
export CONFIGURE_INSIST=1

./Configure mingw64 \
  no-shared no-tests no-asm no-module no-comp no-apps no-docs \
  --prefix="$OUT_DIR" >/dev/null
make -j"$(sysctl -n hw.ncpu)" build_libs >/dev/null
make install_sw >/dev/null
ln -sf libcrypto.a "$OUT_DIR/lib64/libcrypto.lib"

echo "OpenSSL static libraries built at: $OUT_DIR"
echo "export OPENSSL_DIR=$OUT_DIR"
echo "export OPENSSL_LIB_DIR=$OUT_DIR/lib64"
echo "export OPENSSL_INCLUDE_DIR=$OUT_DIR/include"
