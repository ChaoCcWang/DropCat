#!/usr/bin/env python3
"""批量导入图片到 DropCat 的「收到的表情（收藏）」表情包。

支持参数为单个文件、多个文件或文件夹（文件夹默认递归收集）。
直接写入应用数据目录下的 stickers/stickers.sqlite 与 stickers/blobs/，
不需要数据库密钥，也不会修改聊天历史数据库。

用法示例：
  python3 scripts/import_favorites.py ~/Pictures/表情包
  python3 scripts/import_favorites.py a.png b.gif
  python3 scripts/import_favorites.py --dry-run ~/Pictures/表情包
  python3 scripts/import_favorites.py --data-dir "/path/to/DropCat" a.webp
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sqlite3
import struct
import sys
import time
import uuid
from pathlib import Path

MAX_STICKER_BYTES = 30 * 1024 * 1024
MAX_DIMENSION = 4096
MAX_PIXELS = 16 * 1024 * 1024
DEFAULT_PACK_NAME = "收到的表情"
IMAGE_EXTENSIONS = {".png", ".gif", ".webp", ".apng"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS sticker_packs (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    name TEXT NOT NULL CHECK(length(name)>0),
    author TEXT,
    cover_hash TEXT,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sticker_entries (
    pack_id TEXT NOT NULL REFERENCES sticker_packs(id) ON DELETE CASCADE,
    position INTEGER NOT NULL CHECK(position>=0),
    hash TEXT NOT NULL CHECK(length(hash)=64),
    mime TEXT NOT NULL CHECK(length(mime)>0),
    byte_size INTEGER NOT NULL CHECK(byte_size>0),
    title TEXT NOT NULL,
    added_at INTEGER NOT NULL,
    PRIMARY KEY(pack_id, position)
);
CREATE INDEX IF NOT EXISTS sticker_entries_hash ON sticker_entries(hash);
CREATE TABLE IF NOT EXISTS sticker_cache (
    hash TEXT PRIMARY KEY NOT NULL CHECK(length(hash)=64),
    byte_size INTEGER NOT NULL CHECK(byte_size>0),
    last_access INTEGER NOT NULL
);
"""


class ImageError(Exception):
    pass


def default_data_dir() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "DropCat"
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "DropCat"
    return Path.home() / ".local" / "share" / "DropCat"


def sniff_image(data: bytes) -> tuple[str, int, int]:
    """识别 GIF/PNG/WebP，返回 (mime, width, height)。"""
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        if len(data) < 13:
            raise ImageError("GIF 数据不完整")
        width, height = struct.unpack_from("<HH", data, 6)
        return "image/gif", width, height
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        if len(data) < 33:
            raise ImageError("PNG 数据不完整")
        offset = 8
        width = height = 0
        apng = False
        saw_ihdr = False
        while offset + 12 <= len(data):
            length = struct.unpack_from(">I", data, offset)[0]
            kind = data[offset + 4 : offset + 8]
            start = offset + 8
            end = start + length
            if end + 4 > len(data):
                raise ImageError("PNG 数据块截断")
            if kind == b"IHDR":
                if length < 8:
                    raise ImageError("PNG IHDR 无效")
                width, height = struct.unpack_from(">II", data, start)
                saw_ihdr = True
            elif kind == b"acTL":
                apng = True
            elif kind == b"IEND":
                break
            offset = end + 4
        if not saw_ihdr:
            raise ImageError("PNG 缺少 IHDR")
        return ("image/apng" if apng else "image/png"), width, height
    if len(data) >= 20 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        width = height = 0
        offset = 12
        while offset + 8 <= len(data):
            kind = data[offset : offset + 4]
            length = struct.unpack_from("<I", data, offset + 4)[0]
            start = offset + 8
            end = start + length
            if end > len(data):
                raise ImageError("WebP 数据块截断")
            if kind == b"VP8X" and length >= 10:
                width = 1 + int.from_bytes(data[start + 4 : start + 7], "little")
                height = 1 + int.from_bytes(data[start + 7 : start + 10], "little")
            elif kind == b"VP8 " and length >= 10 and width == 0:
                width = struct.unpack_from("<H", data, start + 6)[0] & 0x3FFF
                height = struct.unpack_from("<H", data, start + 8)[0] & 0x3FFF
            elif kind == b"VP8L" and length >= 5 and width == 0:
                bits = struct.unpack_from("<I", data, start + 1)[0]
                width = (bits & 0x3FFF) + 1
                height = ((bits >> 14) & 0x3FFF) + 1
            offset = end + (length & 1)
        if width == 0 or height == 0:
            raise ImageError("无法读取 WebP 尺寸")
        return "image/webp", width, height
    if data.lstrip().startswith(b"<svg") or b"<svg" in data[:256].lower():
        raise ImageError("不支持 SVG")
    raise ImageError("仅支持 GIF、APNG/PNG、WebP")


def validate_image(path: Path) -> tuple[bytes, str, str, int, int]:
    data = path.read_bytes()
    if not data:
        raise ImageError("文件为空")
    if len(data) > MAX_STICKER_BYTES:
        raise ImageError(f"超过 30 MiB 上限（{len(data)} 字节）")
    mime, width, height = sniff_image(data)
    if width == 0 or height == 0:
        raise ImageError("图片尺寸无效")
    if width > MAX_DIMENSION or height > MAX_DIMENSION:
        raise ImageError(f"图片尺寸超过 {MAX_DIMENSION}px（{width}x{height}）")
    if width * height > MAX_PIXELS:
        raise ImageError(f"总像素超过上限（{width}x{height}）")
    return data, mime, hashlib.sha256(data).hexdigest(), width, height


def collect_inputs(args: list[str], recursive: bool) -> list[Path]:
    result: list[Path] = []
    seen_paths: set[Path] = set()

    def add(path: Path) -> None:
        key = path.resolve()
        if key not in seen_paths:
            seen_paths.add(key)
            result.append(path)

    for raw in args:
        path = Path(raw).expanduser()
        if not path.exists():
            print(f"[跳过] 路径不存在：{raw}", file=sys.stderr)
            continue
        if path.is_file():
            add(path)
            continue
        if path.is_dir():
            iterator = path.rglob("*") if recursive else path.iterdir()
            files = []
            for item in iterator:
                if not item.is_file():
                    continue
                if any(part.startswith(".") for part in item.relative_to(path).parts):
                    continue
                if item.suffix.lower() in IMAGE_EXTENSIONS:
                    files.append(item)
            files.sort(key=lambda p: str(p).lower())
            for item in files:
                add(item)
            continue
        print(f"[跳过] 不支持的文件类型：{raw}", file=sys.stderr)
    return result


def open_database(data_dir: Path) -> sqlite3.Connection:
    if not data_dir.exists():
        raise SystemExit(
            f"应用数据目录不存在：{data_dir}\n"
            "请先启动一次 DropCat，或用 --data-dir 指定实际数据目录。"
        )
    stickers_dir = data_dir / "stickers"
    stickers_dir.mkdir(parents=True, exist_ok=True)
    (stickers_dir / "blobs").mkdir(exist_ok=True)
    (stickers_dir / "thumbs").mkdir(exist_ok=True)
    db_path = stickers_dir / "stickers.sqlite"
    conn = sqlite3.connect(db_path, timeout=5.0)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version == 0:
        conn.execute("PRAGMA user_version = 1")
    elif version > 1:
        conn.close()
        raise SystemExit(f"不支持的 stickers.sqlite 版本：{version}")
    return conn


def clean_title(path: Path) -> str:
    stem = path.stem.strip()
    stem = "".join(ch for ch in stem if not ch.isspace() or ch == " ").strip()
    stem = re.sub(r"[\x00-\x1f\x7f]", "", stem)
    if not stem:
        return "表情"
    return stem[:64]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="批量导入图片到 DropCat 的「收到的表情（收藏）」表情包",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="+", help="图片文件或文件夹路径（可多个）")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help=f"DropCat 应用数据目录（默认：{default_data_dir()}）",
    )
    parser.add_argument(
        "--pack-name",
        default=DEFAULT_PACK_NAME,
        help=f"目标表情包名称（默认：{DEFAULT_PACK_NAME}）",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="只检查并列出将导入的图片，不写入任何数据",
    )
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        help="文件夹只扫描顶层，不递归子目录",
    )
    args = parser.parse_args()

    data_dir = (args.data_dir or default_data_dir()).expanduser()
    inputs = collect_inputs(args.paths, recursive=not args.no_recursive)
    if not inputs:
        print("没有找到可处理的图片文件。", file=sys.stderr)
        return 1

    validated: list[tuple[Path, bytes, str, str, str]] = []
    skipped = 0
    for path in inputs:
        try:
            data, mime, digest, _, _ = validate_image(path)
        except (OSError, ImageError) as error:
            print(f"[跳过] {path}: {error}", file=sys.stderr)
            skipped += 1
            continue
        validated.append((path, data, mime, digest, clean_title(path)))

    if args.dry_run:
        print(f"将导入 {len(validated)} 张图片到「{args.pack_name}」（dry-run，不写入）：")
        for path, data, mime, digest, title in validated:
            print(f"  {title}  {mime}  {len(data)}B  {digest[:12]}…  <- {path}")
        if skipped:
            print(f"跳过 {skipped} 个文件。")
        return 0

    conn = open_database(data_dir)
    now_ms = int(time.time() * 1000)
    blobs_dir = data_dir / "stickers" / "blobs"

    try:
        with conn:
            row = conn.execute(
                "SELECT id, cover_hash FROM sticker_packs WHERE name = ? AND id != 'builtin' "
                "ORDER BY created_at, id LIMIT 1",
                (args.pack_name,),
            ).fetchone()
            if row:
                pack_id, cover_hash = row[0], row[1]
            else:
                pack_id = "pack-" + uuid.uuid4().hex
                cover_hash = None
                conn.execute(
                    "INSERT INTO sticker_packs (id, name, author, cover_hash, created_at) VALUES (?, ?, NULL, NULL, ?)",
                    (pack_id, args.pack_name, now_ms),
                )

            existing_hashes = {
                item[0]
                for item in conn.execute(
                    "SELECT hash FROM sticker_entries WHERE pack_id = ?", (pack_id,)
                )
            }
            next_position = conn.execute(
                "SELECT COALESCE(MAX(position), -1) + 1 FROM sticker_entries WHERE pack_id = ?",
                (pack_id,),
            ).fetchone()[0]

            imported = 0
            duplicates = 0
            for path, data, mime, digest, title in validated:
                if digest in existing_hashes:
                    print(f"[重复] {path}（已在目标表情包中）")
                    duplicates += 1
                    continue

                blob_path = blobs_dir / digest
                if not blob_path.is_file() or blob_path.stat().st_size != len(data):
                    tmp_path = blobs_dir / f".import-{digest}.tmp"
                    with open(tmp_path, "wb") as handle:
                        handle.write(data)
                    os.replace(tmp_path, blob_path)
                # 加入表情库后不再属于可回收缓存
                conn.execute("DELETE FROM sticker_cache WHERE hash = ?", (digest,))
                conn.execute(
                    "INSERT INTO sticker_entries "
                    "(pack_id, position, hash, mime, byte_size, title, added_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (pack_id, next_position, digest, mime, len(data), title, now_ms),
                )
                if cover_hash is None:
                    cover_hash = digest
                    conn.execute(
                        "UPDATE sticker_packs SET cover_hash = ? WHERE id = ?",
                        (cover_hash, pack_id),
                    )
                existing_hashes.add(digest)
                next_position += 1
                imported += 1

        print(f"导入完成：{imported} 张已加入「{args.pack_name}」（{pack_id}）")
        if duplicates:
            print(f"跳过重复：{duplicates} 张")
        if skipped:
            print(f"跳过不支持/无效文件：{skipped} 个")
        print(f"数据目录：{data_dir}")
        print("如应用正在运行，重新打开表情面板即可看到新收藏（缩略图会在首次显示时自动生成）。")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
