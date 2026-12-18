# 表情与表情包

DropCat 的贴纸功能分为两类，共用同一套按内容 hash（SHA-256）寻址的资源模型：

- **内置 emoji 包**：随安装包分发、两端共用，资源位于仓库 `assets/builtin-stickers/`，清单为 `manifest.json`（包含版本号、稳定 ID、英文标题、文件名、MIME 与资源 SHA-256）。内置包从 [Microsoft Fluent UI Emoji](https://github.com/microsoft/fluentui-emoji) 的 3D PNG 中精选 48 个常用表情，直接使用原始 PNG（不再生成 GIF）；具体来源对照见 `assets/builtin-stickers/SOURCES.md`，许可证见 `LICENSE-fluentui-emoji.txt`（MIT）。核心库通过构建脚本把所有 PNG 打包进二进制，离线可用；`dropcat-core` 的单元测试会校验内置资源和清单 hash 一一对应。

- **自定义表情包**：应用内从文件夹导入（核心库同时保留 zip 导入接口）。可选的 `manifest.json` 支持 `name`、`author`、`cover`（封面文件名）和 `order`（文件名顺序数组）；缺少清单时使用压缩包/文件夹名作为包名，按文件名排序。包内图片仅接受 GIF、APNG/PNG 和 WebP，单张原始文件上限 30 MiB，包最多 200 张 / 500 MiB；拒绝 SVG、视频、路径穿越、绝对路径与符号链接。

## 本地数据与重置行为

应用数据目录下新增独立的 `stickers/` 目录：

```text
stickers/
  stickers.sqlite     自定义表情包索引与已收贴纸缓存记录（不依赖历史库密钥）
  blobs/<sha256>      原始贴纸文件（内容寻址、只写一次）
  thumbs/<sha256>     PNG 缩略图（选择器与占位显示）
  tmp/                导入暂存、接收临时分片与旧端降级导出文件
```

- `history.sqlite` 升级到 schema v9，在 `messages` 表增加贴纸消息字段；聊天历史仍整体加密。
- 重置聊天历史只删除 `history.sqlite` 及其密钥，用户自定义表情包、内置表情资源和包引用的原始文件全部保留。
- 未加入表情库且未被历史消息引用的已收原图属于缓存，受 512 MiB 上限约束，按最近访问时间 LRU 回收；被表情库或聊天历史引用的资源不会被回收。

## 消息与传输

- 协议次版本提升到 `10`（`STICKER_MINOR`）。贴纸消息与原始文件分片均使用当前连接的加密会话（`MessageCryptoSession`）二次 AEAD 加密，并分别使用独立的 AAD 域。
- 贴纸消息内联元数据与 PNG 缩略图（≤ 24 KiB）；接收方按资源 hash 在内置包、表情库与缓存中查找，已有则回复 `Have`，缺少则回复 `Need` 并自动接收原始文件。
- 原始文件按 ≤ 48 KiB 分片传输，接收端逐块授予信用窗口额度；完整校验长度与 SHA-256 后原子写入 `blobs/`。首版整块重试，不做分片续传。
- 发送给不支持贴纸帧的旧客户端时：原始文件不超过旧端 20 MiB 图片自动接收上限且为支持格式时走 `ImageOffer`；否则走需确认的普通文件传输。发送方本地记录仍保留为贴纸消息。
- 显示端不修改原始文件：气泡按尺寸缩放解码，限制帧率与并发播放，滚出可见区域、窗口失焦或应用隐藏时暂停动画。

## 限制速查

| 项目 | 限制 |
| --- | --- |
| 单张原始文件 | ≤ 30 MiB，GIF / APNG / PNG / WebP |
| 包内数量 / 总大小 | ≤ 200 张 / ≤ 500 MiB |
| 解码尺寸 / 总像素 | 最大边 ≤ 4096 px / ≤ 16M 像素 |
| 帧数 / 动画时长 | ≤ 500 帧 / ≤ 30 秒 |
| 内联缩略图 | PNG，≤ 24 KiB |
| 分片大小 | ≤ 48 KiB，初始信用窗口 8 片 |
| 已收回缓存上限 | 512 MiB（LRU） |

## 显示格式矩阵与验证结果

本机自动化验证覆盖（macOS 26 / 当前 Node 与 Rust 工具链）：

| 格式 | macOS | Windows |
| --- | --- | --- |
| 内置 PNG（静态） | 原图由 `NSImageView` 按气泡尺寸显示；`StickerModelTests` 验证内置 PNG 可加载 | `sticker_preview` 解码并缩放到 160 px 输出 PNG data URL |
| GIF（自定义表情包动画） | `NSImageView` 原生播放；窗口失焦/应用隐藏暂停 | `sticker_preview` 使用 `image` 解码帧、降至 160 px、限制 120 帧且帧间隔 ≥ 50 ms 后重编码 GIF data URL |
| APNG（动画） | `ImageIO` 逐帧降采样到 320 px 播放（≤ 120 帧、≤ 30 s、帧间隔 ≥ 50 ms） | ≤ 8 MiB 时由 WebView2 直接播放原始 APNG data URL；更大文件回退静态压缩 PNG |
| WebP（静态/动画） | 静态或首帧走缩略图；动画沿用 ImageIO 逐帧播放路径 | 动画 ≤ 8 MiB 时由 WebView2 直接播放；更大文件回退静态 PNG |

自动化测试结果：

- `cargo test --manifest-path crates/dropcat-storage/Cargo.toml`：通过（含 v8→v9 迁移、`stickers.sqlite` 持久化）。
- `cargo test --manifest-path crates/dropcat-core/Cargo.toml`：通过（格式校验、导入安全限制、内容寻址与缓存回收、wire/AAD、缺失资源 `Need` 分片传输、内置 `Have` 直通、旧端图片降级、FFI）。
- `cargo test --manifest-path apps/windows/src-tauri/Cargo.toml` 与 `npm test` / `npm run build`：通过。
- `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer make -C apps/macos test`：通过（含贴纸模型、内置 PNG 加载与暂停播放测试；旧库演练测试无 fixture 时跳过）。

未覆盖项：

- 未在真实 Windows 设备上人工走查 30 MiB 动画在 WebView2 中的内存峰值与长时间播放功耗；当前通过缩略图解码、帧/尺寸上限、IntersectionObserver 与 `visibilitychange` 暂停来约束。
- 未做真实双端手工截图/录屏验收；跨端互通由同一 Rust 核心的 TCP 集成测试覆盖。
- 超过 8 MiB 的动画 APNG/WebP 在 Windows 上只显示静态压缩预览（GIF 始终走重编码动画路径）。
