import AppKit
import ImageIO
import SwiftUI
import UniformTypeIdentifiers

enum ImageViewerWindowID {
    static let viewer = "dropcat-image-viewer"
}

struct ImageViewerItem: Identifiable, Equatable, Sendable {
    let id: String
    let fileName: String
    let localPath: String
    let totalBytes: UInt64
    let createdAtMs: Int64
}

enum ChatImageGallery {
    /// Collects all viewable chat image items from a conversation's file list in chronological order.
    static func items(from files: [FileTransferItem]) -> [ImageViewerItem] {
        files.compactMap { file in
            guard file.kind == .image,
                  file.recalledAtMs == nil,
                  file.status != .failed,
                  file.status != .rejected,
                  file.direction == .outgoing || file.status == .completed,
                  let path = file.localPath,
                  !path.isEmpty
            else {
                return nil
            }
            return ImageViewerItem(
                id: file.fileId,
                fileName: file.fileName,
                localPath: path,
                totalBytes: file.totalBytes,
                createdAtMs: file.createdAtMs
            )
        }
        .sorted { lhs, rhs in
            if lhs.createdAtMs != rhs.createdAtMs {
                return lhs.createdAtMs < rhs.createdAtMs
            }
            return lhs.id < rhs.id
        }
    }
}

enum ImageViewerGeometry {
    static let minZoom: CGFloat = 0.1
    static let maxZoom: CGFloat = 8.0
    static let zoomPresets: [CGFloat] = [
        0.1, 0.25, 0.33, 0.5, 0.67, 0.75, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0,
    ]
    static let minimumWindowSize = NSSize(width: 520, height: 400)

    static func normalizedRotation(_ degrees: Int) -> Int {
        ((degrees % 360) + 360) % 360
    }

    static func orientedSize(imageSize: CGSize, rotationDegrees: Int) -> CGSize {
        let normalized = normalizedRotation(rotationDegrees)
        if normalized == 90 || normalized == 270 {
            return CGSize(width: imageSize.height, height: imageSize.width)
        }
        return imageSize
    }

    static func clampedZoom(_ scale: CGFloat) -> CGFloat {
        guard scale.isFinite else { return 1.0 }
        return min(max(scale, minZoom), maxZoom)
    }

    /// Computes the fit-to-window zoom scale. Small images default to 100% (1.0) rather than upscaling.
    static func fitScale(
        imageSize: CGSize,
        rotationDegrees: Int,
        viewportSize: CGSize,
        padding: CGFloat = 32
    ) -> CGFloat {
        let oriented = orientedSize(imageSize: imageSize, rotationDegrees: rotationDegrees)
        guard oriented.width > 0, oriented.height > 0 else { return 1.0 }
        let availW = max(1, viewportSize.width - padding * 2)
        let availH = max(1, viewportSize.height - padding * 2)
        let raw = min(1.0, availW / oriented.width, availH / oriented.height)
        return clampedZoom(raw)
    }

    static func stepZoom(current: CGFloat, zoomIn: Bool) -> CGFloat {
        let clamped = clampedZoom(current)
        let epsilon: CGFloat = 0.015
        if zoomIn {
            if let next = zoomPresets.first(where: { $0 > clamped + epsilon }) {
                return next
            }
            return maxZoom
        } else {
            if let prev = zoomPresets.last(where: { $0 < clamped - epsilon }) {
                return prev
            }
            return minZoom
        }
    }

    /// Keeps the image point under `anchorFromCenter` stationary when zooming from `oldScale` to `newScale`.
    static func anchoredPanOffset(
        currentOffset: CGSize,
        oldScale: CGFloat,
        newScale: CGFloat,
        anchorFromCenter: CGSize
    ) -> CGSize {
        guard oldScale > 0, newScale > 0 else { return currentOffset }
        let ratio = newScale / oldScale
        return CGSize(
            width: anchorFromCenter.width - (anchorFromCenter.width - currentOffset.width) * ratio,
            height: anchorFromCenter.height - (anchorFromCenter.height - currentOffset.height) * ratio
        )
    }

    static func clampedPanOffset(
        _ offset: CGSize,
        imageSize: CGSize,
        rotationDegrees: Int,
        scale: CGFloat,
        viewportSize: CGSize
    ) -> CGSize {
        let oriented = orientedSize(imageSize: imageSize, rotationDegrees: rotationDegrees)
        let scaledW = oriented.width * scale
        let scaledH = oriented.height * scale
        let maxX = max(0, (scaledW - viewportSize.width) / 2)
        let maxY = max(0, (scaledH - viewportSize.height) / 2)
        return CGSize(
            width: min(max(offset.width, -maxX), maxX),
            height: min(max(offset.height, -maxY), maxY)
        )
    }

    static func initialWindowFrame(imageSize: CGSize?, visibleFrame: NSRect) -> NSRect {
        let maxWidth = max(minimumWindowSize.width, floor(visibleFrame.width * 0.84))
        let maxHeight = max(minimumWindowSize.height, floor(visibleFrame.height * 0.84))
        let chromeWidth: CGFloat = 80
        let chromeHeight: CGFloat = 156

        let desiredWidth: CGFloat
        let desiredHeight: CGFloat
        if let imageSize, imageSize.width > 0, imageSize.height > 0 {
            desiredWidth = max(720, imageSize.width + chromeWidth)
            desiredHeight = max(540, imageSize.height + chromeHeight)
        } else {
            desiredWidth = 920
            desiredHeight = 680
        }

        let width = min(max(minimumWindowSize.width, desiredWidth), maxWidth)
        let height = min(max(minimumWindowSize.height, desiredHeight), maxHeight)
        return NSRect(
            x: visibleFrame.midX - width / 2,
            y: visibleFrame.midY - height / 2,
            width: width,
            height: height
        )
    }
}

struct ImageViewerFrame: @unchecked Sendable {
    let image: CGImage
    let duration: TimeInterval
}

struct ImageViewerLoadedAsset: @unchecked Sendable {
    let path: String
    let frames: [ImageViewerFrame]
    let pixelWidth: Int
    let pixelHeight: Int
    let byteSize: UInt64

    var primaryImage: CGImage? { frames.first?.image }
    var isAnimated: Bool { frames.count > 1 }
    var pixelSize: CGSize { CGSize(width: CGFloat(pixelWidth), height: CGFloat(pixelHeight)) }
}

enum ImageViewerAssetLoader {
    private static let maxDecodeEdge: Int = 8192
    private static let maxAnimatedFrames: Int = 240
    private static let maxAnimatedEdge: Int = 2048

    static func load(path: String) -> Result<ImageViewerLoadedAsset, ImageViewerLoadError> {
        let url = URL(fileURLWithPath: path)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir), !isDir.boolValue else {
            return .failure(.fileNotFound)
        }
        let byteSize = (try? FileManager.default.attributesOfItem(atPath: path)[.size] as? NSNumber)?.uint64Value ?? 0
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil) else {
            return .failure(.unreadable)
        }
        let count = CGImageSourceGetCount(source)
        guard count > 0 else {
            return .failure(.unreadable)
        }

        let (pixelWidth, pixelHeight) = orientedPixelDimensions(source: source, index: 0)
        let isAnimated = count > 1
        let frameCap = isAnimated ? min(count, maxAnimatedFrames) : 1
        let edgeCap = isAnimated ? maxAnimatedEdge : maxDecodeEdge
        let targetMaxEdge = max(1, min(max(pixelWidth, pixelHeight, 1), edgeCap))

        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: targetMaxEdge,
        ]

        var frames: [ImageViewerFrame] = []
        frames.reserveCapacity(frameCap)
        for index in 0..<frameCap {
            guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, index, options as CFDictionary)
                    ?? CGImageSourceCreateImageAtIndex(source, index, nil)
            else {
                continue
            }
            let delay = isAnimated ? frameDelay(source: source, index: index) : 0
            frames.append(ImageViewerFrame(image: cgImage, duration: delay))
        }

        guard let first = frames.first else {
            return .failure(.unreadable)
        }

        let finalWidth = pixelWidth > 0 ? pixelWidth : first.image.width
        let finalHeight = pixelHeight > 0 ? pixelHeight : first.image.height

        return .success(ImageViewerLoadedAsset(
            path: path,
            frames: frames,
            pixelWidth: finalWidth,
            pixelHeight: finalHeight,
            byteSize: byteSize
        ))
    }

    static func probePixelSize(path: String) -> CGSize? {
        let url = URL(fileURLWithPath: path)
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil),
              CGImageSourceGetCount(source) > 0
        else { return nil }
        let (w, h) = orientedPixelDimensions(source: source, index: 0)
        guard w > 0, h > 0 else { return nil }
        return CGSize(width: w, height: h)
    }

    static func loadThumbnailCGImage(path: String, maxEdge: Int = 96) -> CGImage? {
        let url = URL(fileURLWithPath: path)
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil),
              CGImageSourceGetCount(source) > 0
        else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: maxEdge,
        ]
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
    }

    private static func orientedPixelDimensions(source: CGImageSource, index: Int) -> (Int, Int) {
        guard let props = CGImageSourceCopyPropertiesAtIndex(source, index, nil) as? [CFString: Any] else {
            return (0, 0)
        }
        let width = (props[kCGImagePropertyPixelWidth] as? NSNumber)?.intValue ?? 0
        let height = (props[kCGImagePropertyPixelHeight] as? NSNumber)?.intValue ?? 0
        let orientation = (props[kCGImagePropertyOrientation] as? NSNumber)?.intValue ?? 1
        // EXIF orientations 5..8 transpose width and height.
        if (5...8).contains(orientation) {
            return (height, width)
        }
        return (width, height)
    }

    private static func frameDelay(source: CGImageSource, index: Int) -> TimeInterval {
        guard let props = CGImageSourceCopyPropertiesAtIndex(source, index, nil) as? [CFString: Any] else {
            return 0.1
        }
        let png = props[kCGImagePropertyPNGDictionary] as? [CFString: Any]
        let webp = props[kCGImagePropertyWebPDictionary] as? [CFString: Any]
        let raw = gifDelay(properties: props)
            ?? (png?[kCGImagePropertyAPNGUnclampedDelayTime] as? Double)
            ?? (png?[kCGImagePropertyAPNGDelayTime] as? Double)
            ?? (webp?[kCGImagePropertyWebPUnclampedDelayTime] as? Double)
            ?? (webp?[kCGImagePropertyWebPDelayTime] as? Double)
            ?? 0.1
        return max(0.02, raw)
    }

    static func gifFrameDelay(source: CGImageSource, index: Int) -> TimeInterval {
        let properties = CGImageSourceCopyPropertiesAtIndex(source, index, nil) as? [CFString: Any]
        return max(0.02, gifDelay(properties: properties) ?? 0.1)
    }

    private static func gifDelay(properties: [CFString: Any]?) -> TimeInterval? {
        let gif = properties?[kCGImagePropertyGIFDictionary] as? [CFString: Any]
        return (gif?[kCGImagePropertyGIFUnclampedDelayTime] as? Double)
            ?? (gif?[kCGImagePropertyGIFDelayTime] as? Double)
    }
}

enum ImageViewerLoadError: Error, Equatable {
    case fileNotFound
    case unreadable

    var message: String {
        switch self {
        case .fileNotFound:
            return "图片文件不存在或已被移动"
        case .unreadable:
            return "无法解码该图片文件"
        }
    }
}

@MainActor
final class ImageViewerStore: ObservableObject {
    @Published private(set) var items: [ImageViewerItem] = []
    @Published private(set) var currentIndex: Int = 0
    @Published private(set) var currentAsset: ImageViewerLoadedAsset?
    @Published private(set) var loadError: ImageViewerLoadError?
    @Published private(set) var isLoading: Bool = false
    @Published var zoomScale: CGFloat = 1.0
    @Published var isFitMode: Bool = true
    @Published var rotationDegrees: Int = 0
    @Published var panOffset: CGSize = .zero
    @Published private(set) var toastMessage: String?
    @Published private(set) var thumbnails: [String: NSImage] = [:]

    var viewportSize: CGSize = CGSize(width: 800, height: 560)
    var onRequestClose: (() -> Void)?

    private var assetCache: [String: ImageViewerLoadedAsset] = [:]
    private var assetCacheOrder: [String] = []
    private let maxCachedAssets = 10
    private var loadTask: Task<Void, Never>?
    private var toastTask: Task<Void, Never>?
    private var loadGeneration: UInt64 = 0

    var currentItem: ImageViewerItem? {
        guard items.indices.contains(currentIndex) else { return nil }
        return items[currentIndex]
    }

    var canGoPrevious: Bool { currentIndex > 0 }
    var canGoNext: Bool { currentIndex + 1 < items.count }

    var zoomPercentageText: String {
        "\(Int((zoomScale * 100).rounded()))%"
    }

    var resolutionText: String? {
        guard let asset = currentAsset, asset.pixelWidth > 0, asset.pixelHeight > 0 else { return nil }
        return "\(asset.pixelWidth) × \(asset.pixelHeight)"
    }

    var fileSizeText: String? {
        let bytes = currentAsset?.byteSize ?? currentItem?.totalBytes ?? 0
        guard bytes > 0 else { return nil }
        return ByteCountFormatter.string(fromByteCount: Int64(min(bytes, UInt64(Int64.max))), countStyle: .file)
    }

    func open(items: [ImageViewerItem], initialId: String) {
        self.items = items
        let targetIndex = items.firstIndex(where: { $0.id == initialId }) ?? 0
        select(index: targetIndex, forceReload: true)
        loadThumbnailsIfNeeded()
    }

    func select(index: Int, forceReload: Bool = false) {
        guard items.indices.contains(index) else {
            currentAsset = nil
            loadError = .fileNotFound
            isLoading = false
            return
        }
        if !forceReload && index == currentIndex && (currentAsset != nil || isLoading) {
            return
        }
        currentIndex = index
        rotationDegrees = 0
        panOffset = .zero
        isFitMode = true
        loadCurrentAsset()
    }

    func selectNext() {
        guard canGoNext else { return }
        select(index: currentIndex + 1)
    }

    func selectPrevious() {
        guard canGoPrevious else { return }
        select(index: currentIndex - 1)
    }

    func updateViewportSize(_ newSize: CGSize) {
        guard newSize.width > 0, newSize.height > 0 else { return }
        viewportSize = newSize
        guard let asset = currentAsset else { return }
        if isFitMode {
            zoomScale = ImageViewerGeometry.fitScale(
                imageSize: asset.pixelSize,
                rotationDegrees: rotationDegrees,
                viewportSize: viewportSize
            )
            panOffset = .zero
        } else {
            panOffset = ImageViewerGeometry.clampedPanOffset(
                panOffset,
                imageSize: asset.pixelSize,
                rotationDegrees: rotationDegrees,
                scale: zoomScale,
                viewportSize: viewportSize
            )
        }
    }

    func fitToWindow() {
        guard let asset = currentAsset else { return }
        isFitMode = true
        zoomScale = ImageViewerGeometry.fitScale(
            imageSize: asset.pixelSize,
            rotationDegrees: rotationDegrees,
            viewportSize: viewportSize
        )
        panOffset = .zero
    }

    func actualSize() {
        guard let asset = currentAsset else { return }
        isFitMode = false
        zoomScale = 1.0
        panOffset = ImageViewerGeometry.clampedPanOffset(
            .zero,
            imageSize: asset.pixelSize,
            rotationDegrees: rotationDegrees,
            scale: 1.0,
            viewportSize: viewportSize
        )
    }

    func toggleFitOrActualSize(anchorFromCenter: CGSize = .zero) {
        guard let asset = currentAsset else { return }
        let fitted = ImageViewerGeometry.fitScale(
            imageSize: asset.pixelSize,
            rotationDegrees: rotationDegrees,
            viewportSize: viewportSize
        )
        if isFitMode || abs(zoomScale - fitted) < 0.02 {
            let target: CGFloat = abs(fitted - 1.0) < 0.02 ? 2.0 : 1.0
            applyZoom(to: target, anchorFromCenter: anchorFromCenter)
        } else {
            fitToWindow()
        }
    }

    func zoomIn() {
        let next = ImageViewerGeometry.stepZoom(current: zoomScale, zoomIn: true)
        applyZoom(to: next, anchorFromCenter: .zero)
    }

    func zoomOut() {
        let next = ImageViewerGeometry.stepZoom(current: zoomScale, zoomIn: false)
        applyZoom(to: next, anchorFromCenter: .zero)
    }

    func zoomBy(factor: CGFloat, anchorFromCenter: CGSize) {
        guard factor.isFinite, factor > 0 else { return }
        applyZoom(to: zoomScale * factor, anchorFromCenter: anchorFromCenter)
    }

    func applyZoom(to targetScale: CGFloat, anchorFromCenter: CGSize) {
        guard let asset = currentAsset else { return }
        let oldScale = zoomScale
        let clamped = ImageViewerGeometry.clampedZoom(targetScale)
        isFitMode = false
        let shifted = ImageViewerGeometry.anchoredPanOffset(
            currentOffset: panOffset,
            oldScale: oldScale,
            newScale: clamped,
            anchorFromCenter: anchorFromCenter
        )
        zoomScale = clamped
        panOffset = ImageViewerGeometry.clampedPanOffset(
            shifted,
            imageSize: asset.pixelSize,
            rotationDegrees: rotationDegrees,
            scale: clamped,
            viewportSize: viewportSize
        )
    }

    func pan(by delta: CGSize) {
        guard let asset = currentAsset else { return }
        let candidate = CGSize(
            width: panOffset.width + delta.width,
            height: panOffset.height + delta.height
        )
        panOffset = ImageViewerGeometry.clampedPanOffset(
            candidate,
            imageSize: asset.pixelSize,
            rotationDegrees: rotationDegrees,
            scale: zoomScale,
            viewportSize: viewportSize
        )
    }

    func rotateLeft() {
        rotationDegrees = ImageViewerGeometry.normalizedRotation(rotationDegrees - 90)
        reapplyLayoutAfterTransform()
    }

    func rotateRight() {
        rotationDegrees = ImageViewerGeometry.normalizedRotation(rotationDegrees + 90)
        reapplyLayoutAfterTransform()
    }

    func copyCurrentImage() {
        guard let item = currentItem else { return }
        guard let image = NSImage(contentsOfFile: item.localPath) else {
            showToast("无法复制图片")
            return
        }
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.writeObjects([image])
        showToast("已复制图片")
    }

    func saveCurrentImageAs() {
        guard let item = currentItem else { return }
        let sourceURL = URL(fileURLWithPath: item.localPath)
        guard FileManager.default.fileExists(atPath: item.localPath) else {
            showToast("原始图片文件不存在")
            return
        }

        let panel = NSSavePanel()
        panel.title = "图片另存为"
        panel.nameFieldStringValue = item.fileName.isEmpty ? sourceURL.lastPathComponent : item.fileName
        panel.canCreateDirectories = true
        let ext = sourceURL.pathExtension
        if !ext.isEmpty, let utType = UTType(filenameExtension: ext) {
            panel.allowedContentTypes = [utType]
        }

        let completion: (NSApplication.ModalResponse) -> Void = { [weak self] response in
            guard response == .OK, let destURL = panel.url else { return }
            do {
                if FileManager.default.fileExists(atPath: destURL.path) {
                    try FileManager.default.removeItem(at: destURL)
                }
                try FileManager.default.copyItem(at: sourceURL, to: destURL)
                self?.showToast("已保存图片")
            } catch {
                self?.showToast("保存图片失败")
            }
        }

        if let hostWindow = ImageViewerWindowController.shared.window {
            panel.beginSheetModal(for: hostWindow, completionHandler: completion)
        } else {
            completion(panel.runModal())
        }
    }

    func revealCurrentImageInFinder() {
        guard let item = currentItem else { return }
        let url = URL(fileURLWithPath: item.localPath)
        if FileManager.default.fileExists(atPath: item.localPath) {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            let parent = url.deletingLastPathComponent()
            if FileManager.default.fileExists(atPath: parent.path) {
                NSWorkspace.shared.open(parent)
            } else {
                showToast("目标目录不存在")
            }
        }
    }

    func requestClose() {
        onRequestClose?()
    }

    func reset() {
        loadTask?.cancel()
        toastTask?.cancel()
        currentAsset = nil
        loadError = nil
        isLoading = false
        toastMessage = nil
    }

    private func reapplyLayoutAfterTransform() {
        guard let asset = currentAsset else { return }
        if isFitMode {
            zoomScale = ImageViewerGeometry.fitScale(
                imageSize: asset.pixelSize,
                rotationDegrees: rotationDegrees,
                viewportSize: viewportSize
            )
            panOffset = .zero
        } else {
            panOffset = ImageViewerGeometry.clampedPanOffset(
                panOffset,
                imageSize: asset.pixelSize,
                rotationDegrees: rotationDegrees,
                scale: zoomScale,
                viewportSize: viewportSize
            )
        }
    }

    private func loadCurrentAsset() {
        guard let item = currentItem else { return }
        loadTask?.cancel()
        loadGeneration &+= 1
        let generation = loadGeneration
        let path = item.localPath

        if let cached = assetCache[path] {
            touchCache(path: path)
            currentAsset = cached
            loadError = nil
            isLoading = false
            fitToWindow()
            preloadAdjacent()
            return
        }

        currentAsset = nil
        loadError = nil
        isLoading = true

        loadTask = Task { @MainActor [weak self] in
            let result = await Task.detached(priority: .userInitiated) {
                ImageViewerAssetLoader.load(path: path)
            }.value
            guard let self, !Task.isCancelled, self.loadGeneration == generation else { return }
            self.isLoading = false
            switch result {
            case .success(let asset):
                self.storeInCache(asset)
                self.currentAsset = asset
                self.loadError = nil
                self.fitToWindow()
                self.preloadAdjacent()
            case .failure(let error):
                self.currentAsset = nil
                self.loadError = error
            }
        }
    }

    private func preloadAdjacent() {
        let candidateIndices = [currentIndex - 1, currentIndex + 1].filter { items.indices.contains($0) }
        for index in candidateIndices {
            let path = items[index].localPath
            if assetCache[path] != nil { continue }
            Task { @MainActor [weak self] in
                let result = await Task.detached(priority: .utility) {
                    ImageViewerAssetLoader.load(path: path)
                }.value
                if case .success(let asset) = result {
                    self?.storeInCache(asset)
                }
            }
        }
    }

    private func loadThumbnailsIfNeeded() {
        guard items.count > 1 else { return }
        let pending = items.filter { thumbnails[$0.localPath] == nil }
        guard !pending.isEmpty else { return }
        Task { @MainActor [weak self] in
            for item in pending {
                let path = item.localPath
                let cgThumb = await Task.detached(priority: .utility) {
                    ImageViewerAssetLoader.loadThumbnailCGImage(path: path, maxEdge: 96)
                }.value
                if let cgThumb {
                    self?.thumbnails[path] = NSImage(cgImage: cgThumb, size: NSSize(width: cgThumb.width, height: cgThumb.height))
                }
            }
        }
    }

    private func storeInCache(_ asset: ImageViewerLoadedAsset) {
        assetCache[asset.path] = asset
        touchCache(path: asset.path)
        while assetCacheOrder.count > maxCachedAssets {
            let evicted = assetCacheOrder.removeFirst()
            assetCache.removeValue(forKey: evicted)
        }
    }

    private func touchCache(path: String) {
        assetCacheOrder.removeAll { $0 == path }
        assetCacheOrder.append(path)
    }

    private func showToast(_ text: String) {
        toastTask?.cancel()
        toastMessage = text
        toastTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 1_800_000_000)
            guard !Task.isCancelled else { return }
            self?.toastMessage = nil
        }
    }
}

/// AppKit-backed zoomable, pannable, rotatable, animated image canvas.
private final class ImageViewerCanvasNSView: NSView {
    weak var store: ImageViewerStore?

    private var asset: ImageViewerLoadedAsset?
    private var zoomScale: CGFloat = 1.0
    private var rotationDegrees: Int = 0
    private var panOffset: CGSize = .zero

    private var frameIndex: Int = 0
    private var animationTimer: Timer?

    private var isDragging = false
    private var lastDragPoint: NSPoint = .zero
    private var lastReportedViewport: CGSize = .zero

    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { true }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        reportViewportIfNeeded()
        if let window {
            window.makeFirstResponder(self)
        }
    }

    override func layout() {
        super.layout()
        reportViewportIfNeeded()
    }

    func update(
        asset: ImageViewerLoadedAsset?,
        zoomScale: CGFloat,
        rotationDegrees: Int,
        panOffset: CGSize
    ) {
        let assetChanged = self.asset?.path != asset?.path
        self.asset = asset
        self.zoomScale = zoomScale
        self.rotationDegrees = rotationDegrees
        self.panOffset = panOffset

        if assetChanged {
            frameIndex = 0
            restartAnimationIfNeeded()
        }
        window?.invalidateCursorRects(for: self)
        needsDisplay = true
    }

    private func reportViewportIfNeeded() {
        let size = bounds.size
        guard size.width > 0, size.height > 0 else { return }
        if abs(size.width - lastReportedViewport.width) > 0.5
            || abs(size.height - lastReportedViewport.height) > 0.5
        {
            lastReportedViewport = size
            Task { @MainActor [weak self] in
                self?.store?.updateViewportSize(size)
            }
        }
    }

    private func restartAnimationIfNeeded() {
        animationTimer?.invalidate()
        animationTimer = nil
        guard let asset, asset.isAnimated else { return }
        scheduleNextFrame()
    }

    private func scheduleNextFrame() {
        guard let asset, asset.isAnimated, asset.frames.indices.contains(frameIndex) else { return }
        let delay = max(0.02, asset.frames[frameIndex].duration)
        animationTimer = Timer.scheduledTimer(withTimeInterval: delay, repeats: false) { [weak self] _ in
            guard let self, let current = self.asset, current.isAnimated else { return }
            self.frameIndex = (self.frameIndex + 1) % current.frames.count
            self.needsDisplay = true
            self.scheduleNextFrame()
        }
    }

    private var canPan: Bool {
        guard let asset else { return false }
        let oriented = ImageViewerGeometry.orientedSize(imageSize: asset.pixelSize, rotationDegrees: rotationDegrees)
        return oriented.width * zoomScale > bounds.width + 0.5
            || oriented.height * zoomScale > bounds.height + 0.5
    }

    override func resetCursorRects() {
        super.resetCursorRects()
        if isDragging {
            addCursorRect(bounds, cursor: .closedHand)
        } else if canPan {
            addCursorRect(bounds, cursor: .openHand)
        } else {
            addCursorRect(bounds, cursor: .arrow)
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        guard let context = NSGraphicsContext.current?.cgContext,
              let asset,
              let cgImage = asset.frames.indices.contains(frameIndex)
                  ? asset.frames[frameIndex].image
                  : asset.primaryImage
        else { return }

        let imageSize = asset.pixelSize
        let drawWidth = imageSize.width * zoomScale
        let drawHeight = imageSize.height * zoomScale
        let centerX = bounds.midX + panOffset.width
        let centerY = bounds.midY + panOffset.height

        context.saveGState()
        context.translateBy(x: centerX, y: centerY)
        let radians = CGFloat(rotationDegrees) * .pi / 180.0
        if radians != 0 {
            context.rotate(by: radians)
        }

        let targetRect = CGRect(
            x: -drawWidth / 2,
            y: -drawHeight / 2,
            width: drawWidth,
            height: drawHeight
        )

        // Subtle dark checkerboard behind transparent images.
        drawCheckerboard(in: targetRect, context: context)

        // Flip vertically inside the local rect because NSView.isFlipped is true while CGContext.draw expects bottom-left origin.
        context.saveGState()
        context.translateBy(x: 0, y: 0)
        context.scaleBy(x: 1, y: -1)
        context.interpolationQuality = zoomScale >= 3.0 ? .none : .high
        let flippedRect = CGRect(
            x: -drawWidth / 2,
            y: -drawHeight / 2,
            width: drawWidth,
            height: drawHeight
        )
        context.draw(cgImage, in: flippedRect)
        context.restoreGState()

        context.restoreGState()
    }

    private func drawCheckerboard(in rect: CGRect, context: CGContext) {
        context.saveGState()
        context.clip(to: rect)
        context.setFillColor(NSColor(calibratedWhite: 0.14, alpha: 1.0).cgColor)
        context.fill(rect)
        let tile: CGFloat = 10
        context.setFillColor(NSColor(calibratedWhite: 0.19, alpha: 1.0).cgColor)
        let cols = Int(ceil(rect.width / tile))
        let rows = Int(ceil(rect.height / tile))
        if cols * rows <= 12_000 {
            for row in 0..<rows {
                for col in 0..<cols where (row + col) % 2 == 0 {
                    context.fill(CGRect(
                        x: rect.minX + CGFloat(col) * tile,
                        y: rect.minY + CGFloat(row) * tile,
                        width: tile,
                        height: tile
                    ))
                }
            }
        }
        context.restoreGState()
    }

    private func anchorFromCenter(for event: NSEvent) -> CGSize {
        let local = convert(event.locationInWindow, from: nil)
        return CGSize(width: local.x - bounds.midX, height: local.y - bounds.midY)
    }

    override func scrollWheel(with event: NSEvent) {
        guard let store else { return }
        let delta = event.scrollingDeltaY
        guard abs(delta) > 0.01 else { return }
        let sensitivity: CGFloat = event.hasPreciseScrollingDeltas ? 0.008 : 0.08
        let factor = exp(delta * sensitivity)
        let anchor = anchorFromCenter(for: event)
        Task { @MainActor in
            store.zoomBy(factor: factor, anchorFromCenter: anchor)
        }
    }

    override func magnify(with event: NSEvent) {
        guard let store else { return }
        let factor = max(0.2, 1.0 + event.magnification)
        let anchor = anchorFromCenter(for: event)
        Task { @MainActor in
            store.zoomBy(factor: factor, anchorFromCenter: anchor)
        }
    }

    override func mouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
        if event.clickCount == 2 {
            let anchor = anchorFromCenter(for: event)
            Task { @MainActor [weak self] in
                self?.store?.toggleFitOrActualSize(anchorFromCenter: anchor)
            }
            return
        }
        if canPan {
            isDragging = true
            lastDragPoint = convert(event.locationInWindow, from: nil)
            NSCursor.closedHand.set()
        }
    }

    override func mouseDragged(with event: NSEvent) {
        guard isDragging, let store else { return }
        let point = convert(event.locationInWindow, from: nil)
        let delta = CGSize(width: point.x - lastDragPoint.x, height: point.y - lastDragPoint.y)
        lastDragPoint = point
        Task { @MainActor in
            store.pan(by: delta)
        }
    }

    override func mouseUp(with event: NSEvent) {
        if isDragging {
            isDragging = false
            window?.invalidateCursorRects(for: self)
        }
    }

    deinit {
        animationTimer?.invalidate()
    }
}

private struct ImageViewerCanvasRepresentable: NSViewRepresentable {
    @ObservedObject var store: ImageViewerStore

    func makeNSView(context: Context) -> ImageViewerCanvasNSView {
        let view = ImageViewerCanvasNSView()
        view.store = store
        return view
    }

    func updateNSView(_ nsView: ImageViewerCanvasNSView, context: Context) {
        nsView.store = store
        nsView.update(
            asset: store.currentAsset,
            zoomScale: store.zoomScale,
            rotationDegrees: store.rotationDegrees,
            panOffset: store.panOffset
        )
    }
}

private struct ImageViewerRootView: View {
    @ObservedObject var store: ImageViewerStore

    var body: some View {
        ZStack {
            Color(red: 0.075, green: 0.085, blue: 0.102)
                .ignoresSafeArea()

            VStack(spacing: 0) {
                topInfoBar
                Divider().overlay(Color.white.opacity(0.08))

                ZStack {
                    if let error = store.loadError {
                        missingImageView(error: error)
                    } else {
                        ImageViewerCanvasRepresentable(store: store)
                        if store.isLoading {
                            ProgressView()
                                .controlSize(.regular)
                                .tint(.white)
                        }
                    }

                    if store.items.count > 1 {
                        sideNavigationOverlay
                    }

                    if let toast = store.toastMessage {
                        VStack {
                            Spacer()
                            Text(toast)
                                .font(.callout.weight(.medium))
                                .foregroundColor(.white)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 8)
                                .background(
                                    Capsule()
                                        .fill(Color.black.opacity(0.78))
                                        .overlay(Capsule().strokeBorder(Color.white.opacity(0.14), lineWidth: 1))
                                )
                                .padding(.bottom, 16)
                        }
                        .transition(.opacity)
                        .allowsHitTesting(false)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

                if store.items.count > 1 {
                    thumbnailStrip
                }

                Divider().overlay(Color.white.opacity(0.08))
                bottomToolbar
            }
        }
        .preferredColorScheme(.dark)
    }

    private var topInfoBar: some View {
        HStack(spacing: 10) {
            Spacer().frame(width: 66) // Clear traffic-light window buttons

            if let item = store.currentItem {
                Text(item.fileName)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(.white.opacity(0.94))
                    .lineLimit(1)
                    .truncationMode(.middle)
            } else {
                Text("图片浏览器")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(.white.opacity(0.9))
            }

            Spacer()

            HStack(spacing: 10) {
                if let resolution = store.resolutionText {
                    Text(resolution)
                        .font(.caption.monospacedDigit())
                        .foregroundColor(.white.opacity(0.65))
                }
                if let sizeText = store.fileSizeText {
                    Text(sizeText)
                        .font(.caption.monospacedDigit())
                        .foregroundColor(.white.opacity(0.65))
                }
                if !store.items.isEmpty {
                    Text("\(store.currentIndex + 1) / \(store.items.count)")
                        .font(.caption.weight(.medium).monospacedDigit())
                        .foregroundColor(.white.opacity(0.85))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(Color.white.opacity(0.1)))
                }
            }
        }
        .padding(.horizontal, 14)
        .frame(height: 40)
        .background(Color(red: 0.095, green: 0.105, blue: 0.125))
    }

    private var sideNavigationOverlay: some View {
        HStack {
            sideNavButton(systemName: "chevron.left", label: "上一张", disabled: !store.canGoPrevious) {
                store.selectPrevious()
            }
            Spacer()
            sideNavButton(systemName: "chevron.right", label: "下一张", disabled: !store.canGoNext) {
                store.selectNext()
            }
        }
        .padding(.horizontal, 14)
    }

    private func sideNavButton(
        systemName: String,
        label: String,
        disabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 18, weight: .semibold))
                .foregroundColor(.white.opacity(disabled ? 0.25 : 0.9))
                .frame(width: 40, height: 40)
                .background(
                    Circle()
                        .fill(Color.black.opacity(disabled ? 0.2 : 0.52))
                        .overlay(Circle().strokeBorder(Color.white.opacity(disabled ? 0.05 : 0.15), lineWidth: 1))
                )
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .help(label)
        .accessibilityLabel(label)
    }

    private var thumbnailStrip: some View {
        ScrollViewReader { proxy in
            ScrollView(.horizontal, showsIndicators: false) {
                LazyHStack(spacing: 8) {
                    ForEach(Array(store.items.enumerated()), id: \.element.id) { idx, item in
                        let selected = idx == store.currentIndex
                        Button {
                            store.select(index: idx)
                        } label: {
                            ZStack {
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(Color.white.opacity(0.08))
                                if let thumb = store.thumbnails[item.localPath] {
                                    Image(nsImage: thumb)
                                        .resizable()
                                        .scaledToFill()
                                        .frame(width: 48, height: 48)
                                        .clipped()
                                } else {
                                    Image(systemName: "photo")
                                        .font(.system(size: 14))
                                        .foregroundColor(.white.opacity(0.45))
                                }
                            }
                            .frame(width: 48, height: 48)
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                            .overlay(
                                RoundedRectangle(cornerRadius: 6)
                                    .strokeBorder(
                                        selected ? Color.accentColor : Color.white.opacity(0.14),
                                        lineWidth: selected ? 2 : 1
                                    )
                            )
                            .opacity(selected ? 1.0 : 0.72)
                        }
                        .buttonStyle(.plain)
                        .id(item.id)
                        .help(item.fileName)
                        .accessibilityLabel("第 \(idx + 1) 张：\(item.fileName)")
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
            }
            .frame(height: 64)
            .background(Color(red: 0.085, green: 0.095, blue: 0.115))
            .onChange(of: store.currentIndex) { _ in
                if let item = store.currentItem {
                    withAnimation(.easeInOut(duration: 0.18)) {
                        proxy.scrollTo(item.id, anchor: .center)
                    }
                }
            }
        }
    }

    private var bottomToolbar: some View {
        HStack(spacing: 4) {
            if store.items.count > 1 {
                toolbarButton(systemName: "chevron.left", help: "上一张 (←)", disabled: !store.canGoPrevious) {
                    store.selectPrevious()
                }
                toolbarButton(systemName: "chevron.right", help: "下一张 (→)", disabled: !store.canGoNext) {
                    store.selectNext()
                }
                toolbarDivider
            }

            toolbarButton(systemName: "minus.magnifyingglass", help: "缩小 (-)", disabled: store.currentAsset == nil || store.zoomScale <= ImageViewerGeometry.minZoom + 0.001) {
                store.zoomOut()
            }

            Button {
                store.toggleFitOrActualSize()
            } label: {
                Text(store.zoomPercentageText)
                    .font(.system(size: 12, weight: .medium).monospacedDigit())
                    .foregroundColor(.white.opacity(store.currentAsset == nil ? 0.35 : 0.9))
                    .frame(minWidth: 50, minHeight: 28)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.white.opacity(0.08)))
            }
            .buttonStyle(.plain)
            .disabled(store.currentAsset == nil)
            .help("切换适应窗口 / 实际大小")
            .accessibilityLabel("缩放比例 \(store.zoomPercentageText)")

            toolbarButton(systemName: "plus.magnifyingglass", help: "放大 (+)", disabled: store.currentAsset == nil || store.zoomScale >= ImageViewerGeometry.maxZoom - 0.001) {
                store.zoomIn()
            }

            toolbarButton(systemName: "arrow.up.left.and.arrow.down.right", help: "适应窗口 (0)", disabled: store.currentAsset == nil) {
                store.fitToWindow()
            }

            Button {
                store.actualSize()
            } label: {
                Text("1:1")
                    .font(.system(size: 11, weight: .semibold).monospacedDigit())
                    .foregroundColor(.white.opacity(store.currentAsset == nil ? 0.35 : 0.88))
                    .frame(width: 32, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(store.currentAsset == nil)
            .help("实际大小 (1)")
            .accessibilityLabel("实际大小")

            toolbarDivider

            toolbarButton(systemName: "rotate.left", help: "逆时针旋转 90° (L)", disabled: store.currentAsset == nil) {
                store.rotateLeft()
            }
            toolbarButton(systemName: "rotate.right", help: "顺时针旋转 90° (R)", disabled: store.currentAsset == nil) {
                store.rotateRight()
            }

            toolbarDivider

            toolbarButton(systemName: "doc.on.doc", help: "复制图片 (⌘C)", disabled: store.currentAsset == nil) {
                store.copyCurrentImage()
            }
            toolbarButton(systemName: "square.and.arrow.down", help: "另存为… (⌘S)", disabled: store.currentAsset == nil) {
                store.saveCurrentImageAs()
            }
            toolbarButton(systemName: "folder", help: "在访达中显示", disabled: store.currentItem == nil) {
                store.revealCurrentImageInFinder()
            }
        }
        .padding(.horizontal, 14)
        .frame(height: 46)
        .frame(maxWidth: .infinity)
        .background(Color(red: 0.095, green: 0.105, blue: 0.125))
    }

    private var toolbarDivider: some View {
        Rectangle()
            .fill(Color.white.opacity(0.12))
            .frame(width: 1, height: 18)
            .padding(.horizontal, 6)
    }

    private func toolbarButton(
        systemName: String,
        help: String,
        disabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 14, weight: .medium))
                .foregroundColor(.white.opacity(disabled ? 0.3 : 0.88))
                .frame(width: 32, height: 28)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .help(help)
        .accessibilityLabel(help)
    }

    private func missingImageView(error: ImageViewerLoadError) -> some View {
        VStack(spacing: 12) {
            Image(systemName: "photo.badge.exclamationmark")
                .font(.system(size: 40))
                .foregroundColor(.white.opacity(0.45))
            Text(error.message)
                .font(.headline)
                .foregroundColor(.white.opacity(0.9))
            if let item = store.currentItem {
                Text(item.localPath)
                    .font(.caption)
                    .foregroundColor(.white.opacity(0.5))
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 420)
                Button("打开所在目录") {
                    store.revealCurrentImageInFinder()
                }
                .buttonStyle(.bordered)
                .padding(.top, 4)
            }
        }
        .padding(24)
    }
}

@MainActor
final class ImageViewerWindowController: NSObject, NSWindowDelegate {
    static let shared = ImageViewerWindowController()

    private(set) var window: NSWindow?
    private let store = ImageViewerStore()
    private var keyMonitor: Any?

    private override init() {
        super.init()
        store.onRequestClose = { [weak self] in
            self?.close()
        }
    }

    func open(items: [ImageViewerItem], initialId: String) {
        guard !items.isEmpty else { return }
        let targetItem = items.first(where: { $0.id == initialId }) ?? items[0]
        let alreadyOpen = window?.isVisible == true

        let viewerWindow = ensureWindow()
        if !alreadyOpen {
            let screen = NSApp.keyWindow?.screen ?? NSScreen.main ?? NSScreen.screens.first
            if let visibleFrame = screen?.visibleFrame {
                let probedSize = ImageViewerAssetLoader.probePixelSize(path: targetItem.localPath)
                let frame = ImageViewerGeometry.initialWindowFrame(imageSize: probedSize, visibleFrame: visibleFrame)
                viewerWindow.setFrame(frame, display: true)
            }
        }

        store.open(items: items, initialId: initialId)
        viewerWindow.title = targetItem.fileName.isEmpty ? "图片浏览器" : targetItem.fileName
        viewerWindow.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        installKeyMonitorIfNeeded()
    }

    func close() {
        window?.close()
    }

    private func ensureWindow() -> NSWindow {
        if let existing = window {
            return existing
        }
        let hostingController = NSHostingController(rootView: ImageViewerRootView(store: store))
        let newWindow = NSWindow(contentViewController: hostingController)
        newWindow.identifier = NSUserInterfaceItemIdentifier(ImageViewerWindowID.viewer)
        newWindow.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
        newWindow.titleVisibility = .hidden
        newWindow.titlebarAppearsTransparent = true
        newWindow.isMovableByWindowBackground = false
        newWindow.backgroundColor = NSColor(calibratedRed: 0.075, green: 0.085, blue: 0.102, alpha: 1.0)
        newWindow.appearance = NSAppearance(named: .darkAqua)
        newWindow.minSize = ImageViewerGeometry.minimumWindowSize
        newWindow.isReleasedWhenClosed = false
        newWindow.delegate = self
        self.window = newWindow
        return newWindow
    }

    private func installKeyMonitorIfNeeded() {
        guard keyMonitor == nil else { return }
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self,
                  let viewerWindow = self.window,
                  viewerWindow.isVisible,
                  event.window === viewerWindow
            else {
                return event
            }
            return self.handleKeyDown(event) ? nil : event
        }
    }

    private func removeKeyMonitor() {
        if let monitor = keyMonitor {
            NSEvent.removeMonitor(monitor)
            keyMonitor = nil
        }
    }

    private func handleKeyDown(_ event: NSEvent) -> Bool {
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        let chars = event.charactersIgnoringModifiers?.lowercased() ?? ""

        if flags.contains(.command) {
            switch chars {
            case "c":
                store.copyCurrentImage()
                return true
            case "s":
                store.saveCurrentImageAs()
                return true
            case "w":
                close()
                return true
            case "=", "+":
                store.zoomIn()
                return true
            case "-":
                store.zoomOut()
                return true
            case "0":
                store.fitToWindow()
                return true
            case "1":
                store.actualSize()
                return true
            case "l":
                store.rotateLeft()
                return true
            case "r":
                store.rotateRight()
                return true
            default:
                return false
            }
        }

        switch event.keyCode {
        case 53: // Escape
            close()
            return true
        case 123: // Left Arrow
            store.selectPrevious()
            return true
        case 124: // Right Arrow
            store.selectNext()
            return true
        default:
            break
        }

        switch chars {
        case "+", "=":
            store.zoomIn()
            return true
        case "-", "_":
            store.zoomOut()
            return true
        case "0", "f":
            store.fitToWindow()
            return true
        case "1":
            store.actualSize()
            return true
        case "l", "[":
            store.rotateLeft()
            return true
        case "r", "]":
            store.rotateRight()
            return true
        default:
            return false
        }
    }

    func windowWillClose(_ notification: Notification) {
        removeKeyMonitor()
        store.reset()
    }
}
