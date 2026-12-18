import AppKit
import ImageIO
import UniformTypeIdentifiers
import XCTest
@testable import DropCat

final class ImageViewerTests: XCTestCase {
    private func makeFile(
        id: String,
        direction: ChatMessageDirection = .incoming,
        kind: FileMessageKind = .image,
        status: FileTransferStatus = .completed,
        localPath: String? = "/tmp/sample.png",
        createdAtMs: Int64 = 1000,
        recalledAtMs: Int64? = nil
    ) -> FileTransferItem {
        FileTransferItem(
            fileId: id,
            requestId: "req-\(id)",
            direction: direction,
            kind: kind,
            fileName: "\(id).png",
            totalBytes: 2048,
            transferredBytes: 2048,
            status: status,
            localPath: localPath,
            digest: nil,
            error: nil,
            createdAtMs: createdAtMs,
            recalledAtMs: recalledAtMs,
            readAtMs: nil
        )
    }

    private func writeTestPNG(width: Int, height: Int) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("dropcat-viewer-test-\(UUID().uuidString).png")
        let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: width,
            pixelsHigh: height,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        NSColor.systemBlue.setFill()
        NSRect(x: 0, y: 0, width: width, height: height).fill()
        NSGraphicsContext.restoreGraphicsState()
        let data = try XCTUnwrap(rep.representation(using: .png, properties: [:]))
        try data.write(to: url)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func writeTestAnimatedGIF(width: Int, height: Int) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("dropcat-viewer-test-\(UUID().uuidString).gif")
        let dest = try XCTUnwrap(CGImageDestinationCreateWithURL(url as CFURL, UTType.gif.identifier as CFString, 2, nil))
        let gifProps = [kCGImagePropertyGIFDictionary: [kCGImagePropertyGIFLoopCount: 0]] as CFDictionary
        CGImageDestinationSetProperties(dest, gifProps)

        for color in [NSColor.systemRed, NSColor.systemGreen] {
            let rep = NSBitmapImageRep(
                bitmapDataPlanes: nil,
                pixelsWide: width,
                pixelsHigh: height,
                bitsPerSample: 8,
                samplesPerPixel: 4,
                hasAlpha: true,
                isPlanar: false,
                colorSpaceName: .deviceRGB,
                bytesPerRow: 0,
                bitsPerPixel: 0
            )!
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
            color.setFill()
            NSRect(x: 0, y: 0, width: width, height: height).fill()
            NSGraphicsContext.restoreGraphicsState()
            let cgImage = try XCTUnwrap(rep.cgImage)
            let frameProps = [kCGImagePropertyGIFDictionary: [kCGImagePropertyGIFDelayTime: 0.08]] as CFDictionary
            CGImageDestinationAddImage(dest, cgImage, frameProps)
        }
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    func testGalleryFiltersAndSortsViewableImages() {
        let files = [
            makeFile(id: "late", createdAtMs: 3000),
            makeFile(id: "doc", kind: .file, createdAtMs: 1500),
            makeFile(id: "recalled", createdAtMs: 1200, recalledAtMs: 2500),
            makeFile(id: "failed", status: .failed, createdAtMs: 1100),
            makeFile(id: "rejected", status: .rejected, createdAtMs: 1150),
            makeFile(id: "incoming-pending", direction: .incoming, status: .transferring, createdAtMs: 1300),
            makeFile(id: "outgoing-sending", direction: .outgoing, status: .transferring, createdAtMs: 2000),
            makeFile(id: "no-path", localPath: nil, createdAtMs: 900),
            makeFile(id: "first", createdAtMs: 1000),
        ]

        let items = ChatImageGallery.items(from: files)
        XCTAssertEqual(items.map(\.id), ["first", "outgoing-sending", "late"])
    }

    func testGeometryFitScaleRotationAndZoomStepping() {
        // Large landscape image scales down to fit viewport with padding.
        let fit = ImageViewerGeometry.fitScale(
            imageSize: CGSize(width: 2000, height: 1000),
            rotationDegrees: 0,
            viewportSize: CGSize(width: 1064, height: 664),
            padding: 32
        )
        XCTAssertEqual(fit, 0.5, accuracy: 0.001)

        // Rotating 90° swaps effective dimensions (1000 x 2000) -> constrained by height 600.
        let rotatedFit = ImageViewerGeometry.fitScale(
            imageSize: CGSize(width: 2000, height: 1000),
            rotationDegrees: 90,
            viewportSize: CGSize(width: 1064, height: 664),
            padding: 32
        )
        XCTAssertEqual(rotatedFit, 0.3, accuracy: 0.001)

        // Small images stay crisp at 100% rather than upscaling.
        let smallFit = ImageViewerGeometry.fitScale(
            imageSize: CGSize(width: 200, height: 150),
            rotationDegrees: 0,
            viewportSize: CGSize(width: 800, height: 600),
            padding: 32
        )
        XCTAssertEqual(smallFit, 1.0, accuracy: 0.001)

        // Zoom stepping and clamping.
        XCTAssertEqual(ImageViewerGeometry.stepZoom(current: 1.0, zoomIn: true), 1.25, accuracy: 0.001)
        XCTAssertEqual(ImageViewerGeometry.stepZoom(current: 1.0, zoomIn: false), 0.75, accuracy: 0.001)
        XCTAssertEqual(ImageViewerGeometry.stepZoom(current: 8.0, zoomIn: true), 8.0, accuracy: 0.001)
        XCTAssertEqual(ImageViewerGeometry.stepZoom(current: 0.1, zoomIn: false), 0.1, accuracy: 0.001)
    }

    func testGeometryAnchoredZoomAndPanClamping() {
        let shifted = ImageViewerGeometry.anchoredPanOffset(
            currentOffset: .zero,
            oldScale: 1.0,
            newScale: 2.0,
            anchorFromCenter: CGSize(width: 100, height: -50)
        )
        // Zooming 2x around (+100, -50) moves image center by (-100, +50) to keep anchor pixel fixed.
        XCTAssertEqual(shifted.width, -100, accuracy: 0.001)
        XCTAssertEqual(shifted.height, 50, accuracy: 0.001)

        // Panning clamps to zero when image fits inside viewport.
        let clampedSmall = ImageViewerGeometry.clampedPanOffset(
            CGSize(width: 120, height: -80),
            imageSize: CGSize(width: 300, height: 200),
            rotationDegrees: 0,
            scale: 1.0,
            viewportSize: CGSize(width: 800, height: 600)
        )
        XCTAssertEqual(clampedSmall, .zero)

        // Panning clamps to exact overflow margin when zoomed larger than viewport.
        let clampedLarge = ImageViewerGeometry.clampedPanOffset(
            CGSize(width: 500, height: -500),
            imageSize: CGSize(width: 1000, height: 800),
            rotationDegrees: 0,
            scale: 1.0,
            viewportSize: CGSize(width: 600, height: 400)
        )
        XCTAssertEqual(clampedLarge.width, 200, accuracy: 0.001)
        XCTAssertEqual(clampedLarge.height, -200, accuracy: 0.001)
    }

    func testInitialWindowFrameClampsToScreen() {
        let screen = NSRect(x: 0, y: 0, width: 1440, height: 900)
        let frame = ImageViewerGeometry.initialWindowFrame(
            imageSize: CGSize(width: 4000, height: 3000),
            visibleFrame: screen
        )
        XCTAssertLessThanOrEqual(frame.width, screen.width * 0.85)
        XCTAssertLessThanOrEqual(frame.height, screen.height * 0.85)
        XCTAssertGreaterThanOrEqual(frame.width, ImageViewerGeometry.minimumWindowSize.width)
        XCTAssertGreaterThanOrEqual(frame.height, ImageViewerGeometry.minimumWindowSize.height)
    }

    func testAssetLoaderDecodesStaticPNGAnimatedGIFAndHandlesErrors() throws {
        let pngURL = try writeTestPNG(width: 320, height: 180)
        let pngResult = ImageViewerAssetLoader.load(path: pngURL.path)
        guard case .success(let pngAsset) = pngResult else {
            XCTFail("Expected PNG to load")
            return
        }
        XCTAssertEqual(pngAsset.pixelWidth, 320)
        XCTAssertEqual(pngAsset.pixelHeight, 180)
        XCTAssertFalse(pngAsset.isAnimated)
        XCTAssertGreaterThan(pngAsset.byteSize, 0)

        let gifURL = try writeTestAnimatedGIF(width: 64, height: 64)
        let gifResult = ImageViewerAssetLoader.load(path: gifURL.path)
        guard case .success(let gifAsset) = gifResult else {
            XCTFail("Expected animated GIF to load")
            return
        }
        XCTAssertTrue(gifAsset.isAnimated)
        XCTAssertEqual(gifAsset.frames.count, 2)

        let missingResult = ImageViewerAssetLoader.load(path: "/nonexistent/dropcat-missing-image.png")
        XCTAssertEqual(missingResult.failureError, .fileNotFound)

        let badURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("dropcat-bad-\(UUID().uuidString).png")
        try Data("not an image".utf8).write(to: badURL)
        addTeardownBlock { try? FileManager.default.removeItem(at: badURL) }
        let unreadableResult = ImageViewerAssetLoader.load(path: badURL.path)
        XCTAssertEqual(unreadableResult.failureError, .unreadable)
    }

    @MainActor
    func testStoreNavigationTransformsAndResetOnSwitch() async throws {
        let firstURL = try writeTestPNG(width: 600, height: 400)
        let secondURL = try writeTestPNG(width: 1200, height: 600)
        let items = [
            ImageViewerItem(id: "img-1", fileName: "one.png", localPath: firstURL.path, totalBytes: 100, createdAtMs: 1000),
            ImageViewerItem(id: "img-2", fileName: "two.png", localPath: secondURL.path, totalBytes: 200, createdAtMs: 2000),
        ]

        let store = ImageViewerStore()
        store.viewportSize = CGSize(width: 800, height: 600)
        store.open(items: items, initialId: "img-2")

        // Wait briefly for detached decode to complete.
        for _ in 0..<40 where store.currentAsset == nil && store.loadError == nil {
            try await Task.sleep(nanoseconds: 25_000_000)
        }

        XCTAssertEqual(store.currentIndex, 1)
        XCTAssertEqual(store.currentAsset?.pixelWidth, 1200)
        XCTAssertTrue(store.canGoPrevious)
        XCTAssertFalse(store.canGoNext)

        store.rotateRight()
        XCTAssertEqual(store.rotationDegrees, 90)
        store.actualSize()
        XCTAssertEqual(store.zoomScale, 1.0, accuracy: 0.001)
        XCTAssertFalse(store.isFitMode)

        // Switching to previous image resets rotation and fit mode.
        store.selectPrevious()
        for _ in 0..<40 where store.currentAsset?.path != firstURL.path {
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertEqual(store.currentIndex, 0)
        XCTAssertEqual(store.rotationDegrees, 0)
        XCTAssertTrue(store.isFitMode)
        XCTAssertEqual(store.currentAsset?.pixelWidth, 600)
    }
}

private extension Result {
    var failureError: Failure? {
        if case .failure(let error) = self { return error }
        return nil
    }
}
