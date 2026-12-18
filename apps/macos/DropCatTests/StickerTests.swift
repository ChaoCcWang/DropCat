import AppKit
import ImageIO
import XCTest
@testable import DropCat

final class StickerModelTests: XCTestCase {
    func testStickerPackJSONDecodesBuiltinAndCustomEntries() throws {
        let json = """
        [{"id":"builtin","name":"内置表情","author":null,"builtin":true,"version":1,"cover_hash":"aa","entries":[
          {"hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","mime":"image/gif","byte_size":2691,"title":"微笑","thumb_path":"/tmp/t.png","original_path":"/tmp/o.gif"}
        ]}]
        """
        let packs = try JSONDecoder().decode([StickerPackInfo].self, from: Data(json.utf8))
        XCTAssertEqual(packs.count, 1)
        XCTAssertTrue(packs[0].builtin)
        XCTAssertEqual(packs[0].entries.first?.title, "微笑")
        XCTAssertEqual(packs[0].entries.first?.byteSize, 2691)
    }

    func testStickerMessageFormatAndAvailabilityStates() {
        XCTAssertEqual(ChatMessageFormat(rawValue: 2), .sticker)
        let pending = ChatStickerInfo(
            hash: String(repeating: "a", count: 64), mime: "image/gif", byteSize: 100,
            packKind: 1, packName: "包", title: "图", assetState: 1,
            thumbPath: "/tmp/t.png", originalPath: nil
        )
        XCTAssertFalse(pending.isAvailable)
        XCTAssertTrue(pending.isPending)
        let available = ChatStickerInfo(
            hash: pending.hash, mime: pending.mime, byteSize: pending.byteSize,
            packKind: 1, packName: pending.packName, title: pending.title, assetState: 2,
            thumbPath: pending.thumbPath, originalPath: "/tmp/o.gif"
        )
        XCTAssertTrue(available.isAvailable)
    }

    @MainActor
    func testAnimatedStickerPausesWhenHidden() {
        let view = StickerNSView(width: 32, height: 32)
        view.applyPlaying(true)
        XCTAssertTrue(view.isAnimatingForTesting)
        view.viewDidHide()
        XCTAssertFalse(view.isAnimatingForTesting)
        view.viewDidUnhide()
        XCTAssertTrue(view.isAnimatingForTesting)
    }

    func testBundledEmojiPngLoads() throws {
        let testFile = URL(fileURLWithPath: #filePath)
        let pngURL = testFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("assets/builtin-stickers/png/u263a-fe0f.png")
        guard FileManager.default.fileExists(atPath: pngURL.path) else {
            throw XCTSkip("repo asset not available from test location")
        }
        let source = try XCTUnwrap(CGImageSourceCreateWithURL(pngURL as CFURL, nil))
        XCTAssertEqual(CGImageSourceGetCount(source), 1)
        XCTAssertNotNil(NSImage(contentsOf: pngURL))
    }

    func testCustomStickerDisplaySizeFits100AndCenterCropsExtremeAspect() {
        XCTAssertEqual(fittedStickerDisplaySize(width: 60, height: 60), CGSize(width: 60, height: 60))
        XCTAssertEqual(fittedStickerDisplaySize(width: 200, height: 100), CGSize(width: 100, height: 50))
        XCTAssertEqual(fittedStickerDisplaySize(width: 100, height: 200), CGSize(width: 50, height: 100))
        XCTAssertEqual(fittedStickerDisplaySize(width: 1000, height: 200), CGSize(width: 100, height: 50))
        XCTAssertEqual(fittedStickerDisplaySize(width: 200, height: 1000), CGSize(width: 50, height: 100))
    }
}
