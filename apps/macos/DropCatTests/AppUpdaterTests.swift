import Foundation
import XCTest
@testable import DropCat

final class AppUpdaterTests: XCTestCase {
    func testSemanticVersionParsingAndComparison() {
        XCTAssertEqual(SemanticVersion("v0.2.0")?.normalizedString, "0.2.0")
        XCTAssertEqual(SemanticVersion("0.2")?.normalizedString, "0.2.0")
        XCTAssertEqual(SemanticVersion("1.2.3+build.45")?.normalizedString, "1.2.3")
        XCTAssertNil(SemanticVersion("not-a-version"))
        XCTAssertNil(SemanticVersion("v1"))
        XCTAssertNil(SemanticVersion("1.2.3-"))

        XCTAssertTrue(SemanticVersion("0.1.0")! < SemanticVersion("v0.2.0")!)
        XCTAssertTrue(SemanticVersion("0.2.0-rc.1")! < SemanticVersion("0.2.0")!)
        XCTAssertTrue(SemanticVersion("0.2.0-beta.2")! < SemanticVersion("0.2.0-beta.10")!)
        XCTAssertFalse(SemanticVersion("0.2.0")! < SemanticVersion("0.2.0+abc")!)
    }

    func testParseLatestReleaseSelectsPreferredMacAssetAndDetectsUpdate() {
        let json = """
        {
          "tag_name": "v0.2.0",
          "name": "抛猫 v0.2.0",
          "body": "修复若干问题并优化体验",
          "draft": false,
          "prerelease": false,
          "html_url": "https://github.com/ChaoCcWang/DropCat/releases/tag/v0.2.0",
          "published_at": "2026-12-03T10:00:00Z",
          "assets": [
            {
              "name": "DropCat-0.2.0-windows-x64-setup.exe",
              "browser_download_url": "https://github.com/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-windows-x64-setup.exe"
            },
            {
              "name": "DropCat-0.2.0-macOS-universal.zip",
              "browser_download_url": "https://github.com/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-macOS-universal.zip"
            },
            {
              "name": "DropCat-0.2.0-macOS-universal.dmg",
              "browser_download_url": "https://github.com/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-macOS-universal.dmg"
            }
          ]
        }
        """.data(using: .utf8)!

        let state = GitHubReleaseParser.parseLatestRelease(
            data: json,
            currentVersion: "0.1.0",
            currentArch: "arm64"
        )
        guard case .updateAvailable(let current, let release) = state else {
            return XCTFail("期望检测到新版本，实际：\(state)")
        }
        XCTAssertEqual(current, "0.1.0")
        XCTAssertEqual(release.version, "0.2.0")
        XCTAssertEqual(release.title, "抛猫 v0.2.0")
        XCTAssertEqual(
            release.downloadURL?.absoluteString,
            "https://github.com/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-macOS-universal.dmg"
        )
    }

    func testParseLatestReleaseUpToDateAndRejectsUntrustedURL() {
        let upToDateJson = """
        {
          "tag_name": "v0.1.0",
          "draft": false,
          "prerelease": false,
          "html_url": "https://github.com/ChaoCcWang/DropCat/releases/tag/v0.1.0",
          "assets": []
        }
        """.data(using: .utf8)!
        XCTAssertEqual(
            GitHubReleaseParser.parseLatestRelease(data: upToDateJson, currentVersion: "0.1.0"),
            .upToDate(currentVersion: "0.1.0")
        )

        let draftJson = """
        {
          "tag_name": "v0.3.0",
          "draft": true,
          "prerelease": false,
          "html_url": "https://github.com/ChaoCcWang/DropCat/releases/tag/v0.3.0",
          "assets": []
        }
        """.data(using: .utf8)!
        XCTAssertEqual(
            GitHubReleaseParser.parseLatestRelease(data: draftJson, currentVersion: "0.1.0"),
            .noPublishedRelease(currentVersion: "0.1.0")
        )

        let untrustedJson = """
        {
          "tag_name": "v0.9.0",
          "draft": false,
          "prerelease": false,
          "html_url": "https://evil.example.com/releases/v0.9.0",
          "assets": []
        }
        """.data(using: .utf8)!
        if case .failed = GitHubReleaseParser.parseLatestRelease(data: untrustedJson, currentVersion: "0.1.0") {
            // expected
        } else {
            XCTFail("期望拒绝非 GitHub 仓库域名的发布链接")
        }
    }

    func testParseRedirectedReleaseExtractsTagAndMacAssetWithoutAPIRateLimit() {
        let finalURL = URL(string: "https://github.com/ChaoCcWang/DropCat/releases/tag/v0.1.1")!
        let html = """
        <li><a href="/ChaoCcWang/DropCat/releases/download/v0.1.1/DropCat-0.1.1-macOS-universal.zip">zip</a></li>
        <li><a href="/ChaoCcWang/DropCat/releases/download/v0.1.1/DropCat-0.1.1-macOS-universal.dmg">dmg</a></li>
        <li><a href="/ChaoCcWang/DropCat/releases/download/v0.1.1/SHA256SUMS.txt">sums</a></li>
        """

        let state = GitHubReleaseParser.parseRedirectedRelease(
            finalURL: finalURL,
            currentVersion: "0.1.0",
            expandedAssetsHTML: html,
            currentArch: "arm64"
        )
        guard case .updateAvailable(let current, let release) = state else {
            return XCTFail("期望通过网页重定向检测到 v0.1.1 更新，实际：\(state)")
        }
        XCTAssertEqual(current, "0.1.0")
        XCTAssertEqual(release.version, "0.1.1")
        XCTAssertEqual(
            release.downloadURL?.absoluteString,
            "https://github.com/ChaoCcWang/DropCat/releases/download/v0.1.1/DropCat-0.1.1-macOS-universal.dmg"
        )

        XCTAssertEqual(
            GitHubReleaseParser.parseRedirectedRelease(finalURL: finalURL, currentVersion: "0.1.1"),
            .upToDate(currentVersion: "0.1.1")
        )
    }
}
