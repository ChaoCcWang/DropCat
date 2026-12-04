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

    func testParseLatestReleasePrefersPkgAndKeepsSHA256() {
        let json = """
        {
          "tag_name": "v0.1.3",
          "name": "抛猫 v0.1.3",
          "draft": false,
          "prerelease": false,
          "html_url": "https://github.com/ChaoCcWang/DropCat/releases/tag/v0.1.3",
          "assets": [
            {
              "name": "DropCat-0.1.3-windows-x64-setup.exe",
              "browser_download_url": "https://github.com/ChaoCcWang/DropCat/releases/download/v0.1.3/DropCat-0.1.3-windows-x64-setup.exe"
            },
            {
              "name": "DropCat-0.1.3-macOS-universal.dmg",
              "browser_download_url": "https://github.com/ChaoCcWang/DropCat/releases/download/v0.1.3/DropCat-0.1.3-macOS-universal.dmg",
              "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
            },
            {
              "name": "DropCat-0.1.3-macOS-universal.pkg",
              "browser_download_url": "https://github.com/ChaoCcWang/DropCat/releases/download/v0.1.3/DropCat-0.1.3-macOS-universal.pkg",
              "sha256": "2222222222222222222222222222222222222222222222222222222222222222"
            }
          ]
        }
        """.data(using: .utf8)!

        let state = GitHubReleaseParser.parseLatestRelease(data: json, currentVersion: "0.1.2", currentArch: "arm64")
        guard case .updateAvailable(_, let release) = state else {
            return XCTFail("期望检测到新版本，实际：\(state)")
        }
        XCTAssertTrue(release.canAutoInstall)
        XCTAssertEqual(release.pkgFileName, "DropCat-0.1.3-macOS-universal.pkg")
        XCTAssertEqual(
            release.pkgDownloadURL?.absoluteString,
            "https://github.com/ChaoCcWang/DropCat/releases/download/v0.1.3/DropCat-0.1.3-macOS-universal.pkg"
        )
        XCTAssertEqual(release.pkgSHA256, String(repeating: "2", count: 64))
        // 浏览器手动下载仍优先 dmg
        XCTAssertEqual(
            release.downloadURL?.lastPathComponent,
            "DropCat-0.1.3-macOS-universal.dmg"
        )
    }

    func testUpdateSecurityValidatesPackageNamesAndChecksums() throws {
        XCTAssertTrue(UpdateSecurity.isSafePackageFileName("DropCat-0.1.3-macOS-universal.pkg"))
        XCTAssertFalse(UpdateSecurity.isSafePackageFileName("../evil.pkg"))
        XCTAssertFalse(UpdateSecurity.isSafePackageFileName("evil.pkg/../x.pkg"))
        XCTAssertFalse(UpdateSecurity.isSafePackageFileName("evil.dmg"))
        XCTAssertFalse(UpdateSecurity.isSafePackageFileName("bad name.pkg"))
        XCTAssertFalse(UpdateSecurity.isSafePackageFileName("bad;rm -rf.pkg"))

        let sums = """
        2222222222222222222222222222222222222222222222222222222222222222  DropCat-0.1.3-macOS-universal.pkg
        aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa *DropCat-0.1.3-macOS-universal.dmg
        not-a-hash  ignored.pkg
        """
        let parsed = UpdateSecurity.parseChecksums(sums)
        XCTAssertEqual(parsed["dropcat-0.1.3-macos-universal.pkg"], String(repeating: "2", count: 64))
        XCTAssertEqual(parsed["dropcat-0.1.3-macos-universal.dmg"], String(repeating: "a", count: 64))
        XCTAssertNil(parsed["ignored.pkg"])

        let data = Data("hello dropcat".utf8)
        let fileURL = FileManager.default.temporaryDirectory.appendingPathComponent("dropcat-sha-\(UUID().uuidString).txt")
        try data.write(to: fileURL)
        defer { try? FileManager.default.removeItem(at: fileURL) }
        XCTAssertEqual(
            try UpdateSecurity.sha256Hex(ofFile: fileURL.path),
            "19a25937257d69d15b3aed4d840a318dc69dbdd4170d87611201002042a4425b"
        )
    }

    func testUpdateSecurityBuildsEscapedPrivilegedInstallerScript() {
        let path = "/tmp/DropCat Update/dropcat's.pkg"
        let script = UpdateSecurity.privilegedInstallAppleScript(pkgPath: path)
        XCTAssertTrue(script.hasPrefix("do shell script \""))
        XCTAssertTrue(script.hasSuffix("\" with administrator privileges"))
        // AppleScript 字符串中反斜杠被转义为两个；经 AppleScript 解析后 shell 收到一个反斜杠。
        XCTAssertTrue(script.contains("/usr/sbin/installer -pkg"))
        XCTAssertTrue(script.contains("-target /"))
        XCTAssertTrue(script.contains("'/tmp/DropCat Update/dropcat'\\\\''s.pkg'"))
        XCTAssertEqual(
            UpdateSecurity.shellSingleQuote(path),
            "'/tmp/DropCat Update/dropcat'\\''s.pkg'"
        )
    }

    func testUpdateSecurityRejectsForeignDownloadHosts() {
        XCTAssertTrue(UpdateSecurity.isAllowedDownloadURL(
            URL(string: "https://github.com/ChaoCcWang/DropCat/releases/download/v0.1.3/a.pkg")!
        ))
        XCTAssertTrue(UpdateSecurity.isAllowedDownloadURL(
            URL(string: "https://release-assets.githubusercontent.com/github-production-release-asset/x?a=b")!
        ))
        XCTAssertFalse(UpdateSecurity.isAllowedDownloadURL(
            URL(string: "https://evil.example.com/ChaoCcWang/DropCat/releases/download/v0.1.3/a.pkg")!
        ))
        XCTAssertFalse(UpdateSecurity.isAllowedDownloadURL(
            URL(string: "http://github.com/ChaoCcWang/DropCat/releases/download/v0.1.3/a.pkg")!
        ))
        XCTAssertFalse(UpdateSecurity.isAllowedDownloadURL(
            URL(string: "https://github.com/other/repo/releases/download/v0.1.3/a.pkg")!
        ))
    }
}
