import AppKit
import CryptoKit
import Foundation

struct SemanticVersion: Equatable, Comparable, Sendable {
    let major: Int
    let minor: Int
    let patch: Int
    let prerelease: [String]

    init?(_ raw: String) {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("v") || trimmed.hasPrefix("V") {
            trimmed.removeFirst()
        }
        guard !trimmed.isEmpty else { return nil }

        // 忽略 +build 元数据
        let withoutBuild = trimmed.split(separator: "+", maxSplits: 1, omittingEmptySubsequences: false)[0]
        let mainAndPre = withoutBuild.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        let coreParts = mainAndPre[0].split(separator: ".", omittingEmptySubsequences: false)
        guard coreParts.count >= 2, coreParts.count <= 3 else { return nil }

        guard let major = Int(coreParts[0]), major >= 0,
              let minor = Int(coreParts[1]), minor >= 0 else {
            return nil
        }
        let patch: Int
        if coreParts.count == 3 {
            guard let parsedPatch = Int(coreParts[2]), parsedPatch >= 0 else { return nil }
            patch = parsedPatch
        } else {
            patch = 0
        }

        let prerelease: [String]
        if mainAndPre.count == 2 {
            let preStr = String(mainAndPre[1])
            guard !preStr.isEmpty else { return nil }
            let ids = preStr.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
            guard !ids.contains(where: \.isEmpty) else { return nil }
            prerelease = ids
        } else {
            prerelease = []
        }

        self.major = major
        self.minor = minor
        self.patch = patch
        self.prerelease = prerelease
    }

    var normalizedString: String {
        let core = "\(major).\(minor).\(patch)"
        return prerelease.isEmpty ? core : "\(core)-\(prerelease.joined(separator: "."))"
    }

    static func < (lhs: SemanticVersion, rhs: SemanticVersion) -> Bool {
        if lhs.major != rhs.major { return lhs.major < rhs.major }
        if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
        if lhs.patch != rhs.patch { return lhs.patch < rhs.patch }

        // 正式版高于同主次补丁号的预发布版
        if lhs.prerelease.isEmpty && rhs.prerelease.isEmpty { return false }
        if lhs.prerelease.isEmpty { return false }
        if rhs.prerelease.isEmpty { return true }

        let count = min(lhs.prerelease.count, rhs.prerelease.count)
        for index in 0..<count {
            let lPart = lhs.prerelease[index]
            let rPart = rhs.prerelease[index]
            if lPart == rPart { continue }
            if let lNum = Int(lPart), let rNum = Int(rPart) {
                return lNum < rNum
            }
            if Int(lPart) != nil { return true }
            if Int(rPart) != nil { return false }
            return lPart < rPart
        }
        return lhs.prerelease.count < rhs.prerelease.count
    }
}

struct AppReleaseInfo: Equatable, Sendable {
    let tagName: String
    let version: String
    let title: String
    let notes: String
    let releasePageURL: URL
    /// 浏览器手动下载用的首选链接（优先 .dmg，其次 .zip / .pkg）。
    let downloadURL: URL?
    /// 应用内自动更新使用的 .pkg 安装包。
    let pkgDownloadURL: URL?
    let pkgFileName: String?
    /// 来自 latest.json 的安装包 SHA-256；网页解析路径下为空，安装前会回退读取 SHA256SUMS.txt。
    let pkgSHA256: String?
    let publishedAt: String?

    var preferredActionURL: URL {
        downloadURL ?? pkgDownloadURL ?? releasePageURL
    }

    var canAutoInstall: Bool {
        pkgDownloadURL != nil
    }
}

enum UpdateCheckState: Equatable, Sendable {
    case idle
    case checking
    case upToDate(currentVersion: String)
    case updateAvailable(currentVersion: String, release: AppReleaseInfo)
    case noPublishedRelease(currentVersion: String)
    case failed(String)
}

/// 应用内自动更新（下载 .pkg → 校验 → 提权安装 → 自动重启）的执行状态。
enum UpdateInstallState: Equatable, Sendable {
    case idle
    case downloading(receivedBytes: Int64, totalBytes: Int64)
    case verifying
    case installing
    case relaunching
    case failed(String)

    var isBusy: Bool {
        switch self {
        case .downloading, .verifying, .installing, .relaunching:
            return true
        case .idle, .failed:
            return false
        }
    }

    var canCancel: Bool {
        if case .downloading = self { return true }
        return false
    }

    var isFailed: Bool {
        if case .failed = self { return true }
        return false
    }

    var progressFraction: Double {
        guard case .downloading(let received, let total) = self, total > 0 else { return 0 }
        return min(1.0, max(0.0, Double(received) / Double(total)))
    }
}

enum UpdateInstallError: LocalizedError {
    case message(String)

    var errorDescription: String? {
        switch self {
        case .message(let text):
            return text
        }
    }
}

enum GitHubReleaseConfig {
    static let owner = "ChaoCcWang"
    static let repo = "DropCat"
    static let latestManifestURL = URL(string: "https://github.com/\(owner)/\(repo)/releases/latest/download/latest.json")!
    static let latestReleasePageURL = URL(string: "https://github.com/\(owner)/\(repo)/releases/latest")!
    static let releasesPageURL = URL(string: "https://github.com/\(owner)/\(repo)/releases")!

    static func expandedAssetsURL(for tag: String) -> URL? {
        guard let encoded = tag.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) else {
            return nil
        }
        return URL(string: "https://github.com/\(owner)/\(repo)/releases/expanded_assets/\(encoded)")
    }
}

struct MacAssetSelection {
    let pkg: (name: String, url: URL)?
    let dmg: (name: String, url: URL)?
    let zip: (name: String, url: URL)?
}

enum GitHubReleaseParser {
    private struct ReleasePayload: Decodable {
        struct Asset: Decodable {
            let name: String
            let browserDownloadURL: String
            let sha256: String?

            enum CodingKeys: String, CodingKey {
                case name
                case browserDownloadURL = "browser_download_url"
                case sha256
            }
        }

        let tagName: String
        let name: String?
        let body: String?
        let draft: Bool?
        let prerelease: Bool?
        let htmlURL: String
        let publishedAt: String?
        let assets: [Asset]?

        enum CodingKeys: String, CodingKey {
            case tagName = "tag_name"
            case name
            case body
            case draft
            case prerelease
            case htmlURL = "html_url"
            case publishedAt = "published_at"
            case assets
        }
    }

    static func isAllowedGitHubURL(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https",
              let host = url.host?.lowercased() else {
            return false
        }
        if host == "github.com" {
            let expectedPrefix = "/\(GitHubReleaseConfig.owner.lowercased())/\(GitHubReleaseConfig.repo.lowercased())/"
            return url.path.lowercased().hasPrefix(expectedPrefix)
        }
        return host == "githubusercontent.com" || host.hasSuffix(".githubusercontent.com")
    }

    /// 按扩展名与架构打分挑选 macOS 安装包，明确排除 Windows / Linux 资产。
    static func selectMacAssets(
        from assets: [(name: String, url: URL)],
        currentArch: String
    ) -> MacAssetSelection {
        func score(for asset: (name: String, url: URL)) -> (kind: String, points: Int)? {
            let lower = asset.name.lowercased()
            guard !lower.contains("windows"), !lower.contains("win64"), !lower.contains("win32"), !lower.contains("linux") else {
                return nil
            }
            let kind: String
            let base: Int
            if lower.hasSuffix(".pkg") {
                kind = "pkg"
                base = 30
            } else if lower.hasSuffix(".dmg") {
                kind = "dmg"
                base = 20
            } else if lower.hasSuffix(".zip") {
                kind = "zip"
                base = 10
            } else {
                return nil
            }
            var points = base
            if lower.contains("macos") || lower.contains("darwin") || lower.contains("osx") {
                points += 10
            }
            if lower.contains("universal") {
                points += 8
            } else if lower.contains(currentArch.lowercased()) {
                points += 6
            } else if (currentArch == "arm64" && (lower.contains("x86_64") || lower.contains("x64") || lower.contains("intel")))
                || (currentArch == "x86_64" && (lower.contains("arm64") || lower.contains("aarch64"))) {
                points -= 12
            }
            return (kind, points)
        }

        var best: [String: (points: Int, asset: (name: String, url: URL))] = [:]
        for asset in assets {
            guard let scored = score(for: asset) else { continue }
            if let existing = best[scored.kind], existing.points >= scored.points {
                continue
            }
            best[scored.kind] = (scored.points, asset)
        }
        return MacAssetSelection(
            pkg: best["pkg"]?.asset,
            dmg: best["dmg"]?.asset,
            zip: best["zip"]?.asset
        )
    }

    static func parseLatestRelease(
        data: Data,
        currentVersion: String,
        currentArch: String = currentArchitectureName()
    ) -> UpdateCheckState {
        let payload: ReleasePayload
        do {
            payload = try JSONDecoder().decode(ReleasePayload.self, from: data)
        } catch {
            return .failed("无法解析 GitHub Release 响应数据")
        }

        if payload.draft == true || payload.prerelease == true {
            return .noPublishedRelease(currentVersion: currentVersion)
        }

        guard let latestSemver = SemanticVersion(payload.tagName) else {
            return .failed("远端版本号格式不受支持（\(payload.tagName)）")
        }
        guard let currentSemver = SemanticVersion(currentVersion) else {
            return .failed("本机版本号格式无效（\(currentVersion)）")
        }

        guard let htmlURL = URL(string: payload.htmlURL), isAllowedGitHubURL(htmlURL) else {
            return .failed("远端发布链接校验未通过")
        }

        if latestSemver <= currentSemver {
            return .upToDate(currentVersion: currentSemver.normalizedString)
        }

        let rawAssets = payload.assets ?? []
        let validAssets: [(name: String, url: URL)] = rawAssets.compactMap { asset in
            guard let url = URL(string: asset.browserDownloadURL), isAllowedGitHubURL(url) else {
                return nil
            }
            return (asset.name, url)
        }
        let selection = selectMacAssets(from: validAssets, currentArch: currentArch)

        // latest.json 中直接携带每个资产的 SHA-256；GitHub API 返回的 JSON 没有该字段。
        let pkgSHA256: String? = {
            guard let pkgName = selection.pkg?.name else { return nil }
            return rawAssets.first(where: { $0.name == pkgName })?.sha256?.lowercased()
        }()

        let title = payload.name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let release = AppReleaseInfo(
            tagName: payload.tagName,
            version: latestSemver.normalizedString,
            title: (title?.isEmpty == false ? title! : payload.tagName),
            notes: (payload.body ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            releasePageURL: htmlURL,
            downloadURL: selection.dmg?.url ?? selection.zip?.url ?? selection.pkg?.url,
            pkgDownloadURL: selection.pkg?.url,
            pkgFileName: selection.pkg?.name,
            pkgSHA256: pkgSHA256,
            publishedAt: payload.publishedAt
        )
        return .updateAvailable(currentVersion: currentSemver.normalizedString, release: release)
    }

    static func currentArchitectureName() -> String {
        #if arch(arm64)
        return "arm64"
        #elseif arch(x86_64)
        return "x86_64"
        #else
        return "universal"
        #endif
    }

    /// 从 `github.com/<owner>/<repo>/releases/latest` 重定向后的最终 URL 中提取 tag（免 API 限流）。
    static func extractTag(fromRedirectedReleaseURL url: URL) -> String? {
        guard isAllowedGitHubURL(url), url.host?.lowercased() == "github.com" else {
            return nil
        }
        let expectedPrefix = "/\(GitHubReleaseConfig.owner.lowercased())/\(GitHubReleaseConfig.repo.lowercased())/releases/tag/"
        let path = url.path
        guard path.lowercased().hasPrefix(expectedPrefix) else {
            return nil
        }
        let tag = String(path.dropFirst(expectedPrefix.count))
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return tag.isEmpty ? nil : tag
    }

    /// 从 `releases/expanded_assets/<tag>` HTML 片段中提取本仓库合法的资产下载链接。
    static func extractAssets(fromExpandedAssetsHTML html: String) -> [(name: String, url: URL)] {
        let escapedOwner = NSRegularExpression.escapedPattern(for: GitHubReleaseConfig.owner)
        let escapedRepo = NSRegularExpression.escapedPattern(for: GitHubReleaseConfig.repo)
        let pattern = "/\(escapedOwner)/\(escapedRepo)/releases/download/[^\"'<>\\s]+"
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
            return []
        }
        let nsRange = NSRange(html.startIndex..<html.endIndex, in: html)
        var seen = Set<String>()
        var results: [(name: String, url: URL)] = []
        for match in regex.matches(in: html, options: [], range: nsRange) {
            guard let range = Range(match.range, in: html) else { continue }
            let rawPath = String(html[range])
            guard seen.insert(rawPath).inserted,
                  let fullURL = URL(string: "https://github.com\(rawPath)"),
                  isAllowedGitHubURL(fullURL) else {
                continue
            }
            let fileName = fullURL.lastPathComponent
            if !fileName.isEmpty {
                results.append((name: fileName, url: fullURL))
            }
        }
        return results
    }

    static func parseRedirectedRelease(
        finalURL: URL,
        currentVersion: String,
        expandedAssetsHTML: String? = nil,
        currentArch: String = currentArchitectureName()
    ) -> UpdateCheckState {
        guard let currentSemver = SemanticVersion(currentVersion) else {
            return .failed("本机版本号格式无效（\(currentVersion)）")
        }
        guard let tag = extractTag(fromRedirectedReleaseURL: finalURL) else {
            if isAllowedGitHubURL(finalURL),
               finalURL.path.lowercased().hasSuffix("/releases") {
                return .noPublishedRelease(currentVersion: currentSemver.normalizedString)
            }
            return .failed("无法从 GitHub 发布页解析最新版本号")
        }
        guard let latestSemver = SemanticVersion(tag) else {
            return .failed("远端版本号格式不受支持（\(tag)）")
        }
        if latestSemver <= currentSemver {
            return .upToDate(currentVersion: currentSemver.normalizedString)
        }
        let assets = expandedAssetsHTML.map(extractAssets(fromExpandedAssetsHTML:)) ?? []
        let selection = selectMacAssets(from: assets, currentArch: currentArch)
        let release = AppReleaseInfo(
            tagName: tag,
            version: latestSemver.normalizedString,
            title: "抛猫 \(tag)",
            notes: "",
            releasePageURL: finalURL,
            downloadURL: selection.dmg?.url ?? selection.zip?.url ?? selection.pkg?.url,
            pkgDownloadURL: selection.pkg?.url,
            pkgFileName: selection.pkg?.name,
            pkgSHA256: nil,
            publishedAt: nil
        )
        return .updateAvailable(currentVersion: currentSemver.normalizedString, release: release)
    }
}

/// 更新安装包的安全校验与命令构造（纯函数，便于单元测试）。
enum UpdateSecurity {
    /// 只允许 HTTPS 且属于本仓库 GitHub Release 的下载域名（含 release-assets/objects 等 CDN）。
    static func isAllowedDownloadURL(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https",
              let host = url.host?.lowercased() else {
            return false
        }
        if host == "github.com" {
            return url.path.lowercased().hasPrefix("/chaoccwang/dropcat/releases/download/")
        }
        return host == "githubusercontent.com"
            || host.hasSuffix(".githubusercontent.com")
            || host == "github-releases.githubusercontent.com"
    }

    /// 安装包文件名白名单：禁止路径分隔符、`..`、控制字符与非常规字符。
    static func isSafePackageFileName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 200, !name.contains(".."), !name.contains("/"), !name.contains("\\") else {
            return false
        }
        guard name.lowercased().hasSuffix(".pkg") else { return false }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-"))
        return name.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    /// 在独立临时目录中创建下载目标文件，避免任何路径注入。
    static func makeDownloadDestination(fileName: String) throws -> (directory: URL, file: URL) {
        guard isSafePackageFileName(fileName) else {
            throw UpdateInstallError.message("安装包文件名不合法，已拒绝执行")
        }
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("DropCatUpdate-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return (directory, directory.appendingPathComponent(fileName))
    }

    static func sha256Hex(ofFile path: String) throws -> String {
        let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 1 << 20) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// 解析 `shasum -a 256` 输出（`<hash>  <filename>`），返回小写文件名 → 小写哈希。
    static func parseChecksums(_ text: String) -> [String: String] {
        var result: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }
            let parts = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 2 else { continue }
            let hash = String(parts[0]).lowercased()
            guard hash.count == 64, hash.allSatisfy({ $0.isHexDigit }) else { continue }
            let name = String(parts[1]).trimmingCharacters(in: CharacterSet(charactersIn: "*"))
            result[name.lowercased()] = hash
        }
        return result
    }

    /// POSIX shell 单引号转义。
    static func shellSingleQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// AppleScript 字符串字面量转义（含两端双引号）。
    static func appleScriptStringLiteral(_ value: String) -> String {
        let escaped = value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    /// 构造“请求管理员授权后执行 installer -pkg … -target /”的 AppleScript。
    static func privilegedInstallAppleScript(pkgPath: String) -> String {
        let shellCommand = "/usr/sbin/installer -pkg \(shellSingleQuote(pkgPath)) -target /"
        return "do shell script \(appleScriptStringLiteral(shellCommand)) with administrator privileges"
    }

    /// 校验安装包签名：允许本机同 Team 的 Developer ID Installer 签名或未签名（由 SHA-256 强校验兜底），
    /// 拒绝任何第三方签名，防止被替换为其他开发者签名的包。
    static func verifyPackageSignature(at path: String) throws {
        guard let result = try? runProcessSync("/usr/sbin/pkgutil", ["--check-signature", path]) else {
            throw UpdateInstallError.message("无法校验安装包签名")
        }
        let output = result.combined
        if output.contains("Status: unsigned") {
            return
        }
        guard output.contains("Status: signed by a developer certificate issued by Apple") else {
            throw UpdateInstallError.message("安装包签名无效或已被篡改，已终止安装")
        }
        if let ownTeam = installedTeamIdentifier(), !output.contains("(\(ownTeam))") {
            throw UpdateInstallError.message("安装包签名与本应用开发者身份不一致，已终止安装")
        }
    }

    /// 读取当前运行应用的 Team Identifier（Ad-hoc 签名时返回 nil）。
    static func installedTeamIdentifier() -> String? {
        guard let result = try? runProcessSync("/usr/bin/codesign", ["-dvvv", Bundle.main.bundleURL.path]) else {
            return nil
        }
        guard let regex = try? NSRegularExpression(pattern: #"TeamIdentifier=([A-Z0-9]+)"#) else {
            return nil
        }
        let text = result.combined
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        guard let match = regex.firstMatch(in: text, options: [], range: range),
              match.numberOfRanges > 1,
              let teamRange = Range(match.range(at: 1), in: text) else {
            return nil
        }
        let team = String(text[teamRange])
        return team == "not set" ? nil : team
    }

    struct ProcessOutcome {
        let status: Int32
        let stdout: String
        let stderr: String

        var combined: String {
            stderr.isEmpty ? stdout : "\(stdout)\n\(stderr)"
        }
    }

    /// 同步执行命令并合并输出，仅用于短小的校验命令（codesign/pkgutil）。
    static func runProcessSync(_ executable: String, _ arguments: [String]) throws -> ProcessOutcome {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()

        // 防止输出管道填满阻塞子进程
        var data = Data()
        let handle = pipe.fileHandleForReading
        let deadline = Date().addingTimeInterval(20)
        while process.isRunning || Date() < deadline {
            let chunk = handle.availableData
            if chunk.isEmpty {
                if !process.isRunning { break }
                Thread.sleep(forTimeInterval: 0.02)
                if Date() >= deadline {
                    process.terminate()
                    break
                }
                continue
            }
            data.append(chunk)
        }
        process.waitUntilExit()
        let text = String(data: data, encoding: .utf8) ?? ""
        return ProcessOutcome(status: process.terminationStatus, stdout: text, stderr: "")
    }
}

/// 带进度回调与重定向白名单校验的安装包下载器。
final class PackageDownloader: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    private let destination: URL
    private let onProgress: @Sendable (Int64, Int64) -> Void
    private let lock = NSLock()
    private var continuation: CheckedContinuation<URL, Error>?
    private var hasFinished = false
    private var session: URLSession?
    private var downloadTask: URLSessionDownloadTask?

    init(destination: URL, onProgress: @escaping @Sendable (Int64, Int64) -> Void) {
        self.destination = destination
        self.onProgress = onProgress
        super.init()
    }

    func download(_ request: URLRequest) async throws -> URL {
        try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            self.continuation = continuation
            lock.unlock()

            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 60
            config.timeoutIntervalForResource = 900
            config.requestCachePolicy = .reloadIgnoringLocalCacheData
            let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
            self.session = session
            let task = session.downloadTask(with: request)
            self.downloadTask = task
            task.resume()
        }
    }

    func cancel() {
        downloadTask?.cancel()
    }

    private func finish(_ result: Result<URL, Error>) {
        lock.lock()
        guard !hasFinished else {
            lock.unlock()
            return
        }
        hasFinished = true
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        session?.finishTasksAndInvalidate()
        continuation?.resume(with: result)
    }

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didWriteData bytesWritten: Int64,
        totalBytesWritten: Int64,
        totalBytesExpectedToWrite: Int64
    ) {
        onProgress(totalBytesWritten, totalBytesExpectedToWrite)
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {
        do {
            if let http = downloadTask.response as? HTTPURLResponse, http.statusCode != 200 {
                throw UpdateInstallError.message("下载安装包失败（HTTP \(http.statusCode)）")
            }
            let fileManager = FileManager.default
            if fileManager.fileExists(atPath: destination.path) {
                try fileManager.removeItem(at: destination)
            }
            try fileManager.moveItem(at: location, to: destination)
            finish(.success(destination))
        } catch {
            finish(.failure(error))
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        guard let error else { return }
        if (error as? URLError)?.code == .cancelled {
            finish(.failure(CancellationError()))
        } else {
            finish(.failure(UpdateInstallError.message("下载安装包失败：\(error.localizedDescription)")))
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        // GitHub Release 资产会 302 到 release-assets.githubusercontent.com 等 CDN；
        // 只允许 HTTPS 且属于 GitHub 域名，绝不跟随到任意第三方地址。
        if let url = request.url, UpdateSecurity.isAllowedDownloadURL(url) {
            completionHandler(request)
        } else {
            completionHandler(nil)
            task.cancel()
        }
    }
}

@MainActor
final class AppUpdater: ObservableObject {
    @Published private(set) var state: UpdateCheckState = .idle
    @Published private(set) var installState: UpdateInstallState = .idle
    @Published private(set) var dismissedVersion: String?
    @Published private(set) var openSettingsSignal: UInt64 = 0

    let currentVersion: String
    private let userDefaults: UserDefaults
    private let autoCheckInterval: TimeInterval
    private var activeTask: Task<Void, Never>?
    private var installTask: Task<Void, Never>?
    private var downloader: PackageDownloader?

    private static let lastAutoCheckKey = "com.dropcat.updater.lastAutoCheckAt"
    private static let dismissedVersionKey = "com.dropcat.updater.dismissedVersion"

    init(
        currentVersion: String = AppUpdater.bundleShortVersion(),
        userDefaults: UserDefaults = .standard,
        autoCheckInterval: TimeInterval = 12 * 3600
    ) {
        self.currentVersion = currentVersion
        self.userDefaults = userDefaults
        self.autoCheckInterval = autoCheckInterval
        self.dismissedVersion = userDefaults.string(forKey: Self.dismissedVersionKey)
    }

    nonisolated static func bundleShortVersion() -> String {
        let raw = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String
        let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? "0.1.10" : trimmed
    }

    var availableRelease: AppReleaseInfo? {
        if case .updateAvailable(_, let release) = state {
            return release
        }
        return nil
    }

    var visibleBannerRelease: AppReleaseInfo? {
        guard let release = availableRelease else { return nil }
        return dismissedVersion == release.version ? nil : release
    }

    func dismissBanner(for version: String) {
        dismissedVersion = version
        userDefaults.set(version, forKey: Self.dismissedVersionKey)
    }

    func checkOnLaunchIfNeeded() {
        guard ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else {
            return
        }
        let now = Date().timeIntervalSince1970
        let lastChecked = userDefaults.double(forKey: Self.lastAutoCheckKey)
        guard lastChecked <= 0 || (now - lastChecked) >= autoCheckInterval else {
            return
        }
        userDefaults.set(now, forKey: Self.lastAutoCheckKey)
        activeTask?.cancel()
        activeTask = Task { [weak self] in
            // 启动后稍作延迟，避免与局域网初始化竞争。
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            guard let self, !Task.isCancelled else { return }
            await self.performCheck(manual: false)
        }
    }

    func checkForUpdatesManually() {
        activeTask?.cancel()
        activeTask = Task { [weak self] in
            guard let self else { return }
            await self.performCheck(manual: true)
        }
    }

    func requestCheckFromMenuBar() {
        openSettingsSignal &+= 1
        checkForUpdatesManually()
    }

    func openReleasePage(_ url: URL? = nil) {
        let target = url ?? availableRelease?.releasePageURL ?? GitHubReleaseConfig.releasesPageURL
        guard GitHubReleaseParser.isAllowedGitHubURL(target) else { return }
        NSWorkspace.shared.open(target)
    }

    func openDownload(_ release: AppReleaseInfo) {
        let target = release.preferredActionURL
        guard GitHubReleaseParser.isAllowedGitHubURL(target) else { return }
        NSWorkspace.shared.open(target)
    }

    // MARK: - 应用内自动更新

    /// 下载 .pkg → 校验 SHA-256 与签名 → 申请管理员授权安装 → 自动重启。
    func startInstallation(_ release: AppReleaseInfo? = nil) {
        guard installTask == nil else { return }
        guard let target = release ?? availableRelease else { return }
        installTask = Task { [weak self] in
            guard let self else { return }
            await self.performInstallation(target)
            self.installTask = nil
        }
    }

    func cancelInstallation() {
        downloader?.cancel()
        installTask?.cancel()
    }

    func dismissInstallError() {
        if case .failed = installState {
            installState = .idle
        }
    }

    private func performInstallation(_ release: AppReleaseInfo) async {
        guard let pkgURL = release.pkgDownloadURL,
              UpdateSecurity.isAllowedDownloadURL(pkgURL) else {
            installState = .failed("该版本未提供可自动安装的 .pkg 安装包，请使用“查看发布页”手动下载安装。")
            return
        }
        let pkgName = release.pkgFileName ?? pkgURL.lastPathComponent
        guard UpdateSecurity.isSafePackageFileName(pkgName) else {
            installState = .failed("安装包文件名不合法，已拒绝自动安装。")
            return
        }

        var tempDirectory: URL?
        do {
            let destination = try UpdateSecurity.makeDownloadDestination(fileName: pkgName)
            tempDirectory = destination.directory
            defer {
                if let tempDirectory {
                    try? FileManager.default.removeItem(at: tempDirectory)
                }
            }

            installState = .downloading(receivedBytes: 0, totalBytes: 0)
            try await downloadPackage(from: pkgURL, to: destination.file)

            installState = .verifying
            let expectedHash = try await resolveExpectedSHA256(for: release, pkgURL: pkgURL, pkgName: pkgName)
            let actualHash = try UpdateSecurity.sha256Hex(ofFile: destination.file.path)
            guard actualHash.lowercased() == expectedHash.lowercased() else {
                throw UpdateInstallError.message("安装包 SHA-256 校验失败，文件可能不完整或已被篡改，已终止安装")
            }
            try UpdateSecurity.verifyPackageSignature(at: destination.file.path)

            installState = .installing
            try await runPrivilegedInstaller(pkgPath: destination.file.path)

            installState = .relaunching
            scheduleRelaunchAndTerminate()
        } catch is CancellationError {
            installState = .idle
        } catch {
            installState = .failed(error.localizedDescription)
        }
    }

    private func downloadPackage(from url: URL, to destination: URL) async throws {
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 60
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("DropCat/\(currentVersion)", forHTTPHeaderField: "User-Agent")

        let downloader = PackageDownloader(destination: destination) { [weak self] received, total in
            Task { @MainActor in
                guard let self, case .downloading = self.installState else { return }
                self.installState = .downloading(receivedBytes: received, totalBytes: total)
            }
        }
        self.downloader = downloader
        defer { self.downloader = nil }
        _ = try await downloader.download(request)
    }

    private func resolveExpectedSHA256(
        for release: AppReleaseInfo,
        pkgURL: URL,
        pkgName: String
    ) async throws -> String {
        if let hash = release.pkgSHA256, hash.count == 64 {
            return hash
        }
        // 兼容早期未携带 sha256 字段的 Release：读取同目录 SHA256SUMS.txt。
        let sumsURL = pkgURL.deletingLastPathComponent().appendingPathComponent("SHA256SUMS.txt")
        guard UpdateSecurity.isAllowedDownloadURL(sumsURL) else {
            throw UpdateInstallError.message("缺少可验证的安装包校验信息，已终止自动安装")
        }
        var request = URLRequest(url: sumsURL)
        request.timeoutInterval = 20
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("DropCat/\(currentVersion)", forHTTPHeaderField: "User-Agent")
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let text = String(data: data, encoding: .utf8),
              let hash = UpdateSecurity.parseChecksums(text)[pkgName.lowercased()] else {
            throw UpdateInstallError.message("无法获取安装包 SHA-256 校验值，已终止自动安装")
        }
        return hash
    }

    private func runPrivilegedInstaller(pkgPath: String) async throws {
        let script = UpdateSecurity.privilegedInstallAppleScript(pkgPath: pkgPath)
        let outcome = try await Self.runProcessAsync("/usr/bin/osascript", ["-e", script])
        guard outcome.status == 0 else {
            let detail = outcome.combined.trimmingCharacters(in: .whitespacesAndNewlines)
            if detail.contains("-128") || detail.lowercased().contains("cancel") || detail.contains("已取消") {
                throw UpdateInstallError.message("已取消管理员授权，本次更新未安装。")
            }
            throw UpdateInstallError.message(detail.isEmpty ? "安装程序执行失败（退出码 \(outcome.status)）" : "安装失败：\(detail)")
        }
    }

    private func scheduleRelaunchAndTerminate() {
        let target = Self.preferredLaunchAppURL()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [
            "-c",
            "sleep 1.2; /usr/bin/open \(UpdateSecurity.shellSingleQuote(target.path))"
        ]
        try? process.run()

        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 800_000_000)
            NSApp.terminate(nil)
        }
    }

    /// 安装完成后优先重启 /Applications 下的新版本；若不存在则回退到当前 Bundle。
    nonisolated static func preferredLaunchAppURL() -> URL {
        let installed = URL(fileURLWithPath: "/Applications/DropCat.app")
        if FileManager.default.fileExists(atPath: installed.path) {
            return installed
        }
        return Bundle.main.bundleURL
    }

    nonisolated static func runProcessAsync(
        _ executable: String,
        _ arguments: [String]
    ) async throws -> UpdateSecurity.ProcessOutcome {
        try await withCheckedThrowingContinuation { continuation in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = arguments
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = pipe
            process.terminationHandler = { finished in
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                let text = String(data: data, encoding: .utf8) ?? ""
                continuation.resume(returning: UpdateSecurity.ProcessOutcome(
                    status: finished.terminationStatus,
                    stdout: text,
                    stderr: ""
                ))
            }
            do {
                try process.run()
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    // MARK: - 版本检查

    private func makeRequest(url: URL, accept: String? = nil) -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 10
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("DropCat/\(currentVersion)", forHTTPHeaderField: "User-Agent")
        if let accept {
            request.setValue(accept, forHTTPHeaderField: "Accept")
        }
        return request
    }

    private func performCheck(manual: Bool) async {
        if manual {
            state = .checking
        }

        // 1. 优先读取 Release 静态清单 latest.json（走 GitHub CDN，不受 api.github.com 60次/小时限流）
        if let manifestResult = await checkViaLatestManifest() {
            guard !Task.isCancelled else { return }
            applyResult(manifestResult, manual: manual)
            return
        }

        // 2. 兼容未附带 latest.json 的 Release：跟随 github.com/.../releases/latest 302 重定向（同样零 API 限流）
        let redirectResult = await checkViaWebRedirect()
        guard !Task.isCancelled else { return }
        applyResult(redirectResult, manual: manual)
    }

    private func applyResult(_ result: UpdateCheckState, manual: Bool) {
        if manual {
            state = result
        } else if case .updateAvailable = result {
            state = result
        }
    }

    private func checkViaLatestManifest() async -> UpdateCheckState? {
        let request = makeRequest(url: GitHubReleaseConfig.latestManifestURL, accept: "application/json")
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              let http = response as? HTTPURLResponse,
              http.statusCode == 200 else {
            return nil
        }
        let parsed = GitHubReleaseParser.parseLatestRelease(
            data: data,
            currentVersion: currentVersion
        )
        if case .failed = parsed {
            return nil
        }
        return parsed
    }

    private func checkViaWebRedirect() async -> UpdateCheckState {
        let request = makeRequest(url: GitHubReleaseConfig.latestReleasePageURL, accept: "text/html")
        do {
            let (_, response) = try await URLSession.shared.data(for: request)
            guard !Task.isCancelled else { return .idle }
            guard let http = response as? HTTPURLResponse, let finalURL = http.url else {
                return .failed("未收到有效的网络响应")
            }

            switch http.statusCode {
            case 200:
                var assetsHTML: String?
                if let tag = GitHubReleaseParser.extractTag(fromRedirectedReleaseURL: finalURL),
                   let currentSemver = SemanticVersion(currentVersion),
                   let latestSemver = SemanticVersion(tag),
                   latestSemver > currentSemver,
                   let assetsURL = GitHubReleaseConfig.expandedAssetsURL(for: tag) {
                    let assetsReq = makeRequest(url: assetsURL, accept: "text/html")
                    if let (assetsData, assetsResp) = try? await URLSession.shared.data(for: assetsReq),
                       let assetsHTTP = assetsResp as? HTTPURLResponse,
                       assetsHTTP.statusCode == 200 {
                        assetsHTML = String(data: assetsData, encoding: .utf8)
                    }
                }
                return GitHubReleaseParser.parseRedirectedRelease(
                    finalURL: finalURL,
                    currentVersion: currentVersion,
                    expandedAssetsHTML: assetsHTML
                )
            case 404:
                return .failed("未找到公开的 GitHub Release（若仓库为私有请先设为公开，或直接打开发布页）")
            case 429:
                return .failed("GitHub 请求过于频繁，请稍后再试或直接打开发布页")
            default:
                return .failed("检查更新失败（HTTP \(http.statusCode)）")
            }
        } catch is CancellationError {
            return .idle
        } catch {
            return .failed("无法连接 GitHub，请检查网络后重试")
        }
    }
}
