import AppKit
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
    let downloadURL: URL?
    let publishedAt: String?

    var preferredActionURL: URL {
        downloadURL ?? releasePageURL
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

enum GitHubReleaseConfig {
    static let owner = "ChaoCcWang"
    static let repo = "DropCat"
    static let latestManifestURL = URL(string: "https://github.com/\(owner)/\(repo)/releases/latest/download/latest.json")!
    static let latestReleasePageURL = URL(string: "https://github.com/\(owner)/\(repo)/releases/latest")!
    static let latestReleaseAPIURL = URL(string: "https://api.github.com/repos/\(owner)/\(repo)/releases/latest")!
    static let releasesPageURL = URL(string: "https://github.com/\(owner)/\(repo)/releases")!

    static func expandedAssetsURL(for tag: String) -> URL? {
        guard let encoded = tag.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) else {
            return nil
        }
        return URL(string: "https://github.com/\(owner)/\(repo)/releases/expanded_assets/\(encoded)")
    }
}

enum GitHubReleaseParser {
    private struct ReleasePayload: Decodable {
        struct Asset: Decodable {
            let name: String
            let browserDownloadURL: String

            enum CodingKeys: String, CodingKey {
                case name
                case browserDownloadURL = "browser_download_url"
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
        return host == "objects.githubusercontent.com" || host.hasSuffix(".githubusercontent.com")
    }

    static func selectMacAssetURL(from assets: [(name: String, url: URL)], currentArch: String) -> URL? {
        let scored: [(score: Int, url: URL)] = assets.compactMap { asset in
            let lower = asset.name.lowercased()
            guard lower.hasSuffix(".dmg") || lower.hasSuffix(".zip") else { return nil }
            guard !lower.contains("windows"), !lower.contains("win64"), !lower.contains("linux") else { return nil }

            var score = lower.hasSuffix(".dmg") ? 20 : 10
            if lower.contains("macos") || lower.contains("darwin") || lower.contains("osx") {
                score += 10
            }
            if lower.contains("universal") {
                score += 8
            } else if lower.contains(currentArch.lowercased()) {
                score += 6
            } else if (currentArch == "arm64" && (lower.contains("x86_64") || lower.contains("x64") || lower.contains("intel")))
                || (currentArch == "x86_64" && (lower.contains("arm64") || lower.contains("aarch64"))) {
                score -= 12
            }
            return (score, asset.url)
        }
        return scored.max(by: { $0.score < $1.score })?.url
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

        let validAssets: [(name: String, url: URL)] = (payload.assets ?? []).compactMap { asset in
            guard let url = URL(string: asset.browserDownloadURL), isAllowedGitHubURL(url) else {
                return nil
            }
            return (asset.name, url)
        }

        let downloadURL = selectMacAssetURL(from: validAssets, currentArch: currentArch)
        let title = payload.name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let release = AppReleaseInfo(
            tagName: payload.tagName,
            version: latestSemver.normalizedString,
            title: (title?.isEmpty == false ? title! : payload.tagName),
            notes: (payload.body ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            releasePageURL: htmlURL,
            downloadURL: downloadURL,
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
        let downloadURL = selectMacAssetURL(from: assets, currentArch: currentArch)
        let release = AppReleaseInfo(
            tagName: tag,
            version: latestSemver.normalizedString,
            title: "抛猫 \(tag)",
            notes: "",
            releasePageURL: finalURL,
            downloadURL: downloadURL,
            publishedAt: nil
        )
        return .updateAvailable(currentVersion: currentSemver.normalizedString, release: release)
    }
}

@MainActor
final class AppUpdater: ObservableObject {
    @Published private(set) var state: UpdateCheckState = .idle
    @Published private(set) var dismissedVersion: String?
    @Published private(set) var openSettingsSignal: UInt64 = 0

    let currentVersion: String
    private let userDefaults: UserDefaults
    private let autoCheckInterval: TimeInterval
    private var activeTask: Task<Void, Never>?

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
        return trimmed.isEmpty ? "0.1.2" : trimmed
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
