import Foundation

/// shadowStable publishes stable vMajor.Minor.Patch tags. Treat every other
/// format as unknown, including partial versions, aliases and prereleases.
struct ReleaseVersion: Comparable, Sendable, CustomStringConvertible {
    private let parts: [UInt32]

    init?(_ candidate: String) {
        guard candidate.utf8.count <= 32 else { return nil }
        let components = candidate.split(separator: ".", omittingEmptySubsequences: false)
        guard components.count == 3 else { return nil }
        let values = components.compactMap { UInt32($0) }
        guard values.count == 3, values.map(String.init).joined(separator: ".") == candidate else { return nil }
        parts = values
    }

    var description: String { parts.map(String.init).joined(separator: ".") }
    static func < (lhs: Self, rhs: Self) -> Bool { lhs.parts.lexicographicallyPrecedes(rhs.parts) }
}

enum ReleaseError: Error, Equatable {
    case invalid, unavailable, rateLimited
}

struct AppRelease: Equatable, Sendable {
    static let home = URL(string: "https://github.com/Shadow-0X/shadowStable")!
    static let log = home.appending(path: "releases")
    static let issues = home.appending(path: "issues")
    static let license = home.appending(path: "blob/main/LICENSE")

    let version: ReleaseVersion
    let notes: String
    let digest: String?
    let hasPackage: Bool

    var page: URL { Self.log.appending(path: "tag/v\(version)") }
    private static func diskImageName(for version: ReleaseVersion) -> String {
        "shadowStable-\(version)-macos-arm64.dmg"
    }

    var filename: String { Self.diskImageName(for: version) }
    var download: URL? {
        guard hasPackage else { return nil }
        return Self.log.appending(path: "download/v\(version)/\(filename)")
    }

    private struct Metadata: Decodable {
        let tag_name: String
        let html_url: String
        let draft: Bool
        let prerelease: Bool
        let body: String?
        let assets: [Asset]

        struct Asset: Decodable {
            let name: String
            let state: String
            let browser_download_url: String
            let digest: String?
        }
    }

    static func decode(_ data: Data, language: L10n.Language = L10n.language) throws -> Self {
        guard data.count <= GitHubReleases.byteLimit,
              let meta = try? JSONDecoder().decode(Metadata.self, from: data),
              !meta.draft, !meta.prerelease, meta.tag_name.first == "v",
              let version = ReleaseVersion(String(meta.tag_name.dropFirst())),
              meta.html_url == log.appending(path: "tag/v\(version)").absoluteString else {
            throw ReleaseError.invalid
        }
        let filename = diskImageName(for: version)
        let matches = meta.assets.filter { $0.name == filename }
        let asset = matches.first
        guard matches.count <= 1 else { throw ReleaseError.invalid }
        if let asset {
            guard asset.state == "uploaded",
                  asset.browser_download_url == log.appending(path: "download/v\(version)/\(filename)").absoluteString
            else { throw ReleaseError.invalid }
        }
        let digest = asset?.digest.flatMap { text -> String? in
            guard text.hasPrefix("sha256:"), text.utf8.count == 71,
                  text.dropFirst(7).allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
            return String(text.dropFirst(7))
        }
        return Self(version: version, notes: localizedNotes(meta.body ?? "", language: language),
                    digest: digest, hasPackage: asset != nil)
    }

    // GitHub Release notes use Chinese first, then three <details> blocks.
    // Render as plain text only. Repository content never supplies an action URL.
    static func localizedNotes(_ body: String, language: L10n.Language) -> String {
        let title: String
        switch language {
        case .simplifiedChinese: title = ""
        case .traditionalChinese: title = "繁體中文"
        case .english: title = "English"
        case .russian: title = "Русский"
        }
        var section = body.components(separatedBy: "<details>").first ?? ""
        if !title.isEmpty, let range = body.range(of: "<summary>\(title)</summary>"),
           let end = body[range.upperBound...].range(of: "</details>") {
            section = String(body[range.upperBound..<end.lowerBound])
        }
        return String(section.prefix(6_000))
            .replacingOccurrences(of: "**", with: "")
            .replacingOccurrences(of: "### ", with: "")
            .replacingOccurrences(of: "\u{202E}", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

protocol ReleaseFetching: Sendable {
    func latest() async throws -> AppRelease
}

/// A short, anonymous, metadata-only request, entirely separate from network
/// checks. No automatic retries, credentials, cookies or redirected requests.
struct GitHubReleases: ReleaseFetching {
    static let byteLimit = 256 * 1024
    static let endpoint = URL(string: "https://api.github.com/repos/Shadow-0X/shadowStable/releases/latest")!

    static var request: URLRequest {
        var request = URLRequest(url: endpoint, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 12)
        request.setValue("shadowStable", forHTTPHeaderField: "User-Agent")
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.httpShouldHandleCookies = false
        return request
    }

    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    static func validate(_ response: URLResponse) throws {
        guard let http = response as? HTTPURLResponse, http.url == endpoint else { throw ReleaseError.invalid }
        if http.statusCode == 429 || (http.statusCode == 403 && http.value(forHTTPHeaderField: "X-RateLimit-Remaining") == "0") {
            throw ReleaseError.rateLimited
        }
        guard http.statusCode == 200 else { throw ReleaseError.unavailable }
        guard http.expectedContentLength <= byteLimit else { throw ReleaseError.invalid }
    }

    func latest() async throws -> AppRelease {
        try Task.checkCancellation()
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForResource = 20
        let session = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(for: Self.request)
        try Self.validate(response)
        var data = Data()
        for try await byte in bytes {
            if data.count >= Self.byteLimit { throw ReleaseError.invalid }
            data.append(byte)
        }
        try Task.checkCancellation()
        return try AppRelease.decode(data)
    }
}
