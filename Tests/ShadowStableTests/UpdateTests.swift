import Foundation
import Testing
@testable import ShadowStable

@Suite("Release metadata and update management")
struct UpdateTests {
    private static let newer = "1.4.0"
    private static let archive = "shadowStable-1.4.0-macos-arm64.dmg"
    private static let url = "https://github.com/Shadow-0X/shadowStable/releases"
    private static let body = "简体\n<details><summary>繁體中文</summary>繁體</details>\n" +
        "<details><summary>English</summary>**English notes**</details>\n" +
        "<details><summary>Русский</summary>Изменения</details>"
    private static let sha = String(repeating: "ab", count: 32)

    private static func metadata(_ edit: (inout [String: Any]) -> Void = { _ in }) throws -> Data {
        var fields: [String: Any] = [
            "tag_name": "v" + newer, "html_url": url + "/tag/v" + newer,
            "draft": false, "prerelease": false, "body": body,
            "assets": [["name": archive, "state": "uploaded", "digest": "sha256:" + sha,
                        "browser_download_url": url + "/download/v" + newer + "/" + archive]]
        ]
        edit(&fields)
        return try JSONSerialization.data(withJSONObject: fields)
    }

    @Test("Only canonical numeric versions compare, including the 9 to 10 boundary")
    func versionOrder() throws {
        let stable = try #require(ReleaseVersion("1.3.10"))
        #expect(try #require(ReleaseVersion("1.3.9")) < stable)
        #expect(try #require(ReleaseVersion("1.3.10")) == stable)
        let previous = try #require(ReleaseVersion("1.3.11"))
        #expect(previous > stable)
        let installed = try #require(ReleaseVersion("1.3.13"))
        #expect(installed > previous)
        #expect(try #require(ReleaseVersion(ProbeConstants.appVersion)) > installed)
        #expect(try #require(ReleaseVersion("1.4.0")) > stable)
        #expect(try #require(ReleaseVersion("2.0.0")) > stable)
        for value in ["", "1", "1.3.", "1.3.01", "v1.3.9", "1.3.9/", "1.03.9", "1.2.-1",
                      "1.3.12-beta.1", "1.3.10+19", " 1.3.10", "1.3.10\n", "9.999999999999.2", "1.٣.١"] {
            #expect(ReleaseVersion(value) == nil)
        }
    }

    @Test("The single anonymous request has a fixed destination and a hard response limit")
    func request() throws {
        let request = GitHubReleases.request
        #expect(request.url?.absoluteString == "https://api.github.com/repos/Shadow-0X/shadowStable/releases/latest")
        #expect(request.httpMethod == "GET" && request.httpBody == nil && !request.httpShouldHandleCookies)
        #expect(request.allHTTPHeaderFields?.count == 2)
        #expect(request.value(forHTTPHeaderField: "User-Agent") == "shadowStable")
        func response(_ code: Int, _ url: URL = GitHubReleases.endpoint, _ size: Int = 50) throws -> HTTPURLResponse {
            try #require(HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1",
                                         headerFields: ["Content-Length": String(size), "X-RateLimit-Remaining": "0"]))
        }
        try GitHubReleases.validate(response(200))
        for code in [301, 401, 404, 503] {
            #expect(throws: ReleaseError.unavailable) { try GitHubReleases.validate(response(code)) }
        }
        for code in [403, 429] {
            #expect(throws: ReleaseError.rateLimited) { try GitHubReleases.validate(response(code)) }
        }
        #expect(throws: ReleaseError.invalid) { try GitHubReleases.validate(response(200, AppRelease.home)) }
        #expect(throws: ReleaseError.invalid) {
            try GitHubReleases.validate(response(200, GitHubReleases.endpoint, GitHubReleases.byteLimit + 1))
        }
        #expect(throws: ReleaseError.invalid) { try AppRelease.decode(Data(count: GitHubReleases.byteLimit + 1)) }
    }

    @Test("The package, digest and four localized release sections are read offline")
    func officialAssets() throws {
        for (locale, expected) in [(L10n.Language.english, "English notes"), (.simplifiedChinese, "简体"),
                                   (.traditionalChinese, "繁體"), (.russian, "Изменения")] {
            let release = try AppRelease.decode(Self.metadata(), language: locale)
            #expect(release.notes == expected)
            #expect(release.digest == Self.sha)
            #expect(release.version.description == Self.newer)
            #expect(release.download?.absoluteString == Self.url + "/download/v1.4.0/" + Self.archive)
        }
        let sourceOnly = try AppRelease.decode(Self.metadata { $0["assets"] = [] })
        #expect(!sourceOnly.hasPackage && sourceOnly.download == nil)
        let invalidHash = try AppRelease.decode(Self.metadata {
            var assets = $0["assets"] as! [[String: String]]
            assets[0]["digest"] = "sha256:abc"
            $0["assets"] = assets
        })
        #expect(invalidHash.digest == nil)
    }

    @Test("Only the exact Apple Silicon DMG is offered, even alongside older archives")
    func diskImageSelection() throws {
        let otherAssets = ["shadowStable-1.4.0-macos-arm64.zip", "shadowStable-1.4.0-source.zip",
                           "shadowStable-1.4.0-macos-x86_64.dmg", "shadowStable-1.4.0-macos-arm64.dmg.zip"]
            .map { ["name": $0, "state": "uploaded", "browser_download_url": Self.url + "/download/v1.4.0/" + $0] }
        let missing = try AppRelease.decode(Self.metadata { $0["assets"] = otherAssets })
        #expect(!missing.hasPackage && missing.download == nil && missing.digest == nil)
        let both = try AppRelease.decode(Self.metadata {
            $0["assets"] = otherAssets + ($0["assets"] as! [[String: String]])
        })
        #expect(both.hasPackage && both.filename == Self.archive && both.digest == Self.sha)
        #expect(both.download?.pathExtension == "dmg")
        let substituted = try Self.metadata {
            $0["assets"] = [["name": Self.archive, "state": "uploaded",
                             "browser_download_url": Self.url + "/download/v1.4.0/shadowStable-1.4.0-macos-arm64.zip"]]
        }
        #expect(throws: ReleaseError.invalid) { try AppRelease.decode(substituted) }
    }

    @Test("A preview, renamed project, mismatched tag or substituted asset never supplies a download")
    func untrustedMetadata() throws {
        for (key, value) in [("draft", true as Any), ("prerelease", true), ("tag_name", "v1.4.0-beta"),
                             ("tag_name", "v1.4.1"), ("html_url", Self.url + "/tag/v1.4.0?user=other")] {
            let bytes = try Self.metadata { $0[key] = value }
            #expect(throws: ReleaseError.invalid) { try AppRelease.decode(bytes) }
        }
        for url in ["https://example.invalid/abc", Self.url + "/download/v1.4.0/" + Self.archive + "?extra=1",
                    Self.url + "/download/v1.3.9/" + Self.archive, "file:///example", ""] {
            let bytes = try Self.metadata {
                $0["assets"] = [["name": Self.archive, "browser_download_url": url, "state": "uploaded"]]
            }
            #expect(throws: ReleaseError.invalid) { try AppRelease.decode(bytes) }
        }
        let duplicate = try Self.metadata {
            let assets = $0["assets"] as! [[String: String]]
            $0["assets"] = assets + assets
        }
        #expect(throws: ReleaseError.invalid) { try AppRelease.decode(duplicate) }
    }

    private actor Source: ReleaseFetching {
        var results: [Result<AppRelease, ReleaseError>]
        var calls = 0
        init(_ results: [Result<AppRelease, ReleaseError>]) { self.results = results }
        func latest() async throws -> AppRelease {
            calls += 1
            guard !results.isEmpty else { throw ReleaseError.unavailable }
            return try results.removeFirst().get()
        }
    }

    @MainActor @Test("Check, later, skip, manual override, failure, recovery and relaunch preserve guard settings")
    func workflow() async throws {
        try await withTempDirectory { directory in
            let store = HistoryStore(baseDirectory: directory)
            _ = try await store.saveSettings(.init(autoKillOnAnomalyEnabled: true))
            let original = try Data(contentsOf: store.settingsFileURL)
            let release = try AppRelease.decode(Self.metadata())
            let next = AppRelease(version: try #require(ReleaseVersion("1.4.1")), notes: "", digest: nil, hasPackage: false)
            let source = Source([.success(release), .success(release), .failure(.rateLimited), .success(next)])
            let updates = SoftwareUpdates(store: store, source: source)
            await updates.activate()
            #expect(!updates.preferences.automatic)
            #expect(updates.check(automatically: true) == nil)
            #expect(await source.calls == 0)
            let task = try #require(updates.check())
            #expect(updates.check() == nil)
            await task.value
            #expect(updates.reminder == release.version && updates.available == release)
            updates.remindLater()
            let date = try #require(updates.preferences.deferredUntil)
            #expect(updates.reminder == nil)
            #expect(updates.preferences.reminder(at: date, installed: ReleaseVersion(ProbeConstants.appVersion)) == release.version)
            updates.skip(release.version)
            updates.setAutomatic(true)
            #expect(updates.check(automatically: true) == nil)
            await updates.flush()
            updates.stop()
            let restored = SoftwareUpdates(store: HistoryStore(baseDirectory: directory), source: source)
            await restored.activate()
            #expect(restored.preferences.automatic && restored.preferences.skipped == Self.newer)
            #expect(restored.reminder == nil)
            await restored.check()?.value
            #expect(restored.available == release && restored.reminder == nil)
            restored.skip(nil)
            #expect(restored.reminder == release.version)
            restored.skip(release.version)
            await restored.check()?.value
            #expect(restored.error == .rateLimited && restored.release == nil)
            await restored.check()?.value
            #expect(restored.error == nil && restored.reminder == next.version)
            restored.setAutomatic(false)
            restored.stop()
            await restored.flush()
            #expect(await source.calls == 4)
            #expect(try Data(contentsOf: store.settingsFileURL) == original)
            #expect(await store.getHistory().isEmpty)
            #expect(await store.guardReceipts().isEmpty)
        }
    }

    @MainActor @Test("Only the explicitly confirmed and still-current official asset opens in the browser")
    func confirmedDownload() async throws {
        try await withTempDirectory { dir in
            let release = try AppRelease.decode(Self.metadata())
            let missing = try AppRelease.decode(Self.metadata { $0["assets"] = [] })
            let source = Source([.success(release), .success(missing)])
            let updates = SoftwareUpdates(store: HistoryStore(baseDirectory: dir), source: source)
            var opened: [URL] = []
            func open(_ url: URL) -> Bool { opened.append(url); return true }
            await updates.activate()
            #expect(!updates.confirmDownload(release, open: open))
            await updates.check()?.value
            #expect(!updates.confirmDownload(missing, open: open))
            #expect(!updates.confirmDownload(release, open: { _ in false }))
            #expect(updates.reminder == release.version && opened.isEmpty)
            #expect(updates.confirmDownload(release, open: open))
            #expect(opened.map(\.absoluteString) == [Self.url + "/download/v1.4.0/" + Self.archive])
            #expect(updates.reminder == nil)
            let refresh = updates.check()
            #expect(!updates.confirmDownload(release, open: open))
            await refresh?.value
            #expect(!updates.confirmDownload(release, open: open))
            #expect(!updates.confirmDownload(missing, open: open))
            #expect(opened.count == 1)
            updates.stop()
            await updates.flush()
        }
    }

    @MainActor @Test("An opt-out cancels an in-flight automatic check, even if its provider returns late")
    func cancellation() async throws {
        actor HeldSource: ReleaseFetching {
            var waiting: CheckedContinuation<AppRelease, Never>?
            var started: Bool { waiting != nil }
            func latest() async throws -> AppRelease {
                await withCheckedContinuation { waiting = $0 }
            }
            func complete(_ release: AppRelease) {
                waiting?.resume(returning: release)
                waiting = nil
            }
        }
        try await withTempDirectory { dir in
            let source = HeldSource()
            let updates = SoftwareUpdates(store: HistoryStore(baseDirectory: dir), source: source)
            await updates.activate()
            updates.setAutomatic(true)
            let task = try #require(updates.check(automatically: true))
            #expect(await eventually { await source.started })
            updates.setAutomatic(false)
            await source.complete(try AppRelease.decode(Self.metadata()))
            await task.value
            #expect(!updates.checking && updates.reminder == nil && updates.release == nil)
            #expect(updates.check(automatically: true) == nil)
            await updates.flush()
            let saved = await HistoryStore(baseDirectory: dir).updatePreferences()
            #expect(!saved.automatic && saved.lastVersion == nil)
            updates.stop()
        }
    }

    @MainActor @Test("Automatic checking requires explicit opt-in and a full day between completed attempts")
    func optIn() async throws {
        try await withTempDirectory { directory in
            let store = HistoryStore(baseDirectory: directory)
            let old = AppRelease(version: try #require(ReleaseVersion("1.3.9")), notes: "", digest: nil, hasPackage: true)
            let same = AppRelease(version: try #require(ReleaseVersion(ProbeConstants.appVersion)),
                                  notes: "", digest: nil, hasPackage: true)
            let source = Source([.success(old), .success(same)])
            try Data(#"{"automatic":"true"}"#.utf8).write(to: directory.appending(path: "updates.json"))
            let updates = SoftwareUpdates(store: store, source: source)
            await updates.activate()
            #expect(!updates.preferences.automatic)
            updates.setAutomatic(true)
            let task = try #require(updates.check(automatically: true))
            await task.value
            let date = try #require(updates.preferences.checkedAt)
            let next = date.addingTimeInterval(86_400)
            #expect(updates.preferences.nextCheck(at: date) == next)
            #expect(updates.preferences.nextCheck(at: next.addingTimeInterval(-1)) == next)
            #expect(updates.preferences.nextCheck(at: next) == next)
            #expect(updates.check(automatically: true) == nil)
            #expect(updates.available == nil && updates.reminder == nil)
            #expect(updates.status == L10n.text("updates.ahead", old.version))
            await updates.check()?.value
            #expect(updates.status == L10n.text("updates.current", same.version))
            #expect(updates.available == nil && updates.reminder == nil)
            updates.stop()
            await updates.flush()
        }
    }
}
