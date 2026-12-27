import Foundation
import Observation

struct UpdatePreferences: Codable, Equatable, Sendable {
    static let day: TimeInterval = 86_400
    var automatic = false
    var checkedAt: Date?
    var lastVersion: String?
    var skipped: String?
    var deferredUntil: Date?
    var failed = false

    func nextCheck(at now: Date) -> Date? {
        guard automatic else { return nil }
        guard let checkedAt, checkedAt <= now else { return now }
        return max(now, checkedAt.addingTimeInterval(Self.day))
    }

    func reminder(at now: Date, installed: ReleaseVersion?) -> ReleaseVersion? {
        guard let installed, let lastVersion, let version = ReleaseVersion(lastVersion),
              version > installed, lastVersion != skipped,
              deferredUntil.map({ $0 <= now }) ?? true else { return nil }
        return version
    }
}

@MainActor @Observable
final class SoftwareUpdates {
    private let store: HistoryStore
    private let source: any ReleaseFetching
    private let installed = ReleaseVersion(ProbeConstants.appVersion)

    private(set) var ready = false
    private(set) var preferences = UpdatePreferences()
    private(set) var checking = false
    private(set) var release: AppRelease?
    private(set) var error: ReleaseError?
    private(set) var saveFailed = false
    private(set) var savePending = false
    private(set) var reminder: ReleaseVersion?

    @ObservationIgnored private var stopped = false
    @ObservationIgnored private var automaticRequest = false
    @ObservationIgnored private var wakeTask: Task<Void, Never>?
    @ObservationIgnored private var requestTask: Task<Void, Never>?
    @ObservationIgnored private var saveTask: Task<Void, Never>?
    @ObservationIgnored var onChange: (@MainActor () -> Void)?

    init(store: HistoryStore, source: any ReleaseFetching = GitHubReleases()) {
        self.store = store
        self.source = source
    }

    func activate() async {
        guard !ready, !stopped else { return }
        let prefs = await store.updatePreferences()
        guard !ready, !stopped else { return }
        preferences = prefs
        ready = true
        reschedule()
    }

    var available: AppRelease? {
        guard let installed, let release, release.version > installed else { return nil }
        return release
    }

    var status: String {
        if checking { return L10n.text("updates.checking") }
        if error != nil || preferences.failed {
            switch error {
            case .rateLimited: return L10n.text("updates.limited")
            case .invalid: return L10n.text("updates.invalid")
            default: return L10n.text("updates.error")
            }
        }
        if let available {
            let version = available.version.description
            if preferences.skipped == version { return L10n.text("updates.skipped", version) }
            if reminder == nil { return L10n.text("updates.deferred", version) }
            return L10n.text("updates.available", version)
        }
        if let release, let installed {
            return L10n.text(release.version < installed ? "updates.ahead" : "updates.current", release.version)
        }
        if let saved = preferences.lastVersion, let version = ReleaseVersion(saved) {
            return L10n.text("updates.previous", version)
        }
        return L10n.text("updates.unchecked")
    }

    func setAutomatic(_ enabled: Bool) {
        guard ready, !stopped, preferences.automatic != enabled else { return }
        preferences.automatic = enabled
        if !enabled && automaticRequest {
            requestTask?.cancel()
            checking = false
            automaticRequest = false
        }
        persist()
        reschedule()
    }

    func skip(_ version: ReleaseVersion?) {
        guard ready, !stopped, version == nil || version == available?.version else { return }
        preferences.skipped = version?.description
        preferences.deferredUntil = nil
        persist()
        reschedule()
    }

    @discardableResult
    func confirmDownload(_ selected: AppRelease, open: (URL) -> Bool) -> Bool {
        guard ready, !stopped, !checking, selected == available, let url = selected.download,
              open(url) else { return false }
        remindLater()
        return true
    }

    func remindLater() {
        guard ready, !stopped, available != nil else { return }
        preferences.deferredUntil = Date().addingTimeInterval(UpdatePreferences.day)
        preferences.skipped = nil
        persist()
        reschedule()
    }

    @discardableResult
    func check(automatically: Bool = false) -> Task<Void, Never>? {
        guard ready, !checking, !stopped, installed != nil else { return nil }
        let now = Date()
        if automatically {
            guard let due = preferences.nextCheck(at: now), due <= now else { return nil }
        }
        wakeTask?.cancel()
        checking = true
        automaticRequest = automatically
        error = nil
        onChange?()
        let task = Task(priority: .utility) { [weak self, source] in
            let result: Result<AppRelease, ReleaseError>
            do { result = .success(try await source.latest()) }
            catch { result = .failure(error as? ReleaseError ?? .unavailable) }
            guard !Task.isCancelled, let self, !self.stopped else { return }
            self.checking = false
            self.automaticRequest = false
            self.preferences.checkedAt = Date()
            switch result {
            case .success(let release):
                if self.preferences.lastVersion != release.version.description {
                    self.preferences.deferredUntil = nil
                }
                self.preferences.lastVersion = release.version.description
                self.preferences.failed = false
                self.release = release
            case .failure(let error):
                self.error = error
                self.preferences.failed = true
                self.release = nil
            }
            self.persist()
            self.reschedule()
        }
        requestTask = task
        return task
    }

    // Disabled by default. The only wake-up is the next daily check or an
    // explicit reminder, including when network monitoring itself is off.
    private func reschedule() {
        wakeTask?.cancel()
        let now = Date()
        reminder = preferences.reminder(at: now, installed: installed)
        onChange?()
        guard ready, !checking, !stopped else { return }
        let due = preferences.nextCheck(at: now)
        let reminderDate = preferences.deferredUntil.flatMap { $0 > now ? $0 : nil }
        guard let next = [due, reminderDate].compactMap({ $0 }).min() else { return }
        wakeTask = Task(priority: .background) { [weak self] in
            // Keep startup and protection checks ahead of an overdue update.
            do { try await Task.sleep(for: .seconds(max(1, next.timeIntervalSinceNow))) }
            catch { return }
            guard let self, !Task.isCancelled, !self.stopped else { return }
            if self.check(automatically: true) == nil { self.reschedule() }
        }
    }

    func persist() {
        guard ready, !stopped else { return }
        savePending = true
        let previous = saveTask
        saveTask = Task(priority: .utility) { [weak self, store, preferences] in
            await previous?.value
            do {
                try await store.saveUpdatePreferences(preferences)
                self?.saveFailed = false
            } catch { self?.saveFailed = true }
            if self?.preferences == preferences { self?.savePending = false }
        }
    }

    func stop() {
        stopped = true
        wakeTask?.cancel()
        requestTask?.cancel()
        checking = false
        onChange = nil
    }

    func flush() async { await saveTask?.value }
}
