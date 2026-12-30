import Darwin
import Foundation

/// Errors thrown by `HistoryStore` during persistence or export operations.
public enum HistoryStoreError: Error, LocalizedError, Sendable {
    case encodingFailed(String)
    case writeFailed(String)
    case invalidDirectory(String)
    case entryMissing

    public var errorDescription: String? {
        switch self {
        case .encodingFailed(let message):
            return L10n.text("storage.encode", message)
        case .writeFailed(let message):
            return L10n.text("storage.write", message)
        case .invalidDirectory(let message):
            return L10n.text("storage.folder", message)
        case .entryMissing:
            return L10n.text("history.entryMissing")
        }
    }
}

/// Result of comparing a candidate IPv4 address against stored history and pinned baseline.
public struct IPComparisonResult: Sendable, Equatable {
    public let currentIP: String?
    public let previousIP: String?
    public let baselineIP: String?
    public let ipChangedFromPrevious: Bool
    public let matchesBaseline: Bool?

    public init(
        currentIP: String?,
        previousIP: String?,
        baselineIP: String?,
        ipChangedFromPrevious: Bool,
        matchesBaseline: Bool?
    ) {
        self.currentIP = currentIP
        self.previousIP = previousIP
        self.baselineIP = baselineIP
        self.ipChangedFromPrevious = ipChangedFromPrevious
        self.matchesBaseline = matchesBaseline
    }
}

/// Thread-safe persistent store managing IP history, latest full report, and app settings.
///
/// Default storage directory:
/// `~/Library/Application Support/shadowStable/`
/// - `history.json`: newest-first `[IPHistoryEntry]` (capped at `maxEntries`, default 2000)
/// - `latest_report.json`: most recent `StabilityReport`
/// - `settings.json`: persisted `AppSettings`
public actor HistoryStore {
    public static let appSupportFolderName = "shadowStable"
    public static let defaultMaxEntries = 2000

    public nonisolated let baseDirectory: URL
    public nonisolated let historyFileURL: URL
    public nonisolated let latestReportFileURL: URL
    public nonisolated let settingsFileURL: URL
    public nonisolated let maxEntries: Int

    private var history: [IPHistoryEntry] = []
    private var receipts: [GuardReceipt] = []
    private var receiptsFile: URL { baseDirectory.appending(path: "receipts.json") }
    private var latestReport: StabilityReport?
    private var settings: AppSettings = .default
    private var settingsLoadFailed: Bool = false
    private var isLoaded: Bool = false
    private var pendingCorruptionWarnings: [String] = []

    public static var defaultBaseDirectory: URL {
        let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport.appendingPathComponent(appSupportFolderName, isDirectory: true)
    }

    public init(
        baseDirectory: URL = HistoryStore.defaultBaseDirectory,
        maxEntries: Int = HistoryStore.defaultMaxEntries
    ) {
        self.baseDirectory = baseDirectory
        self.historyFileURL = baseDirectory.appendingPathComponent("history.json", isDirectory: false)
        self.latestReportFileURL = baseDirectory.appendingPathComponent("latest_report.json", isDirectory: false)
        self.settingsFileURL = baseDirectory.appendingPathComponent("settings.json", isDirectory: false)
        self.maxEntries = max(1, maxEntries)
    }

    // MARK: - Loading

    /// Ensures state is loaded from disk and returns all persisted datasets.
    public func loadAll() -> (history: [IPHistoryEntry], latestReport: StabilityReport?, settings: AppSettings) {
        ensureLoaded()
        return (history, latestReport, settings)
    }

    /// Forces a fresh read from disk, replacing in-memory caches.
    /// If any persisted JSON file exists but fails to decode, backs it up as `.corrupt.<ts>.json`
    /// before falling back to empty/default state so user data is never silently overwritten.
    public func reloadFromDisk() {
        var warnings: [String] = []
        history = Self.readJSONOrBackupCorrupt([IPHistoryEntry].self, from: historyFileURL, warnings: &warnings) ?? []
        if history.count > maxEntries {
            history = Array(history.prefix(maxEntries))
        }
        latestReport = Self.readJSONOrBackupCorrupt(StabilityReport?.self, from: latestReportFileURL, warnings: &warnings) ?? nil
        let saved = Self.readJSONOrBackupCorrupt([GuardReceipt].self, from: receiptsFile, warnings: &warnings) ?? []
        var seen = Set<UUID>()
        receipts = []
        for receipt in saved where receipt.valid && seen.insert(receipt.id).inserted {
            receipts.append(receipt)
            if receipts.count == min(maxEntries, GuardReceipt.limit) { break }
        }
        let settingsResult = Self.readSettingsOrBackupCorrupt(from: settingsFileURL, warnings: &warnings)
        settings = (settingsResult.settings ?? .default).sanitized
        settingsLoadFailed = settingsResult.failed
        if !warnings.isEmpty {
            pendingCorruptionWarnings.append(contentsOf: warnings)
        }
        isLoaded = true
    }

    /// Returns `true` when an existing `settings.json` on disk could not be read or decoded,
    /// forcing a fallback to default settings.
    public func didSettingsFailToLoad() -> Bool {
        ensureLoaded()
        return settingsLoadFailed
    }

    /// Returns and clears any file-corruption recovery warnings recorded during disk load.
    public func consumeCorruptionWarnings() -> [String] {
        ensureLoaded()
        let copy = pendingCorruptionWarnings
        pendingCorruptionWarnings = []
        return copy
    }

    private func ensureLoaded() {
        guard !isLoaded else { return }
        reloadFromDisk()
    }

    // MARK: - Queries

    public func getHistory(filter: HistoryFilter? = nil) -> [IPHistoryEntry] {
        ensureLoaded()
        guard let filter else {
            return history
        }
        return filterHistory(
            triggers: filter.triggers,
            changedOnly: filter.changedOnly,
            baselineMismatchOnly: filter.baselineMismatchOnly,
            searchText: filter.searchText,
            limit: filter.limit
        )
    }

    public func filterHistory(
        triggers: Set<RecordTrigger>? = nil,
        changedOnly: Bool = false,
        baselineMismatchOnly: Bool = false,
        searchText: String = "",
        limit: Int? = nil
    ) -> [IPHistoryEntry] {
        ensureLoaded()
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        var results = history.filter { entry in
            if let triggers, !triggers.isEmpty, !triggers.contains(entry.trigger) {
                return false
            }
            if changedOnly && !entry.ipChangedFromPrevious {
                return false
            }
            if baselineMismatchOnly && entry.matchesBaseline != false {
                return false
            }
            if !query.isEmpty && !entry.matches(searchQuery: query) {
                return false
            }
            return true
        }

        if let limit, limit >= 0, results.count > limit {
            results = Array(results.prefix(limit))
        }
        return results
    }

    public func getLatestReport() -> StabilityReport? {
        ensureLoaded()
        return latestReport
    }

    public func getSettings() -> AppSettings {
        ensureLoaded()
        return settings
    }

    /// Returns the most recently recorded non-empty IPv4 address from history
    /// (falling back to `latestReport?.snapshot.ipv4` if history is empty).
    public func lastRecordedIPv4() -> String? {
        ensureLoaded()
        if let fromHistory = history.first(where: { $0.ipv4 != nil })?.ipv4 {
            return fromHistory
        }
        return latestReport?.snapshot.ipv4
    }

    /// Compares a candidate IPv4 against the last recorded IPv4 and pinned baseline allowlist.
    public func compareIPv4(_ ipv4: String?) -> IPComparisonResult {
        ensureLoaded()
        let normalizedCurrent = StabilityReport.normalizeIP(ipv4)
        let previous = lastRecordedIPv4()
        let baseline = settings.baselineIP
        return IPComparisonResult(
            currentIP: normalizedCurrent,
            previousIP: previous,
            baselineIP: baseline,
            ipChangedFromPrevious: StabilityReport.computeIPChange(
                currentIP: normalizedCurrent,
                previousIP: previous
            ),
            matchesBaseline: settings.matchesAllowedBaseline(ip: normalizedCurrent)
        )
    }

    // MARK: - Recording & Mutations

    /// Persists a completed `StabilityReport` as the latest report and appends
    /// a corresponding `IPHistoryEntry` to `history.json` (newest-first, retention-capped).
    @discardableResult
    public func recordReport(
        _ report: StabilityReport,
        note: String? = nil,
        guardActionID: UUID? = nil
    ) throws -> (report: StabilityReport, entry: IPHistoryEntry) {
        ensureLoaded()

        let resolvedPreviousIP = report.previousIP ?? lastRecordedIPv4()
        let resolvedBaselineIP = report.baselineIP ?? settings.baselineIP
        let resolvedAdditionalIPs: [String] = {
            if !report.additionalBaselineIPs.isEmpty {
                return report.additionalBaselineIPs
            }
            if resolvedBaselineIP == settings.baselineIP {
                return settings.additionalBaselineIPs
            }
            return []
        }()
        let normalizedReport = report.withComparisonContext(
            baselineIP: resolvedBaselineIP,
            additionalBaselineIPs: resolvedAdditionalIPs,
            previousIP: resolvedPreviousIP
        )

        let resolvedNote = note ?? normalizedReport.automaticDiagnosticNote()
        var entry = normalizedReport.toHistoryEntry(note: resolvedNote)
        entry.guardActionID = guardActionID
        if normalizedReport.overallVerdict == .caution, !settings.checkAlerts.isEmpty, guardActionID == nil {
            let display = ReportAttention(normalizedReport, rules: settings.checkAlerts)
            if display.noPendingAlerts { entry.ignoredWarningCount = display.mutedCount }
        }
        try saveHistoryAndReport(inserting(entry), report: normalizedReport)

        return (normalizedReport, entry)
    }

    /// Appends a standalone `IPHistoryEntry` directly to `history.json` (useful for imports/tests).
    public func appendEntry(_ entry: IPHistoryEntry) throws {
        ensureLoaded()
        try saveHistory(inserting(entry))
    }

    /// A guard receipt is a history event. Leave the latest full report intact.
    func appendGuardActions(_ entries: [IPHistoryEntry]) throws -> [IPHistoryEntry] {
        ensureLoaded()
        func key(_ row: IPHistoryEntry) -> UUID { row.guardActionID ?? row.id }
        if entries.count == 1, let entry = entries.first {
            if !history.contains(where: { key($0) == key(entry) }) { try saveHistory(inserting(entry)) }
        } else {
            var seen = Set(history.map(key))
            let fresh = entries.filter { seen.insert(key($0)).inserted }
            if !fresh.isEmpty {
                let merged = (fresh + history).sorted { $0.timestamp > $1.timestamp }
                try saveHistory(Array(merged.prefix(maxEntries)))
            }
        }
        return history
    }

    // Save separately from the editable note and never make a partial result the latest full report.
    func recordReview(_ review: WarningReviewNote, for reportID: UUID) throws -> [IPHistoryEntry]? {
        ensureLoaded()
        guard !Task.isCancelled, latestReport?.id == reportID,
              let index = history.firstIndex(where: { $0.id == reportID }) else { return nil }
        var next = history
        var reviews = next[index].warningReviews ?? []
        guard !reviews.contains(where: { $0.check == review.check }) else { return nil }
        reviews.append(review)
        next[index].warningReviews = reviews
        try saveHistory(next)
        return history
    }

    /// Updates or clears the user note attached to an existing history entry.
    @discardableResult
    public func updateNote(for entryID: UUID, note: String?) throws -> IPHistoryEntry? {
        ensureLoaded()
        guard let index = history.firstIndex(where: { $0.id == entryID }) else {
            return nil
        }
        let trimmed = note?.trimmingCharacters(in: .whitespacesAndNewlines)
        var updated = history
        updated[index].note = (trimmed?.isEmpty ?? true) ? nil : trimmed
        try saveHistory(updated)
        return history[index]
    }

    /// Deletes a single entry by ID.
    public func deleteEntry(id: UUID) throws {
        ensureLoaded()
        guard let row = history.first(where: { $0.id == id }) else { return }
        let updated = history.filter { $0.id != id }
        if let actionID = row.guardActionID, !updated.contains(where: { $0.guardActionID == actionID }) {
            try replacingReceipts(with: receipts.filter { $0.id != actionID }) { try saveHistory(updated) }
        } else {
            try saveHistory(updated)
        }
    }

    /// Clears the timeline and latest report (including the previous-IP fallback).
    /// Settings, pinned baselines, prior exports and corruption backups are independent.
    public func clearHistory() throws {
        ensureLoaded()
        try replacingReceipts(with: []) { try saveHistoryAndReport([], report: nil) }
    }

    // Do not remove the user's timeline if its linked receipts cannot be
    // cleared. Roll the receipts back if the timeline replacement fails.
    private func replacingReceipts(with next: [GuardReceipt], writeHistory: () throws -> Void) throws {
        let previous = receipts
        try saveReceipts(next)
        do {
            try writeHistory()
        } catch {
            do { try saveReceipts(previous) }
            catch { throw HistoryStoreError.writeFailed(L10n.text("storage.rollback")) }
            throw error
        }
    }

    func guardReceipts() -> [GuardReceipt] {
        ensureLoaded()
        return receipts
    }

    // Only a signal attempt creates an entry. A late confirmation cannot
    // resurrect a cleared, deleted or evicted entry.
    func applyReceipts(_ changes: [ReceiptChange]) throws -> [GuardReceipt] {
        ensureLoaded()
        var next = receipts
        for change in changes {
            switch change {
            case .attempt(let receipt):
                guard receipt.valid, !next.contains(where: { $0.id == receipt.id }) else { continue }
                next.insert(receipt, at: next.firstIndex { $0.decisionAt <= receipt.decisionAt } ?? next.endIndex)
                if next.count > min(maxEntries, GuardReceipt.limit) { next.removeLast() }
            case .observation(let result):
                guard let index = next.firstIndex(where: { $0.id == result.actionID }) else { continue }
                next[index].finish(result)
            }
        }
        try saveReceipts(next)
        return receipts
    }

    private func saveReceipts(_ next: [GuardReceipt]) throws {
        guard receipts != next else { return }
        try writeJSON(next, to: receiptsFile)
        receipts = next
    }

    // MARK: - Settings & Baseline Management

    @discardableResult
    public func saveSettings(_ newSettings: AppSettings) throws -> AppSettings {
        ensureLoaded()
        guard newSettings.hasValidGuardFields else {
            throw HistoryStoreError.encodingFailed(L10n.text("storage.record"))
        }
        let sanitized = newSettings.sanitized
        try writeJSON(sanitized, to: settingsFileURL)
        settings = sanitized
        settingsLoadFailed = false
        return sanitized
    }

    @discardableResult
    public func updateSettings(_ mutate: @Sendable (inout AppSettings) -> Void) throws -> AppSettings {
        ensureLoaded()
        var copy = settings
        mutate(&copy)
        return try saveSettings(copy)
    }

    /// Pins (or clears when nil/empty) the user's trusted baseline IPv4 in `settings.json`.
    @discardableResult
    public func pinBaselineIP(_ ip: String?) throws -> AppSettings {
        let normalized = StabilityReport.normalizeIP(ip)
        return try updateSettings { settings in
            settings.baselineIP = normalized
        }
    }

    /// Clears the pinned baseline IPv4.
    @discardableResult
    public func clearBaselineIP() throws -> AppSettings {
        try pinBaselineIP(nil)
    }

    // MARK: - Export (CSV with UTF-8 BOM & Pretty JSON)

    /// Exports history entries to an RFC 4180 CSV string prefixed with UTF-8 BOM
    /// for multilingual text in Excel and Apple Numbers.
    public func exportCSVString(entries: [IPHistoryEntry]? = nil) -> String {
        ensureLoaded()
        let rows = entries ?? history

        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .current
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"

        let headers = [
            L10n.text("history.time"),
            L10n.text("history.trigger"),
            "IPv4",
            "IPv6",
            "ASN",
            L10n.text("csv.org"),
            L10n.text("csv.region"),
            L10n.text("csv.colo"),
            L10n.text("csv.risk"),
            L10n.text("csv.verdict"),
            L10n.text("csv.baseline"),
            L10n.text("csv.matched"),
            L10n.text("csv.changed"),
            L10n.text("history.note"),
            L10n.text("review.failedHosts"),
            L10n.text("review.title")
        ]

        var lines: [String] = []
        lines.reserveCapacity(rows.count + 1)
        lines.append(headers.map(Self.csvEscape).joined(separator: ","))

        for entry in rows {
            let matchesBaselineText: String
            switch entry.matchesBaseline {
            case .some(true):
                matchesBaselineText = L10n.text("csv.match")
            case .some(false):
                matchesBaselineText = L10n.text("csv.mismatch")
            case .none:
                matchesBaselineText = L10n.text("csv.unset")
            }

            let columns: [String] = [
                formatter.string(from: entry.timestamp),
                entry.trigger.label(ipChanged: entry.ipChangedFromPrevious),
                entry.ipv4 ?? "",
                entry.ipv6 ?? "",
                entry.asn ?? "",
                entry.org ?? "",
                entry.location,
                entry.colo ?? "",
                entry.riskLabel ?? "",
                entry.verdict.displayName,
                entry.baselineIP ?? "",
                matchesBaselineText,
                entry.ipChangedFromPrevious ? L10n.text("csv.yes") : L10n.text("csv.no"),
                entry.note ?? "",
                entry.failedCoreHosts?.joined(separator: ", ") ?? "",
                entry.warningReviews?.map { formatter.string(from: $0.at) + " · " + $0.summary }.joined(separator: " | ") ?? ""
            ]
            lines.append(columns.map(Self.csvEscape).joined(separator: ","))
        }

        // Prefix with UTF-8 BOM (\u{FEFF}) and use CRLF line endings per RFC 4180.
        return "\u{FEFF}" + lines.joined(separator: "\r\n") + "\r\n"
    }

    /// Exports history entries to UTF-8 CSV data with BOM (`0xEF 0xBB 0xBF`).
    public func exportCSV(entries: [IPHistoryEntry]? = nil) -> Data {
        Data(exportCSVString(entries: entries).utf8)
    }

    /// Writes exported CSV data atomically to a destination file URL.
    public func exportCSV(to url: URL, entries: [IPHistoryEntry]? = nil) throws {
        let data = exportCSV(entries: entries)
        try writeAtomicData(data, to: url)
    }

    /// Exports history entries as pretty-printed, sorted-key UTF-8 JSON data.
    public func exportJSON(entries: [IPHistoryEntry]? = nil) throws -> Data {
        ensureLoaded()
        let rows = (entries ?? history).map { entry in
            var row = entry
            row.guardActionID = nil
            return row
        }
        return try Self.encodeJSON(rows)
    }

    /// Writes exported JSON data atomically to a destination file URL.
    public func exportJSON(to url: URL, entries: [IPHistoryEntry]? = nil) throws {
        let data = try exportJSON(entries: entries)
        try writeAtomicData(data, to: url)
    }

    func exportLocalAIReport(_ preview: String, to url: URL) throws {
        try writeAtomicData(Data(preview.utf8), to: url)
    }

    // MARK: - Private Helpers

    private func inserting(_ entry: IPHistoryEntry) -> [IPHistoryEntry] {
        var updated = history
        let index = updated.firstIndex { $0.timestamp <= entry.timestamp } ?? updated.endIndex
        updated.insert(entry, at: index)
        return Array(updated.prefix(maxEntries))
    }

    private func saveHistory(_ updated: [IPHistoryEntry]) throws {
        try writeJSON(updated, to: historyFileURL)
        history = updated
    }

    private func saveHistoryAndReport(_ updated: [IPHistoryEntry], report: StabilityReport?) throws {
        // Encode both before changing either file. Roll back the first replacement on
        // a second-file error. Two separate renames cannot guarantee crash atomicity.
        let rows = try Self.encodeJSON(updated)
        let latest = try Self.encodeJSON(report)
        let previous = try Self.encodeJSON(latestReport)
        try writeAtomicData(latest, to: latestReportFileURL)
        do {
            try writeAtomicData(rows, to: historyFileURL)
        } catch {
            do {
                try writeAtomicData(previous, to: latestReportFileURL)
            } catch {
                throw HistoryStoreError.writeFailed(L10n.text("storage.rollback"))
            }
            throw error
        }
        history = updated
        latestReport = report
    }

    private static func csvEscape(_ value: String) -> String {
        // Quoting alone does not stop spreadsheet formula evaluation.
        let ignored = CharacterSet.whitespacesAndNewlines.union(.controlCharacters)
        let first = value.unicodeScalars.first { !ignored.contains($0) }
        let raw = first.map { "=+-@＝＋－＠".unicodeScalars.contains($0) } == true ? "'" + value : value
        let needsQuoting = raw.rangeOfCharacter(from: CharacterSet(charactersIn: ",\"\n\r")) != nil
        guard needsQuoting else { return raw }
        let escaped = raw.replacingOccurrences(of: "\"", with: "\"\"")
        return "\"\(escaped)\""
    }

    private func ensureDirectoryExists(for fileURL: URL) throws {
        let dir = fileURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw HistoryStoreError.invalidDirectory(L10n.text("storage.inaccessible"))
        }
    }

    // Keep update preferences and timestamps separate from guard authorizations.
    // A missing or damaged file must never enable automatic GitHub requests.
    private var updateFile: URL { baseDirectory.appending(path: "updates.json") }

    func updatePreferences() -> UpdatePreferences {
        guard let data = try? Data(contentsOf: updateFile), data.count <= 4096 else { return .init() }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return (try? decoder.decode(UpdatePreferences.self, from: data)) ?? .init()
    }

    func saveUpdatePreferences(_ preferences: UpdatePreferences) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        try writeAtomicData(encoder.encode(preferences), to: updateFile)
    }

    private func writeJSON<T: Encodable>(_ value: T, to url: URL) throws {
        let data = try Self.encodeJSON(value)
        try writeAtomicData(data, to: url)
    }

    private func writeAtomicData(_ data: Data, to url: URL) throws {
        try ensureDirectoryExists(for: url)
        try Self.replacePrivately(data, at: url)
    }

    private static func replacePrivately(_ data: Data, at url: URL) throws {
        // mkstemp creates a private 0600 file before any sensitive bytes are written.
        let failure = HistoryStoreError.writeFailed(L10n.text("storage.unsafe"))
        let dir = url.deletingLastPathComponent()
        var path = Array(dir.appendingPathComponent(".shadowStable.XXXXXX").path.utf8CString)
        let fd = mkstemp(&path)
        guard fd >= 0 else { throw failure }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        do {
            try handle.write(contentsOf: data)
            try handle.close()
            guard rename(path, url.path) == 0 else { throw failure }
        } catch {
            unlink(path)
            throw failure
        }
    }

    private static func encodeJSON<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .custom { date, encoder in
            var container = encoder.singleValueContainer()
            let formatted = Date.ISO8601FormatStyle(includingFractionalSeconds: true).format(date)
            try container.encode(formatted)
        }
        do {
            return try encoder.encode(value)
        } catch {
            throw HistoryStoreError.encodingFailed(L10n.text("storage.record"))
        }
    }

    private static func readSettingsOrBackupCorrupt(
        from url: URL,
        warnings: inout [String]
    ) -> (settings: AppSettings?, failed: Bool) {
        guard FileManager.default.fileExists(atPath: url.path) else {
            return (nil, false)
        }
        guard let data = try? Data(contentsOf: url), !data.isEmpty else {
            let fileName = url.lastPathComponent
            AppLogger.store.error("Unreadable or empty settings file \(fileName, privacy: .public); refusing default target authorization")
            warnings.append(L10n.text("storage.reset", fileName))
            return (nil, true)
        }
        let decoded = readJSONOrBackupCorrupt(AppSettings.self, from: url, warnings: &warnings)
        return (decoded, decoded == nil)
    }

    private static func readJSONOrBackupCorrupt<T: Decodable>(
        _ type: T.Type,
        from url: URL,
        warnings: inout [String]
    ) -> T? {
        guard FileManager.default.fileExists(atPath: url.path) else {
            return nil
        }
        guard let data = try? Data(contentsOf: url), !data.isEmpty else {
            return nil
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let string = try container.decode(String.self)
            if let date = try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(string) {
                return date
            }
            if let date = try? Date.ISO8601FormatStyle(includingFractionalSeconds: false).parse(string) {
                return date
            }
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid ISO-8601 date string: \(string)"
            )
        }

        let status = type == AppSettings.self ? AppSettings.DecodeStatus() : nil
        if let status { decoder.userInfo[AppSettings.DecodeStatus.key] = status }
        let decoded = try? decoder.decode(type, from: data)
        if decoded == nil || status?.recovered == true {
            let backupName = backupCorruptedFile(data, at: url)
            let fileName = url.lastPathComponent
            AppLogger.store.error(
                "Corrupt JSON detected in \(fileName, privacy: .public); backed up as \(backupName ?? "none", privacy: .public)"
            )
            if let backupName {
                warnings.append(L10n.text("storage.backup", fileName, backupName))
            } else {
                warnings.append(L10n.text("storage.reset", fileName))
            }
        }
        return decoded
    }

    @discardableResult
    private static func backupCorruptedFile(_ data: Data, at url: URL) -> String? {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .current
        formatter.dateFormat = "yyyyMMdd_HHmmss"
        let stamp = formatter.string(from: Date()) + "_" + UUID().uuidString
        let stem = url.deletingPathExtension().lastPathComponent
        let ext = url.pathExtension
        let backupName = ext.isEmpty ? "\(stem).corrupt.\(stamp)" : "\(stem).corrupt.\(stamp).\(ext)"
        let backupURL = url.deletingLastPathComponent().appendingPathComponent(backupName, isDirectory: false)
        do {
            try replacePrivately(data, at: backupURL)
            return backupName
        } catch {
            return nil
        }
    }
}
