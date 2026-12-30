import Foundation
import Testing
@testable import ShadowStable

@Suite("History and baseline interactions")
@MainActor
struct HistoryInteractionTests {
    private struct OfflineProbe: QuickIPProbing, StabilityProbing {
        func fetchQuickIP() async -> QuickIPResult? { fatalError("Unexpected quick check") }
        func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
            fatalError("Unexpected full check")
        }
    }

    private func fixture(in directory: URL) async throws -> AppViewModel {
        let store = HistoryStore(baseDirectory: directory, maxEntries: 1)
        let settings = AppSettings(baselineIP: "192.0.2.1", passiveMonitoringEnabled: false,
                                   notifyOnIPChange: false, guardTargetApps: [])
        try await store.saveSettings(settings)
        let saved = try await store.recordReport(StabilityReport(
            timestamp: Date(), trigger: .manualClick,
            snapshot: IPSnapshot(ipv4: "192.0.2.2"), checks: [], overallVerdict: .caution,
            summary: "fixture", baselineIP: settings.baselineIP, ipChangedFromPrevious: false,
            matchesBaseline: false, durationMs: 1
        ))
        let probe = OfflineProbe()
        let model = AppViewModel(
            quickProbe: probe, stabilityProbe: probe, historyStore: store,
            passiveMonitor: PassiveMonitor(quickProbe: probe, stabilityProbe: probe, historyStore: store,
                                           enableSystemObservers: false),
            launchAtLoginManager: LaunchAtLoginManager(launchAgentsDirectory: directory),
            enableLaunchGateObserver: false
        )
        model.settings = settings
        model.historyEntries = [saved.entry]
        model.latestReport = saved.report
        return model
    }

    @Test("Deleting the final row leaves the full report available for an explicit clear")
    func clearReportWithoutRows() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let model = try await fixture(in: scratch.url)
        let entry = try #require(model.historyEntries.first)
        try await model.historyStore.deleteEntry(id: entry.id)
        model.historyEntries = await model.historyStore.getHistory()
        #expect(model.totalRecordsCount == 0)
        #expect(model.canClearHistory)
        await model.clearAllHistory()
        #expect(!model.canClearHistory)
        #expect(model.previousRecordedIP == nil)
        let reloaded = HistoryStore(baseDirectory: model.historyStore.baseDirectory)
        #expect(await reloaded.getLatestReport() == nil)
        #expect(await reloaded.lastRecordedIPv4() == nil)
        #expect(await reloaded.getSettings().baselineIP == "192.0.2.1")
        await model.shutdown()
    }

    @Test("Current baseline changes never rewrite a recorded comparison")
    func preserveComparison() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let model = try await fixture(in: scratch.url)
        let original = try #require(model.latestReport)
        #expect(model.liveMatchesBaseline == false)
        #expect(model.addAdditionalBaselineIP("192.0.2.2"))
        #expect(model.liveMatchesBaseline == true)
        #expect(model.latestReport == original)
        model.removeAdditionalBaselineIP("192.0.2.2")
        #expect(model.liveMatchesBaseline == false)
        #expect(model.latestReport == original)
        #expect(model.pinBaselineIP("192.0.2.2"))
        #expect(model.liveMatchesBaseline == true)
        #expect(model.latestReport == original)
        model.clearBaselineIP()
        #expect(model.liveMatchesBaseline == nil)
        #expect(model.latestReport == original)
        #expect(model.historyEntries.first?.matchesBaseline == false)
        await model.shutdown()
    }

    @Test("Saving a note closes its editor only after persistence succeeds")
    func saveNote() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let model = try await fixture(in: scratch.url)
        let entry = try #require(model.historyEntries.first)
        model.editingHistoryEntry = entry
        model.historyNoteDraft = "  updated  "
        try await model.updateHistoryNote(entryID: entry.id, note: model.historyNoteDraft)
        #expect(model.editingHistoryEntry == nil)
        #expect(model.historyNoteDraft.isEmpty)
        #expect(model.historyEntries.first?.note == "updated")
        let reloaded = HistoryStore(baseDirectory: model.historyStore.baseDirectory)
        #expect(await reloaded.getHistory().first?.note == "updated")
        try await model.updateHistoryNote(entryID: entry.id, note: nil)
        #expect(model.historyEntries.first?.note == nil)
        await model.shutdown()
    }

    @Test("Editing around service labels preserves the original text on disk and in CSV and JSON")
    func editSavedServiceNames() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let model = try await fixture(in: scratch.url)
        let row = try #require(model.historyEntries.first)
        let host = ProbeConstants.claudeAPIHost.uppercased()
        let raw = "📝 \(host) · 9 ms · \(ProbeConstants.claudeConsoleHost) · Claude API"
        try await model.updateHistoryNote(entryID: row.id, note: raw)
        let entry = try #require(model.historyEntries.first)
        model.beginEditingNote(entry)
        #expect(model.visibleHistoryNote == "📝 Claude API · 9 ms · \(L10n.text("service.console")) · Claude API")
        #expect(model.historyNoteDraft == raw)

        model.visibleHistoryNote = "早班 " + model.visibleHistoryNote
        model.visibleHistoryNote = model.visibleHistoryNote.replacingOccurrences(of: "9 ms", with: "12 ms")
        model.visibleHistoryNote += " ✅"
        let expected = "早班 📝 \(host) · 12 ms · \(ProbeConstants.claudeConsoleHost) · Claude API ✅"
        #expect(model.historyNoteDraft == expected)
        try await model.updateHistoryNote(entryID: row.id, note: model.historyNoteDraft)
        let store = HistoryStore(baseDirectory: model.historyStore.baseDirectory)
        let saved = try #require(await store.getHistory().first)
        #expect(saved.note == expected)
        #expect(saved.displayNote?.contains(host) == false)
        let csv = await store.exportCSV(entries: [saved])
        #expect(String(decoding: csv, as: UTF8.self).hasSuffix("," + expected + ",,\r\n"))
        let json = try await store.exportJSON()
        let rows = try #require(JSONSerialization.jsonObject(with: json) as? [[String: Any]])
        #expect(rows.first?["note"] as? String == expected)
        await model.shutdown()
    }

    @Test("Editing a label changes only that occurrence and a new literal label stays literal")
    func editServiceLabel() {
        let host = ProbeConstants.claudeAPIHost
        let original = "\(host) | Claude API | \(host.uppercased())"
        let edited = L10n.editingNote(original, visibleText: "Service | Claude API | Claude API")
        #expect(edited == "Service | Claude API | \(host.uppercased())")
        #expect(L10n.editingNote(edited, visibleText: "Service | Claude API") == "Service | Claude API")
        #expect(L10n.editingNote("\(host) | Claude API | end", visibleText: "Claude API | end") == "Claude API | end")
        #expect(L10n.editingNote("start | \(host) | Claude API", visibleText: "start | Claude API") == "start | " + host)
        #expect(L10n.editingNote(original, visibleText: "") == "")
        #expect(L10n.editingNote(host, visibleText: "Claude API v2") == host + " v2")
        #expect(L10n.editingNote(host, visibleText: "Claude CLI") == "Claude CLI")
        #expect(L10n.editingNote("text", visibleText: "Claude API") == "Claude API")
    }

    @Test("Editing local notes around all supported service labels retains spelling and Unicode")
    func preserveNoteFragments() {
        let name = String(ProbeConstants.claudeAPIHost.split(separator: ".")[1])
        for raw in [ProbeConstants.claudeAPIHost, ProbeConstants.claudeWebsiteHost,
                    ProbeConstants.claudeConsoleHost, GuardTargetApp.claudeDesktopID, name.capitalized] {
            let label = L10n.serviceText(raw)
            let original = "👨‍👩‍👧‍👦 \(raw)\n\(raw) 🎯"
            let visible = "👨‍👩‍👧‍👦 \(label)\n\(label) 🎯"
            #expect(L10n.editingNote(original, visibleText: visible) == original)
            #expect(L10n.editingNote(original, visibleText: "前缀 " + visible) == "前缀 " + original)
            #expect(L10n.editingNote(original, visibleText: visible + " 日本語") == original + " 日本語")
            #expect(L10n.editingNote(original, visibleText: "👨‍👩‍👧‍👦 \(label) — 東京 — \(label) 🎯") ==
                    "👨‍👩‍👧‍👦 \(raw) — 東京 — \(raw) 🎯")
        }
    }

    @Test("Both filtered and full exports disclose stored notes before the save panel is accepted")
    func exportNotice() {
        let warning = L10n.text("export.privacy")
        for scope in ["export.csvAll", "export.csvFiltered", "export.jsonAll", "export.jsonFiltered"] {
            let message = AppViewModel.historyExportMessage(scope: scope, count: 17)
            #expect(message.contains("17") && message.hasSuffix(warning))
        }
        for language in L10n.Language.allCases {
            let table = L10n.table(for: language)
            #expect(table["export.privacy"]?.contains("IP") == true)
        }
    }

    @Test("Check alerts can be created without reports, retried after a failed write and reset",
          arguments: [false, true])
    func alertSaveRetry(overlap: Bool) async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let model = try await fixture(in: scratch.url)
        let store = model.historyStore
        let rule = CheckAlertRule(warn: .mute, fail: .pin, overMS: 500)
        let key = "dns.udp_stun_leak"
        #expect(model.setCheckAlert(rule, for: key) == nil)
        model.hasBootstrapped = true
        await model.clearAllHistory()
        let stamp = model.passiveMonitor.revision.current
        #expect(model.latestReport == nil && model.historyEntries.isEmpty)
        #expect(model.setCheckAlert(rule, for: "local.system_proxy") == nil)
        let saved = store.baseDirectory.appendingPathComponent("original.json")
        try FileManager.default.moveItem(at: store.settingsFileURL, to: saved)
        try FileManager.default.createDirectory(at: store.settingsFileURL, withIntermediateDirectories: false)
        let failed = try #require(model.setCheckAlert(rule, for: key))
        if overlap { model.setIgnoreStripeDependencyWarning(true) }
        #expect(await failed.value == false)
        _ = await model.settingsSaveTask?.value
        #expect(model.settingsSaveFailed == overlap)
        #expect(model.settings.checkAlerts.isEmpty)
        #expect(await store.getSettings().checkAlerts.isEmpty)
        let placeholder = store.baseDirectory.appendingPathComponent("placeholder")
        try FileManager.default.moveItem(at: store.settingsFileURL, to: placeholder)
        try FileManager.default.moveItem(at: saved, to: store.settingsFileURL)
        if overlap {
            await model.retrySavingSettings()
            let retried = await store.getSettings()
            #expect(!model.settingsSaveFailed && retried.ignoreStripeDependencyWarning)
            #expect(retried.checkAlerts.isEmpty)
        }
        let retry = try #require(model.setCheckAlert(rule, for: key))
        #expect(await retry.value)
        let reloaded = HistoryStore(baseDirectory: store.baseDirectory)
        #expect(await reloaded.getSettings().checkAlerts == [key: rule])
        let reset = try #require(model.setCheckAlert(.init(), for: key))
        #expect(await reset.value)
        #expect(await store.getSettings().checkAlerts.isEmpty)
        #expect(model.passiveMonitor.revision.current == stamp)
        await model.shutdown()
    }

    @Test("A failed settings write keeps revocation effective until retry commits the current choice")
    func retryRevocation() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let model = try await fixture(in: scratch.url)
        let store = model.historyStore
        var initial = model.settings
        initial.guardTargetApps = GuardTargetApp.defaultTargets
        model.settings = try await store.saveSettings(initial)
        model.hasBootstrapped = true
        let saved = store.baseDirectory.appendingPathComponent("original.json")
        try FileManager.default.moveItem(at: store.settingsFileURL, to: saved)
        try FileManager.default.createDirectory(at: store.settingsFileURL, withIntermediateDirectories: false)
        model.applySettings(AppSettings(passiveMonitoringEnabled: false, notifyOnIPChange: false,
                                        guardTargetApps: []), updatePassiveMonitor: false)
        let attempt = try #require(model.settingsSaveTask)
        #expect(await attempt.value == false)
        #expect(model.settingsSaveFailed && !model.canExecuteManualEmergencyKill)
        #expect(await store.getSettings().enabledGuardTargets.count == 2)
        let stamp = model.passiveMonitor.revision.current
        let placeholder = store.baseDirectory.appendingPathComponent("placeholder")
        try FileManager.default.moveItem(at: store.settingsFileURL, to: placeholder)
        try FileManager.default.moveItem(at: saved, to: store.settingsFileURL)
        await model.retrySavingSettings()
        #expect(!model.settingsSaveFailed && !model.canExecuteManualEmergencyKill)
        #expect(model.passiveMonitor.revision.current == stamp)
        let reloaded = HistoryStore(baseDirectory: store.baseDirectory)
        #expect(await reloaded.getSettings().enabledGuardTargets.isEmpty)
        await model.shutdown()
    }

    @Test("Eviction or a failed write leaves notes editable without a success message",
          arguments: [true, false])
    func preserveDraft(evicted: Bool) async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let model = try await fixture(in: scratch.url)
        let store = model.historyStore
        let entry = try #require(model.historyEntries.first)
        model.editingHistoryEntry = entry
        model.historyNoteDraft = "unsaved"
        if evicted {
            try await store.appendEntry(IPHistoryEntry(timestamp: entry.timestamp.addingTimeInterval(1),
                trigger: .passiveIPChange, ipv4: "192.0.2.3", verdict: .ready))
        } else {
            let saved = store.baseDirectory.appendingPathComponent("saved.json")
            try FileManager.default.moveItem(at: store.historyFileURL, to: saved)
            try FileManager.default.createDirectory(at: store.historyFileURL, withIntermediateDirectories: false)
        }
        await #expect(throws: HistoryStoreError.self) {
            try await model.updateHistoryNote(entryID: entry.id, note: model.historyNoteDraft)
        }
        #expect(model.editingHistoryEntry == entry)
        #expect(model.historyNoteDraft == "unsaved")
        #expect(model.toastMessage == nil)
        #expect(await store.getHistory().first?.note != "unsaved")
        await model.shutdown()
    }
}
