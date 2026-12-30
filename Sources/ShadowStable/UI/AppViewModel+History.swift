import AppKit
import Foundation
import UniformTypeIdentifiers

// MARK: - History Operations, Exports, Diagnostics & Feedback

extension AppViewModel {
    public func resetHistoryFilters() {
        historyFilterMode = .all
        historyBaselineMismatchOnly = false
        historySearchText = ""
    }

    func beginEditingNote(_ entry: IPHistoryEntry) {
        historyNoteDraft = entry.note ?? ""
        editingHistoryEntry = entry
    }

    var visibleHistoryNote: String {
        get { L10n.serviceText(historyNoteDraft) }
        set { historyNoteDraft = L10n.editingNote(historyNoteDraft, visibleText: newValue) }
    }

    public func updateHistoryNote(entryID: UUID, note: String?) async throws {
        // A background check may have evicted the oldest row while its editor was open.
        guard try await historyStore.updateNote(for: entryID, note: note) != nil else {
            throw HistoryStoreError.entryMissing
        }
        historyEntries = await historyStore.getHistory()
        if editingHistoryEntry?.id == entryID {
            editingHistoryEntry = nil
            historyNoteDraft = ""
        }
        showToast(L10n.text("toast.note"), style: .success)
    }

    public func deleteHistoryEntry(id: UUID) {
        Task {
            do {
                await receiptSaveTask?.value
                try await historyStore.deleteEntry(id: id)
                historyEntries = await historyStore.getHistory()
                guardReceipts = await historyStore.guardReceipts()
                showToast(L10n.text("toast.deleted"), style: .info)
            } catch {
                showToast(L10n.text("toast.deleteFailed", error.localizedDescription), style: .error)
            }
        }
    }

    var canClearHistory: Bool { !historyEntries.isEmpty || latestReport != nil || !guardReceipts.isEmpty }

    // Keep at most one active write and a bounded batch behind it. All I/O
    // follows the signal sweep and is independent of the next guard decision.
    func queueReceipt(_ change: ReceiptChange) {
        let schedule = pendingReceipts.isEmpty
        if pendingReceipts.count == GuardReceipt.limit * 2 { pendingReceipts.removeFirst() }
        pendingReceipts.append(change)
        guard schedule else { return }
        let previous = receiptSaveTask
        receiptSaveTask = Task(priority: .utility) { [weak self] in
            await previous?.value
            guard let self else { return }
            let batch = self.pendingReceipts
            self.pendingReceipts.removeAll()
            do {
                self.guardReceipts = try await self.historyStore.applyReceipts(batch)
                // A later observation can be a no-op after a failed attempt write.
                // Keep the warning until an explicit clear.
            } catch {
                self.receiptSaveFailed = true
                self.lastErrorMessage = error.localizedDescription
            }
        }
    }

    public func clearAllHistory() async {
        cancelWarningReview()
        do {
            // Complete queued action records before clearing so they cannot reappear afterwards.
            await guardHistoryTask?.value
            await receiptSaveTask?.value
            try await historyStore.clearHistory()
            passiveStatus = await passiveMonitor.clearQuickHistory()
            guardReceipts = await historyStore.guardReceipts()
            receiptSaveFailed = false
            let state = await historyStore.loadAll()
            historyEntries = state.history
            latestReport = state.latestReport
            editingHistoryEntry = nil
            historyNoteDraft = ""
            notifyStatusBar()
            showToast(L10n.text("toast.historyRemoved"), style: .info)
        } catch {
            showToast(L10n.text("toast.clearFailed", error.localizedDescription), style: .error)
        }
    }

    static func historyExportMessage(scope: String, count: Int) -> String {
        L10n.text(scope, count) + "\n" + L10n.text("export.privacy")
    }

    public func exportHistoryCSV() {
        let rows = hasActiveHistoryFilters ? filteredHistoryEntries : historyEntries
        let panel = NSSavePanel()
        panel.title = L10n.text("export.csv")
        panel.message = Self.historyExportMessage(
            scope: hasActiveHistoryFilters ? "export.csvFiltered" : "export.csvAll", count: rows.count
        )
        panel.nameFieldStringValue = L10n.text("export.csvName", UIFormatters.fileTimestamp())
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let destinationURL = panel.url else { return }

        Task {
            do {
                try await historyStore.exportCSV(to: destinationURL, entries: rows)
                showToast(L10n.text("export.csvDone", rows.count), style: .success)
            } catch {
                showToast(L10n.text("export.csvError", error.localizedDescription), style: .error)
            }
        }
    }

    public func exportHistoryJSON() {
        let rows = hasActiveHistoryFilters ? filteredHistoryEntries : historyEntries
        let panel = NSSavePanel()
        panel.title = L10n.text("export.json")
        panel.message = Self.historyExportMessage(
            scope: hasActiveHistoryFilters ? "export.jsonFiltered" : "export.jsonAll", count: rows.count
        )
        panel.nameFieldStringValue = L10n.text("export.jsonName", UIFormatters.fileTimestamp())
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let destinationURL = panel.url else { return }

        Task {
            do {
                try await historyStore.exportJSON(to: destinationURL, entries: rows)
                showToast(L10n.text("export.jsonDone", rows.count), style: .success)
            } catch {
                showToast(L10n.text("export.jsonError", error.localizedDescription), style: .error)
            }
        }
    }

    public func openDataDirectory() {
        let dir = historyStore.baseDirectory
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        NSWorkspace.shared.open(dir)
    }

    /// Builds a privacy-safe diagnostic summary (masks exact egress IP octets, omits local usernames/paths).
    public func buildSanitizedDiagnosticSummary() -> String {
        let osVersion = ProcessInfo.processInfo.operatingSystemVersion
        var lines: [String] = [
            L10n.text("diagnostics.title"),
            L10n.text("diagnostics.system", ProbeConstants.diagnosticVersion, osVersion.majorVersion, osVersion.minorVersion),
            L10n.text(
                "diagnostics.network",
                passiveStatus.isRunning ? L10n.text("diagnostics.running", passiveStatus.intervalMinutes) : L10n.text("diagnostics.paused"),
                passiveStatus.networkSatisfied ? L10n.text("diagnostics.up") : L10n.text("diagnostics.down")
            ),
            L10n.text(
                "diagnostics.policy", settings.autoKillOnAnomalyEnabled, settings.allBaselineIPs.count,
                settings.allowedCountryCodes.count, settings.ignoreStripeDependencyWarning
            )
        ]

        if let report = latestReport {
            lines.append(contentsOf: Self.sanitizedReportLines(report))
        } else {
            lines.append(L10n.text("diagnostics.none"))
        }
        return lines.joined(separator: "\n")
    }

    // All report strings, including check identifiers and snapshot metadata, may
    // originate from a provider or an older file. Only emit typed fields and counts.
    static func sanitizedReportLines(_ report: StabilityReport) -> [String] {
        let counts = Dictionary(grouping: report.checks, by: \.status).mapValues(\.count)
        var lines = [
            L10n.text("diagnostics.latest", report.overallVerdict.shortLabel, report.durationMs),
            L10n.text("diagnostics.masked", maskIPv4(report.snapshot.ipv4)),
            L10n.text("diagnostics.counts", counts[.pass, default: 0], counts[.warn, default: 0], counts[.fail, default: 0], counts[.info, default: 0])
        ]
        for item in report.checks where item.status == .fail || item.status == .warn {
            lines.append("  [\(item.status.rawValue.uppercased())] \(item.category.rawValue)")
        }
        return lines
    }

    public func copySanitizedDiagnosticSummary() {
        let summary = buildSanitizedDiagnosticSummary()
        copyToClipboard(summary, label: L10n.text("diagnostics.label"), preview: L10n.text("clipboard.ready"))
    }

    internal static func maskIPv4(_ ip: String?) -> String {
        guard let ip, let octets = IPAddressValidator.ipv4Octets(ip) else {
            return L10n.text("common.none")
        }
        return "\(octets[0]).\(octets[1]).x.x"
    }

    /// Only fixed tokens and typed values cross this boundary, even for edited history files.
    static func localAIReport(_ report: StabilityReport?, history: [IPHistoryEntry]) -> String {
        func baseline(_ matches: Bool?) -> String {
            matches.map { String($0) } ?? "unknown"
        }

        var lines = ["source=raw_checks"]
        if let report {
            lines.append("latest verdict=\(report.overallVerdict.rawValue) baseline_match=\(baseline(report.matchesBaseline)) ip_changed=\(report.ipChangedFromPrevious)")
            // Emit only bundled keys. Preserve conflicting statuses without repeating rows.
            var checks: [String: Set<CheckStatus>] = [:]
            for item in report.checks where L10n.checkIDs.contains(item.id) {
                checks[item.id, default: []].insert(item.status)
            }
            for id in L10n.checkIDs.sorted() {
                guard let statuses = checks[id] else { continue }
                let values = CheckStatus.allCases.filter { statuses.contains($0) }.map(\.rawValue)
                lines.append("check \(id)=\(values.joined(separator: ","))")
            }
        } else {
            lines.append("latest=none")
        }

        let recent = history.indices.sorted { history[$0].timestamp > history[$1].timestamp }
            .prefix(20).map { history[$0] }
        lines.append("history order=newest_first count=\(recent.count)")
        if !recent.isEmpty {
            lines.append("trigger verdict baseline_match ip_changed")
            for entry in recent {
                lines.append("\(entry.trigger.rawValue) \(entry.verdict.rawValue) \(baseline(entry.matchesBaseline)) \(entry.ipChangedFromPrevious)")
            }
            let counts = OverallVerdict.allCases.map { verdict in
                "\(verdict.rawValue)=\(recent.lazy.filter { $0.verdict == verdict }.count)"
            }
            let mismatches = recent.lazy.filter { $0.matchesBaseline == false }.count
            let changes = recent.lazy.filter { $0.ipChangedFromPrevious }.count
            lines.append("totals \(counts.joined(separator: " ")) baseline_mismatches=\(mismatches) ip_changes=\(changes)")
        }
        return lines.joined(separator: "\n")
    }

    func saveLocalAIReport(_ preview: String) async throws -> Bool {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "shadowStable-diagnostics.txt"
        panel.allowedContentTypes = [.plainText]
        panel.message = L10n.text("ai.storage")
        let response: NSApplication.ModalResponse
        if let window = NSApp.keyWindow ?? NSApp.mainWindow {
            response = await panel.beginSheetModal(for: window.attachedSheet ?? window)
        } else {
            response = await panel.begin()
        }
        panel.orderOut(nil)
        if response == .cancel { return false }
        guard response == .OK, let url = panel.url else { throw CocoaError(.fileWriteUnknown) }
        try await historyStore.exportLocalAIReport(preview, to: url)
        showToast(L10n.text("ai.saved"), style: .success)
        return true
    }

    // MARK: - Clipboard & Toast

    public func copyToClipboard(_ value: String) {
        copyToClipboard(value, label: L10n.text("clipboard.data"))
    }

    public func copyToClipboard(_ value: String, label: String) {
        copyToClipboard(value, label: label, preview: value)
    }

    private func copyToClipboard(_ value: String, label: String, preview: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(value, forType: .string)
        showToast(L10n.text("clipboard.copied", label, preview), style: .success)
    }

    public func showToast(_ text: String, style: ToastMessage.Style = .info) {
        let toast = ToastMessage(text: text, style: style)
        toastMessage = toast
        toastDismissTask?.cancel()
        toastDismissTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_600_000_000)
            guard !Task.isCancelled, let self else { return }
            if self.toastMessage?.id == toast.id {
                self.toastMessage = nil
            }
        }
    }
}
