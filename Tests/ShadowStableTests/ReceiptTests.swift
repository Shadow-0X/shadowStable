import Foundation
import Testing
@testable import ShadowStable

@Suite("Durable action receipts")
@MainActor
struct ReceiptTests {
    @Test("Actual guard attempts survive restart and remain separate from raw process details and exports",
          arguments: ["exited", "unknown", "untracked", "failed", "noTarget"])
    func persisted(_ mode: String) async throws {
        try await withTempDirectory { dir in
            let pid: Int32 = 7112
            let allowed = "192.0.2.25"
            let changed = "203.0.113.5"
            let sample = QuickIPResult(ipv4: changed, source: "fixture")
            let backend = FakeProcesses(mode == "noTarget" ? [] : [desktopProcess(pid, start: mode == "untracked" ? 0 : 123)],
                failures: mode == "failed" ? [pid] : [], exits: [pid: [mode == "unknown" ? .unknown : .exited]])
            let vm = try await testViewModel(dir: dir,
                settings: .init(baselineIP: allowed, passiveMonitoringEnabled: false,
                                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: MockQuickIPProbe(results: [sample]), full: MockStabilityProbe(nextIPv4: changed), backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            await vm.guardObservationTask?.value
            await vm.shutdown()
            let reopened = HistoryStore(baseDirectory: dir)
            let receipts = await reopened.guardReceipts()
            let history = await reopened.getHistory()
            let file = dir.appending(path: "receipts.json")
            if mode == "noTarget" {
                #expect(backend.attempts.isEmpty && receipts.isEmpty)
                #expect(!FileManager.default.fileExists(atPath: file.path))
                #expect(history.first?.guardActionID == nil)
                return
            }
            #expect(backend.attempts == [pid])
            #expect(receipts.count == 1)
            let result = try #require(receipts.first)
            #expect(result.reason == .address && result.id == vm.lastGuardAction?.id)
            #expect(history.first?.guardActionID == result.id)
            #expect(result.requestAt >= result.decisionAt)
            let decision = try #require(result.decisionMS)
            let request = try #require(result.requestMS)
            #expect(request >= decision)
            #expect(result.failed == (mode == "failed" ? 1 : 0))
            #expect(result.sent == (mode == "failed" ? 0 : 1))
            #expect(result.hasFinalObservation == (mode == "exited" || mode == "unknown"))
            if mode == "exited" {
                #expect(result.confirmed == 1)
                #expect(try #require(result.exitMS) >= request)
                #expect(result.confirmedAt != nil)
            } else {
                #expect(result.confirmed == 0 && result.exitMS == nil && result.confirmedAt == nil)
            }
            let data = try String(contentsOf: file, encoding: .utf8)
            for token in [allowed, changed, "pid", "Claude", "fixture", "/Applications", "startTimeMicros"] {
                #expect(!data.contains(token))
            }
            let json = String(decoding: try await reopened.exportJSON(), as: UTF8.self)
            #expect(!json.contains("guardActionID") && !json.contains("requestMS") && !json.contains(result.id.uuidString))
            let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
            #expect(attributes[.posixPermissions] as? Int == 0o600)
            let entry = try #require(history.first)
            try await reopened.deleteEntry(id: entry.id)
            #expect(await reopened.guardReceipts().isEmpty)
            if let late = vm.lastGuardObservation {
                #expect(try await reopened.applyReceipts([.observation(late)]).isEmpty)
            }
        }
    }

    @Test("A launch receipt without an observation is distinct from a completed zero or partial count")
    func launchReceiptEvidence() throws {
        let instant = ContinuousClock.now
        let targets = (1...11).map { TerminatedAppInfo(displayName: "Fixture", pid: Int32(7100 + $0), matchRule: "fixture") }
        let record = GuardActionRecord(reason: "fixture", trigger: .launchGate, terminatedApps: targets, checkedTargetsCount: 1)
        let signals = GuardSignals(firstAttempt: instant)
        func attempt(_ origin: GuardCheckStart?) throws -> GuardReceipt {
            try #require(GuardReceipt(record: record, reason: .risk, signals: signals,
                                      origin: origin, decision: instant, at: Date()))
        }
        func legacy(_ receipt: GuardReceipt) throws -> GuardReceipt {
            let data = try JSONEncoder().encode(receipt)
            var object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
            object.removeValue(forKey: "observationFinished")
            return try JSONDecoder().decode(GuardReceipt.self, from: JSONSerialization.data(withJSONObject: object))
        }

        let noCheck = try legacy(attempt(nil))
        #expect(noCheck.valid && noCheck.sent == 11 && noCheck.failed == 0 && noCheck.confirmed == 0)
        #expect(ReceiptDetails(receipt: noCheck).outcome == L10n.text("ui.receipt.sentCount", 11)
                + " · " + L10n.text("ui.receipt.noCheck"))

        let initial = try attempt(GuardCheckStart(.launchGate, at: instant))
        for receipt in [initial, try legacy(initial)] {
            #expect(!receipt.hasFinalObservation && receipt.confirmedAt == nil)
            #expect(ReceiptDetails(receipt: receipt).outcome.contains(L10n.text("receipts.noResult")))
        }
        for count in [0, 3, 11] {
            var receipt = initial
            receipt.finish(.init(actionID: record.id, trigger: .launchGate, decisionMS: 0, signalMS: 0,
                                 exitMS: count == 11 ? 15 : nil, sentCount: 11, failedCount: 0,
                                 confirmedCount: count, finished: true))
            #expect(receipt.valid && receipt.hasFinalObservation)
            #expect((receipt.confirmedAt != nil) == (count == 11))
            let outcome = ReceiptDetails(receipt: receipt).outcome
            #expect(!outcome.contains(L10n.text("receipts.noResult")))
            if count < 11 {
                #expect(outcome.contains(L10n.text("ui.receipt.unconfirmed", 11 - count)))
                #expect(outcome.contains(L10n.text("ui.receipt.finished")))
            }
            let old = try legacy(receipt)
            if count > 0 {
                #expect(outcome.contains(L10n.text("ui.receipt.confirmed", count)))
                #expect(ReceiptDetails(receipt: old).outcome == outcome)
            } else {
                #expect(!old.hasFinalObservation)
            }
        }
    }

    @Test("Manual signal delivery with no observation never invents a check duration or exit")
    func manual() async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(7113)])
            let vm = try await testViewModel(dir: dir, settings: .init(passiveMonitoringEnabled: false, notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: []), full: MockStabilityProbe(nextIPv4: "192.0.2.4"), backend: backend)
            vm.executeManualEmergencyKill(try #require(vm.manualQuitRequest))
            await vm.receiptSaveTask?.value
            let saved = try #require(vm.guardReceipts.first)
            #expect(saved.reason == .manual && saved.sent == 1 && saved.failed == 0)
            #expect(saved.decisionMS == nil && saved.requestMS == nil && saved.exitMS == nil)
            #expect(saved.confirmed == 0 && vm.canClearHistory)
            #expect(vm.historyEntries.isEmpty && vm.latestReport == nil)
            await vm.clearAllHistory()
            #expect(!vm.canClearHistory)
            #expect(await HistoryStore(baseDirectory: dir).guardReceipts().isEmpty)
            await vm.shutdown()
        }
    }

    @Test("A standalone action stays linked locally, is private in exports and is removed with its timeline row")
    func immediate() async throws {
        try await withTempDirectory { dir in
            let vm = try await testViewModel(dir: dir,
                settings: .init(passiveMonitoringEnabled: false, notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: []), full: MockStabilityProbe(nextIPv4: "192.0.2.4"),
                backend: FakeProcesses([desktopProcess(7120)]))
            vm.executeManualEmergencyKill(try #require(vm.manualQuitRequest))
            let record = try #require(vm.lastGuardAction)
            for _ in 0..<2 {
                vm.recordImmediateAction(record, settings: vm.settings, previousIP: nil)
                await vm.guardHistoryTask?.value
            }
            await vm.shutdown()
            let store = HistoryStore(baseDirectory: dir)
            let history = await store.getHistory()
            let item = try #require(history.first)
            #expect(history.count == 1 && item.id != record.id && item.guardActionID == record.id)
            #expect(await store.guardReceipts().first?.id == record.id)
            let json = String(decoding: try await store.exportJSON(), as: UTF8.self)
            #expect(json.contains(item.id.uuidString))
            #expect(!json.contains(record.id.uuidString) && !json.contains("guardActionID"))
            try await store.deleteEntry(id: item.id)
            #expect(await store.guardReceipts().isEmpty)
        }
    }

    @Test("A missing action cannot turn a late observation into a successful retry")
    func failedSave() async throws {
        try await withTempDirectory { dir in
            let vm = try await testViewModel(dir: dir,
                settings: .init(passiveMonitoringEnabled: false, notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: []), full: MockStabilityProbe(nextIPv4: "192.0.2.4"),
                backend: FakeProcesses([desktopProcess(7121)]))
            try FileManager.default.createDirectory(at: dir.appending(path: "receipts.json"),
                                                    withIntermediateDirectories: false)
            vm.executeManualEmergencyKill(try #require(vm.manualQuitRequest))
            await vm.receiptSaveTask?.value
            #expect(vm.receiptSaveFailed && vm.guardReceipts.isEmpty)
            let record = try #require(vm.lastGuardAction)
            vm.queueReceipt(.observation(.init(actionID: record.id, trigger: record.trigger,
                decisionMS: 0, signalMS: 1, exitMS: 2, sentCount: 1, failedCount: 0,
                confirmedCount: 1, finished: true)))
            await vm.receiptSaveTask?.value
            #expect(vm.receiptSaveFailed && vm.guardReceipts.isEmpty)
            await vm.shutdown()
        }
    }

    @Test("A failed clear preserves the recorded action and report together", arguments: ["history.json", "receipts.json"])
    func failedClear(_ path: String) async throws {
        try await withTempDirectory { dir in
            let vm = try await testViewModel(dir: dir,
                settings: .init(passiveMonitoringEnabled: false, notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: []), full: MockStabilityProbe(nextIPv4: "192.0.2.4"),
                backend: FakeProcesses([desktopProcess(7122)]), recordedIP: "192.0.2.4")
            vm.executeManualEmergencyKill(try #require(vm.manualQuitRequest))
            await vm.shutdown()
            let store = vm.historyStore
            let original = await store.loadAll()
            let receipts = await store.guardReceipts()
            #expect(receipts.count == 1 && original.history.count == 1)
            // Compare the on-disk ISO 8601 representation with its original
            // bytes as well as decoding both sides at the persisted precision.
            let receiptURL = dir.appending(path: "receipts.json")
            let originalBytes = try Data(contentsOf: receiptURL)
            let persisted = await HistoryStore(baseDirectory: dir).guardReceipts()
            #expect(persisted.map(\.id) == receipts.map(\.id))
            let url = dir.appending(path: path)
            try FileManager.default.moveItem(at: url, to: dir.appending(path: "saved"))
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
            await #expect(throws: HistoryStoreError.self) { try await store.clearHistory() }
            #expect(await store.getHistory() == original.history)
            #expect(await store.getLatestReport() == original.latestReport)
            #expect(await store.guardReceipts() == receipts)
            if path == "history.json" {
                #expect(try Data(contentsOf: receiptURL) == originalBytes)
                #expect(await HistoryStore(baseDirectory: dir).guardReceipts() == persisted)
            }
        }
    }

    @Test("Retention is bounded and late observations cannot revive cleared receipts or confirm a different action")
    func retention() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            let instant = ContinuousClock.now
            let origin = GuardCheckStart(.passiveNetworkChange, at: instant)
            let target = TerminatedAppInfo(displayName: "Fixture", pid: 7001, matchRule: "fixture")
            var attempts: [ReceiptChange] = []
            for index in 0..<(GuardReceipt.limit + 5) {
                let record = GuardActionRecord(reason: "fixture", trigger: .passiveNetworkChange,
                                               terminatedApps: [target], checkedTargetsCount: 1)
                let receipt = try #require(GuardReceipt(record: record, reason: .risk,
                    signals: GuardSignals(firstAttempt: instant + .milliseconds(9)), origin: origin,
                    decision: instant, at: Date(timeIntervalSince1970: Double(index))))
                attempts.append(.attempt(receipt))
            }
            let saved = try await store.applyReceipts(attempts)
            #expect(saved.count == GuardReceipt.limit)
            #expect(saved.last?.decisionAt == Date(timeIntervalSince1970: 5))
            let first = try #require(saved.first)
            let confirmation = GuardObservation(actionID: first.id, trigger: .passiveNetworkChange,
                decisionMS: 0, signalMS: 10, exitMS: 52, sentCount: 1, failedCount: 0, confirmedCount: 1, finished: true)
            let final = try await store.applyReceipts([.observation(confirmation)])
            #expect(final.filter { $0.confirmed == 1 }.map(\.id) == [first.id])
            try await store.clearHistory()
            #expect(try await store.applyReceipts([.observation(confirmation)]).isEmpty)
            #expect(await HistoryStore(baseDirectory: dir).guardReceipts().isEmpty)
        }
    }
}
