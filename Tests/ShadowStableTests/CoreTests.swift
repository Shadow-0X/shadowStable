import AppKit
import Darwin
import Foundation
import Testing
import os
@testable import ShadowStable

// MARK: - Test Mocks

func desktopProcess(_ pid: Int32, start: UInt64 = 1) -> RunningProcessSnapshot {
    RunningProcessSnapshot(pid: pid, parentPID: 1, uid: 501,
                           executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
                           bundleIdentifier: GuardTargetApp.claudeDesktopID,
                           appBundlePath: "/Applications/Claude.app", startTimeMicros: start)
}

final class FakeProcesses: ProcessControlBackend {
    let currentPID: Int32 = 9000
    let currentUID: UInt32 = 501
    private struct State {
        var running: [RunningProcessSnapshot] = []
        var attempts: [Int32] = []
        var enumerations = 0
        var nextScanGate: DispatchSemaphore?
        var identityChecks: [Int32] = []
        var exits: [Int32: [ProcessInstanceState]] = [:]
        var queries: [(pid: Int32, start: UInt64, attempts: Int)] = []
    }
    private let state = OSAllocatedUnfairLock(initialState: State())
    let failures: Set<Int32>
    let holdFirstSignal = OSAllocatedUnfairLock(initialState: false)
    let completeSignal = DispatchSemaphore(value: 0)

    init(_ running: [RunningProcessSnapshot] = [], failures: Set<Int32> = [],
         exits: [Int32: [ProcessInstanceState]] = [:]) {
        self.failures = failures
        self.processes = running
        state.withLock { $0.exits = exits }
    }

    var killedPIDs: [Int32] { state.withLock { $0.attempts.filter { !failures.contains($0) } } }
    var attempts: [Int32] { state.withLock { $0.attempts } }
    var enumerations: Int { state.withLock { $0.enumerations } }
    var identityChecks: [Int32] { state.withLock { $0.identityChecks } }
    var queries: [(pid: Int32, start: UInt64, attempts: Int)] { state.withLock { $0.queries } }
    var processes: [RunningProcessSnapshot] {
        get { state.withLock { $0.running } }
        set { state.withLock { $0.running = newValue } }
    }

    func holdNextScan(until gate: DispatchSemaphore) {
        state.withLock { $0.nextScanGate = gate }
    }

    func listUserProcesses() -> [RunningProcessSnapshot] {
        let (processes, gate) = state.withLock {
            $0.enumerations += 1
            let gate = $0.nextScanGate
            $0.nextScanGate = nil
            return ($0.running, gate)
        }
        // Only the launch snapshot waits. The periodic sampler needs its own scan.
        if let gate, gate.wait(timeout: .now() + 4) == .timedOut {
            Issue.record("Timed out waiting to return the launch snapshot")
        }
        return processes
    }

    func isRunningInstance(_ expected: RunningProcessSnapshot) -> Bool {
        state.withLock {
            $0.identityChecks.append(expected.pid)
            return $0.running.contains(expected)
        }
    }
    func instanceState(pid: Int32, startTimeMicros: UInt64) -> ProcessInstanceState {
        state.withLock { state in
            state.queries.append((pid, startTimeMicros, state.attempts.count))
            guard let next = state.exits[pid]?.first else { return .exited }
            if state.exits[pid, default: []].count > 1 { state.exits[pid]?.removeFirst() }
            return next
        }
    }

    func forceTerminate(pid: Int32, bundleIdentifier: String?) -> Bool {
        let first = state.withLock {
            $0.attempts.append(pid)
            if !failures.contains(pid) { $0.running.removeAll { $0.pid == pid } }
            return $0.attempts.count == 1
        }
        if first && holdFirstSignal.withLock({ $0 }) {
            _ = completeSignal.wait(timeout: .now() + 4)
        }
        return !failures.contains(pid)
    }
}

actor ProbeGate {
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var opened = false
    var count: Int { waiters.count }

    func wait() async {
        guard !opened else { return }
        await withCheckedContinuation { waiters.append($0) }
    }

    func open() {
        opened = true
        for waiter in waiters { waiter.resume() }
        waiters = []
    }
}

private struct HeldFullProbe: StabilityProbing {
    let gate: ProbeGate
    let report: StabilityReport
    func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
        await gate.wait()
        return report
    }
}

private actor GuardReviewProbe: StabilityProbing {
    let gate = ProbeGate()
    private let reports: [StabilityReport]
    private let holdAt: Int
    private(set) var calls = 0
    private(set) var heldReportReturned = false

    init(_ reports: [StabilityReport], holdAt: Int) {
        self.reports = reports
        self.holdAt = holdAt
    }

    func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
        calls += 1
        let index = calls - 1
        if calls == holdAt {
            await gate.wait()
            heldReportReturned = true
        }
        return reports[min(index, reports.count - 1)]
    }
}

private func guardReview(_ ip: String, trigger: RecordTrigger, leak: Bool) -> StabilityReport {
    let checks = leak ? [CheckItemResult(id: "dns.a_record_leak", category: .dnsAndLeak,
        title: "DNS", status: .fail, value: "fixture")] : []
    return StabilityReport(trigger: trigger, snapshot: IPSnapshot(ipv4: ip, countryCode: "US"),
        checks: checks, overallVerdict: leak ? .blocked : .ready, summary: "fixture",
        baselineIP: ip, ipChangedFromPrevious: false, matchesBaseline: true, durationMs: 1)
}

private struct HeldReadyReports: StabilityProbing {
    let gate = ProbeGate()
    let probe = MockStabilityProbe(nextIPv4: "192.0.2.11")
    func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
        let report = await probe.runFullCheck(trigger: trigger, baselineIP: baselineIP, previousIP: previousIP)
        if trigger == .manualClick { await gate.wait() }
        return report
    }
}

private struct HeldConfirmation: QuickIPProbing {
    let gate: ProbeGate
    func fetchQuickIP() async -> QuickIPResult? { QuickIPResult(ipv4: "203.0.113.44", loc: "JP", source: "mock") }
    func fetchClaudeTraceQuickIP() async -> QuickIPResult? {
        await gate.wait()
        return await fetchQuickIP()
    }
}

@MainActor
func eventually(_ condition: @MainActor () async -> Bool) async -> Bool {
    let end = ContinuousClock.now + .seconds(2)
    while ContinuousClock.now < end {
        if await condition() { return true }
        try? await Task.sleep(for: .milliseconds(5))
    }
    return false
}

@MainActor
func testViewModel(dir: URL, settings: AppSettings?,
                           quick: any QuickIPProbing, full: any StabilityProbing,
                           backend: any ProcessControlBackend, recordedIP: String? = nil,
                           timerIntervalOverrideSeconds: TimeInterval? = nil,
                           bootstrap: Bool = true) async throws -> AppViewModel {
    let store = HistoryStore(baseDirectory: dir)
    if let settings { _ = try await store.saveSettings(settings) }
    if let recordedIP { _ = try await store.recordReport(makeReport(ipv4: recordedIP)) }
    let monitor = PassiveMonitor(quickProbe: quick, stabilityProbe: full, historyStore: store,
                                 timerIntervalOverrideSeconds: timerIntervalOverrideSeconds,
                                 enableSystemObservers: false)
    let vm = AppViewModel(quickProbe: quick, stabilityProbe: full, historyStore: store,
                          passiveMonitor: monitor, launchAtLoginManager: LaunchAtLoginManager(launchAgentsDirectory: dir),
                          processGuard: ProcessGuardManager(backend: backend), enableLaunchGateObserver: false)
    if bootstrap { await vm.bootstrap() }
    return vm
}

actor MockQuickIPProbe: QuickIPProbing {
    private var nextResults: [QuickIPResult?]
    private var nextClaudeConfirmResults: [QuickIPResult?]?
    private var fallbackResult: QuickIPResult?
    private(set) var callCount: Int = 0
    private(set) var guardCalls = 0
    private(set) var claudeConfirmCallCount: Int = 0

    init(
        results: [QuickIPResult?],
        claudeConfirmResults: [QuickIPResult?]? = nil,
        fallback: QuickIPResult? = nil
    ) {
        self.nextResults = results
        self.nextClaudeConfirmResults = claudeConfirmResults
        self.fallbackResult = fallback
    }

    func fetchQuickIP() async -> QuickIPResult? {
        callCount += 1
        if !nextResults.isEmpty {
            return nextResults.removeFirst()
        }
        return fallbackResult
    }

    func fetchGuardQuickIP() async -> QuickIPResult? {
        guardCalls += 1
        return await fetchQuickIP()
    }

    func fetchClaudeTraceQuickIP() async -> QuickIPResult? {
        claudeConfirmCallCount += 1
        if var confirms = nextClaudeConfirmResults, !confirms.isEmpty {
            let item = confirms.removeFirst()
            nextClaudeConfirmResults = confirms
            return item
        }
        return await fetchQuickIP()
    }
}

actor MockStabilityProbe: StabilityProbing {
    struct Call: Sendable, Equatable {
        let trigger: RecordTrigger
        let baselineIP: String?
        let previousIP: String?
    }

    private(set) var calls: [Call] = []
    private var nextIPv4: String
    private var nextColo: String?

    init(nextIPv4: String, nextColo: String? = "SJC") {
        self.nextIPv4 = nextIPv4
        self.nextColo = nextColo
    }

    func runFullCheck(
        trigger: RecordTrigger,
        baselineIP: String?,
        previousIP: String?
    ) async -> StabilityReport {
        calls.append(Call(trigger: trigger, baselineIP: baselineIP, previousIP: previousIP))
        let snapshot = IPSnapshot(
            ipv4: nextIPv4,
            ipv6: nil,
            asn: "AS64501",
            org: "Example Telecom, Inc.",
            country: "US",
            region: "California",
            city: "San Jose",
            timezone: "America/Los_Angeles",
            cloudflareColo: nextColo,
            ipType: "ISP",
            riskScore: 4.0,
            riskLabel: "低风险",
            rawSource: "mock"
        )
        let checks = [
            CheckItemResult(
                id: "ip.ipv4",
                category: .ipIdentity,
                title: "出口 IPv4",
                status: .pass,
                value: nextIPv4,
                detail: "Mock full check",
                latencyMs: 32
            )
        ]
        return StabilityReport(
            trigger: trigger,
            snapshot: snapshot,
            checks: checks,
            overallVerdict: .ready,
            summary: "模拟检测完成：出口 \(nextIPv4)",
            baselineIP: baselineIP,
            previousIP: previousIP,
            ipChangedFromPrevious: StabilityReport.computeIPChange(
                currentIP: nextIPv4,
                previousIP: previousIP
            ),
            matchesBaseline: StabilityReport.computeMatchesBaseline(
                currentIP: nextIPv4,
                baselineIP: baselineIP
            ),
            durationMs: 120
        )
    }
}

private actor EventRecorder {
    private(set) var events: [PassiveCheckEvent] = []

    func record(_ event: PassiveCheckEvent) {
        events.append(event)
    }
}

// MARK: - Helpers

/// Only the directory exclusively created by this test can be removed.
struct TestDirectory {
    let url = FileManager.default.temporaryDirectory
        .appendingPathComponent("ShadowStableTests-\(UUID().uuidString)", isDirectory: true)

    init() throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
    }

    func finish() {
        do { try FileManager.default.removeItem(at: url) }
        catch { Issue.record(error) }
    }
}

func withTempDirectory(isolation: isolated (any Actor)? = #isolation, _ body: (URL) async throws -> Void) async throws {
    let scratch = try TestDirectory()
    defer { scratch.finish() }
    let dir = scratch.url
    try await body(dir)
}

func makeReport(
    ipv4: String?,
    trigger: RecordTrigger = .manualClick,
    verdict: OverallVerdict = .ready,
    timestamp: Date = Date(),
    org: String? = "Example Telecom, Inc.",
    colo: String? = "SJC",
    baselineIP: String? = nil,
    previousIP: String? = nil
) -> StabilityReport {
    let snapshot = IPSnapshot(
        ipv4: ipv4,
        ipv6: nil,
        asn: "AS64501",
        org: org,
        country: "United States",
        region: "California",
        city: "San Jose",
        timezone: "America/Los_Angeles",
        cloudflareColo: colo,
        ipType: "ISP",
        riskScore: 3.5,
        riskLabel: "纯净",
        rawSource: "test"
    )
    return StabilityReport(
        timestamp: timestamp,
        trigger: trigger,
        snapshot: snapshot,
        checks: [
            CheckItemResult(
                id: "claude.reachability",
                category: .claudeReachability,
                title: "Claude 连通性",
                status: .pass,
                value: "HTTP 200",
                detail: "OK",
                latencyMs: 85
            )
        ],
        overallVerdict: verdict,
        summary: "检测通过",
        baselineIP: baselineIP,
        previousIP: previousIP,
        ipChangedFromPrevious: StabilityReport.computeIPChange(
            currentIP: ipv4,
            previousIP: previousIP
        ),
        matchesBaseline: StabilityReport.computeMatchesBaseline(
            currentIP: ipv4,
            baselineIP: baselineIP
        ),
        durationMs: 210
    )
}

// MARK: - Core Unit Tests

@Suite("ShadowStable Core Tests")
struct CoreTests {

    @Test("Model display names, passive classification, and IP comparison helpers")
    func modelsDisplayNamesAndComparisons() {
        #expect(RecordTrigger.appOpen.displayName == expectedTranslation("打开应用", "開啟應用程式", "Открытие", "App opened"))
        #expect(RecordTrigger.manualClick.displayName == expectedTranslation("手动点击", "手動檢測", "Вручную", "Manual"))
        #expect(RecordTrigger.passiveIPChange.displayName == expectedTranslation("被动·IP变化", "被動·IP變化", "Смена IP", "IP change"))
        #expect(RecordTrigger.passiveNetworkChange.displayName == expectedTranslation("被动·网络变化", "被動·網路變化", "Смена сети", "Network change"))
        #expect(RecordTrigger.passiveWake.displayName == expectedTranslation("被动·休眠唤醒", "被動·休眠喚醒", "Выход из сна", "Wake"))
        #expect(RecordTrigger.launchGate.displayName == expectedTranslation("熔断门禁", "熔斷門禁", "Перезапуск", "Relaunch"))

        #expect(!RecordTrigger.appOpen.isPassive)
        #expect(!RecordTrigger.manualClick.isPassive)
        #expect(RecordTrigger.passiveIPChange.isPassive)
        #expect(RecordTrigger.passiveNetworkChange.isPassive)
        #expect(RecordTrigger.passiveWake.isPassive)

        #expect(CheckCategory.ipIdentity.displayName == expectedTranslation("IP 与出口", "IP 與出口", "IP и маршрутизация", "IP and routing"))
        #expect(CheckCategory.reputation.displayName == expectedTranslation("纯净度与风控", "純淨度與風險控管", "Репутация IP и риски", "IP reputation and risk"))
        #expect(CheckCategory.dnsAndLeak.displayName == expectedTranslation("DNS 与泄漏", "DNS 與洩漏", "DNS и утечки", "DNS and leaks"))
        #expect(CheckCategory.claudeReachability.displayName == expectedTranslation("Claude 连通性", "Claude 連通性", "Доступ к Claude", "Claude connectivity"))
        #expect(CheckCategory.localEnv.displayName == expectedTranslation(
            "本机隔离与环境", "本機隔離與環境",
            "Локальная среда и изоляция", "Local environment and isolation"
        ))

        #expect(OverallVerdict.ready.displayName == expectedTranslation("检测通过", "檢測通過", "Проверка пройдена", "Checks passed"))
        #expect(OverallVerdict.caution.displayName == expectedTranslation("需留意提示", "需留意提示", "Обратите внимание", "Review warnings"))
        #expect(OverallVerdict.blocked.displayName == expectedTranslation(
            "存在风险 · 建议先排查", "存在風險 · 建議先排查",
            "Обнаружен риск · Проверьте сеть", "Risk detected · Investigate first"
        ))

        #expect(!StabilityReport.computeIPChange(currentIP: "192.0.2.69", previousIP: nil))
        #expect(!StabilityReport.computeIPChange(currentIP: " 192.0.2.69 ", previousIP: "192.0.2.69"))
        #expect(StabilityReport.computeIPChange(currentIP: "203.0.113.10", previousIP: "192.0.2.69"))

        #expect(StabilityReport.computeMatchesBaseline(currentIP: "192.0.2.69", baselineIP: nil) == nil)
        #expect(StabilityReport.computeMatchesBaseline(currentIP: nil, baselineIP: "192.0.2.69") == nil)
        #expect(StabilityReport.computeMatchesBaseline(currentIP: "192.0.2.69", baselineIP: "192.0.2.69") == true)
        #expect(StabilityReport.computeMatchesBaseline(currentIP: "203.0.113.10", baselineIP: "192.0.2.69") == false)
    }

    @Test("Display rules match only the selected result or a measured duration above the threshold")
    func checkAlertActions() throws {
        #expect(L10n.checkIDs.count == 22)
        func item(_ status: CheckStatus, _ duration: Int? = nil) -> CheckItemResult {
            .init(id: "dns.udp_stun_leak", category: .dnsAndLeak, title: "UDP", status: status,
                  value: "fixture", latencyMs: duration)
        }
        var rule = CheckAlertRule(info: .mute, warn: .pin, fail: .normal, overMS: 200)
        #expect(rule.action(for: item(.pass)) == .normal)
        #expect(rule.action(for: item(.pass, 200)) == .normal)
        #expect(rule.action(for: item(.pass, 201)) == .pin)
        #expect(rule.action(for: item(.warn)) == .pin)
        #expect(rule.action(for: item(.info, 201)) == .mute)
        #expect(rule.action(for: item(.fail)) == .normal)
        rule = CheckAlertRule(fail: .mute)
        #expect(rule.action(for: item(.fail)) == .mute)
        #expect(rule.action(for: item(.info)) == .normal)
        #expect(rule.action(for: item(.warn)) == .normal)
        #expect(!CheckAlertRule(overMS: 0).valid && !CheckAlertRule(overMS: 60001).valid)
        #expect(CheckAlertRule(overMS: 1).valid && CheckAlertRule(overMS: 60000).valid)

        let failed = item(.fail)
        let report = StabilityReport(trigger: .manualClick, snapshot: IPSnapshot(ipv4: "192.0.2.12"),
                                     checks: [failed], overallVerdict: .blocked, summary: "fixture",
                                     ipChangedFromPrevious: false, matchesBaseline: nil, durationMs: 100)
        var settings = AppSettings(autoKillOnAnomalyEnabled: true)
        let before = GuardPolicyEvaluator.triggerReason(for: report, settings: settings)
        settings.checkAlerts[failed.id] = rule
        #expect(before != nil && GuardPolicyEvaluator.triggerReason(for: report, settings: settings) == before)
        #expect(report.toHistoryEntry().verdict == .blocked)
        #expect(report.automaticDiagnosticNote()?.contains("UDP") == true)
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(settings)) as? [String: Any])
        json["checkAlerts"] = ["dns.udp_stun_leak": ["warn": "invalid"]]
        let restored = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(restored.guardEnabled && restored.checkAlerts.isEmpty)
    }

    @Test("Editing check preferences preserves the monitor revision, supports reset and exports the exact AI preview privately")
    @MainActor
    func checkAlertPreferences() async throws {
        try await withTempDirectory { dir in
            let key = "dns.udp_stun_leak"
            let rule = CheckAlertRule(info: .mute, warn: .mute, fail: .pin, overMS: 1200)
            func model() async throws -> AppViewModel {
                try await testViewModel(dir: dir, settings: nil, quick: MockQuickIPProbe(results: []),
                                        full: MockStabilityProbe(nextIPv4: "192.0.2.8"), backend: FakeProcesses())
            }
            let vm = try await model()
            let stamp = vm.passiveMonitor.revision.current
            vm.setCheckAlert(rule, for: "unknown")
            vm.setCheckAlert(CheckAlertRule(overMS: -1), for: key)
            #expect(vm.settings.checkAlerts.isEmpty)
            vm.setCheckAlert(rule, for: key)
            #expect(vm.passiveMonitor.revision.current == stamp)
            #expect(vm.settings.checkAlerts == [key: rule])
            await vm.shutdown()

            let second = try await model()
            #expect(second.settings.checkAlerts == [key: rule])
            second.setCheckAlert(CheckAlertRule(), for: key)
            await second.shutdown()
            let store = HistoryStore(baseDirectory: dir)
            let settings = await store.getSettings()
            #expect(settings.checkAlerts.isEmpty)
            let preview = AppViewModel.localAIReport(makeReport(ipv4: "192.0.2.10"), history: [])
            let destination = dir.appendingPathComponent("preview.txt")
            try await store.exportLocalAIReport(preview, to: destination)
            let text = try String(contentsOf: destination, encoding: .utf8)
            #expect(text == preview && !text.contains("192.0.2.10"))
            let attributes = try FileManager.default.attributesOfItem(atPath: destination.path)
            #expect(attributes[.posixPermissions] as? Int == 0o600)
        }
    }

    @Test("Stripe mode stays local to the current store and survives upgrades and explicit changes")
    @MainActor
    func stripeSettingsIsolation() async throws {
        try await withTempDirectory { parent in
            let oldStore = HistoryStore(baseDirectory: parent.appendingPathComponent("legacy"))
            let current = parent.appendingPathComponent(HistoryStore.appSupportFolderName)
            _ = try await oldStore.saveSettings(AppSettings(ignoreStripeDependencyWarning: true))
            let before = try Data(contentsOf: oldStore.settingsFileURL)
            // A separate legacy preferences file never overrides a fresh install.
            let vm = try await testViewModel(dir: current, settings: nil, quick: MockQuickIPProbe(results: []),
                                             full: MockStabilityProbe(nextIPv4: "192.0.2.8"),
                                             backend: FakeProcesses())
            #expect(!vm.settings.ignoreStripeDependencyWarning)
            vm.setIgnoreStripeDependencyWarning(true)
            await vm.shutdown()
            let saved = await HistoryStore(baseDirectory: current).getSettings()
            #expect(FullCheckPolicyContext(settings: saved, previousIP: nil).ignoreStripeDependencyWarning)
            // Old schema in the active directory retains the explicit field in either direction.
            let currentStore = HistoryStore(baseDirectory: current)
            for daily in [false, true] {
                let json = Data("{\"ignoreStripeDependencyWarning\":\(daily)}".utf8)
                try json.write(to: currentStore.settingsFileURL)
                await currentStore.reloadFromDisk()
                let settings = await currentStore.getSettings()
                #expect(settings.ignoreStripeDependencyWarning == daily)
                #expect(!settings.autoKillOnAnomalyEnabled)
                #expect(FullCheckPolicyContext(settings: settings, previousIP: nil).ignoreStripeDependencyWarning == daily)
                _ = try await currentStore.saveSettings(settings)
                let reopened = await HistoryStore(baseDirectory: current).getSettings()
                #expect(reopened.ignoreStripeDependencyWarning == daily)
            }
            #expect(try Data(contentsOf: oldStore.settingsFileURL) == before)
        }
    }

    @Test("AppSettings partial JSON decoding and interval sanitization")
    func appSettingsPartialDecodingAndSanitization() throws {
        let partialJSON = Data(#"{"passiveCheckIntervalMinutes": 12, "baselineIP": "  192.0.2.69  "}"#.utf8)
        let decoded = try JSONDecoder().decode(AppSettings.self, from: partialJSON)

        #expect(decoded.baselineIP == "192.0.2.69")
        #expect(decoded.passiveMonitoringEnabled == true)
        #expect(decoded.passiveCheckIntervalMinutes == 10) // closest preset in [5, 10, 15, 30, 60]
        #expect(decoded.notifyOnIPChange == true)
        #expect(decoded.keepRunningInMenuBar == true)
        #expect(decoded.launchAtLogin == false)
        #expect(decoded.ignoreStripeDependencyWarning == false)
        #expect(!AppSettings.default.autoKillOnAnomalyEnabled)
        #expect(!decoded.autoKillOnAnomalyEnabled)
        let explicit = try JSONDecoder().decode(AppSettings.self, from: Data(
            #"{"autoKillOnAnomalyEnabled":true,"confirmBaselineMismatchBeforeKill":true}"#.utf8))
        #expect(explicit.autoKillOnAnomalyEnabled && explicit.confirmBaselineMismatchBeforeKill)
        #expect(explicit.guardTargetApps.isEmpty && !explicit.guardEnabled)
    }

    @Test("Disabled legacy settings cannot arm a malformed or narrowed allowlist after enabling and reloading",
          arguments: ["primary", "backup", "mixedIPs", "badCountry", "mixedCountries", "valid"])
    @MainActor
    func legacyPolicySwitch(_ field: String) async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(201)])
            let settings = AppSettings(notifyOnIPChange: false, killOnBlockedVerdict: false,
                                       guardTargetApps: [GuardTargetApp.defaultTargets[0]])
            var raw = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(settings)) as? [String: Any])
            switch field {
            case "primary": raw["baselineIP"] = "broken"
            case "backup": raw["additionalBaselineIPs"] = ["broken"]
            case "mixedIPs":
                raw["baselineIP"] = "192.0.2.1"
                raw["additionalBaselineIPs"] = ["192.0.2.2", "broken"]
            case "badCountry": raw["allowedCountryCodes"] = ["ZZ"]
            case "mixedCountries": raw["allowedCountryCodes"] = ["US", "invalid"]
            default:
                raw["baselineIP"] = " 192.0.2.11 "
                raw["additionalBaselineIPs"] = [" 192.0.2.12 ", "192.0.2.11"]
                raw["allowedCountryCodes"] = [" jp ", "JP"]
            }
            let file = dir.appendingPathComponent("settings.json")
            let original = try JSONSerialization.data(withJSONObject: raw)
            try original.write(to: file)
            let exit = QuickIPResult(ipv4: "192.0.2.11", loc: "JP", source: "mock")
            let vm = try await testViewModel(dir: dir, settings: nil,
                quick: MockQuickIPProbe(results: [], fallback: exit),
                full: MockStabilityProbe(nextIPv4: exit.ipv4), backend: backend, recordedIP: exit.ipv4)
            #expect(try Data(contentsOf: file) == original)
            #expect((vm.toastMessage != nil) == (field != "valid"))
            #expect(vm.settings.guardTargetApps == settings.guardTargetApps)
            vm.setAutoKillOnAnomalyEnabled(true)
            await vm.monitorUpdateTask?.value
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(!vm.isGuardTripped && backend.attempts.isEmpty)
            await vm.shutdown()
            let store = HistoryStore(baseDirectory: dir)
            let restored = await store.getSettings()
            #expect(restored.autoKillOnAnomalyEnabled && !restored.killOnBlockedVerdict)
            #expect(restored.guardTargetApps == settings.guardTargetApps)
            #expect(await store.consumeCorruptionWarnings().isEmpty)
            if field == "valid" {
                #expect(restored.allBaselineIPs == ["192.0.2.11", "192.0.2.12"])
                #expect(restored.allowedCountryCodes == ["JP"])
                #expect(restored.matchesAllowedBaseline(ip: exit.ipv4) == true)
                #expect(restored.matchesAllowedCountry(countryCode: exit.loc) == true)
            } else {
                #expect(!restored.hasBaselineIPs && !restored.hasAllowedCountries)
                #expect(!restored.hasEffectiveGuardRule)
                let copy = try #require(FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
                    .first { $0.lastPathComponent.hasPrefix("settings.corrupt.") })
                #expect(try Data(contentsOf: copy) == original)
            }
        }
    }

    @Test("Missing, null, empty and damaged target lists never authorize defaults on startup or a later toggle",
          arguments: ["missing", "null", "empty", "disabled", "badType", "missingFlag", "duplicate", "noIdentity", "downgrade"])
    @MainActor
    func storedTargetsRequireAuthorization(_ field: String) async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(202)])
            let settings = AppSettings(baselineIP: "192.0.2.11", notifyOnIPChange: false, autoKillOnAnomalyEnabled: true)
            var raw = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(settings)) as? [String: Any])
            var targets = try #require(raw["guardTargetApps"] as? [[String: Any]])
            switch field {
            case "missing": raw.removeValue(forKey: "guardTargetApps")
            case "null": raw["guardTargetApps"] = NSNull()
            case "empty": raw["guardTargetApps"] = []
            case "badType": raw["guardTargetApps"] = false
            default:
                switch field {
                case "disabled":
                    targets[0]["isEnabled"] = false
                    targets.removeLast()
                case "missingFlag": targets[0].removeValue(forKey: "isEnabled")
                case "duplicate": targets[1]["id"] = targets[0]["id"]
                case "noIdentity": targets[1].removeValue(forKey: "processName")
                default:
                    targets[0].removeValue(forKey: "bundleIdentifier")
                    targets[0].removeValue(forKey: "appBundlePath")
                }
                raw["guardTargetApps"] = targets
            }
            let data = try JSONSerialization.data(withJSONObject: raw)
            let file = dir.appendingPathComponent("settings.json")
            try data.write(to: file)
            let drift = QuickIPResult(ipv4: "203.0.113.44", source: "mock")
            let vm = try await testViewModel(dir: dir, settings: nil,
                quick: MockQuickIPProbe(results: [], fallback: drift),
                full: MockStabilityProbe(nextIPv4: drift.ipv4), backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(vm.settings.autoKillOnAnomalyEnabled && !vm.settings.guardEnabled)
            #expect(vm.settings.enabledGuardTargets.isEmpty)
            #expect(vm.settings.guardTargetApps.count == (field == "disabled" ? 1 : 0))
            #expect((vm.toastMessage != nil) == !["missing", "null", "empty", "disabled"].contains(field))
            #expect(try Data(contentsOf: file) == data)
            vm.setAutoKillOnAnomalyEnabled(false)
            vm.setAutoKillOnAnomalyEnabled(true)
            await vm.monitorUpdateTask?.value
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(backend.attempts.isEmpty)
            await vm.shutdown()
            let after = await HistoryStore(baseDirectory: dir).getSettings()
            #expect(after.guardTargetApps == vm.settings.guardTargetApps && !after.guardEnabled)
        }
    }

    @Test("HistoryStore atomic persistence and reload across separate store instances")
    func historyStorePersistenceAndReload() async throws {
        try await withTempDirectory { dir in
            let store1 = HistoryStore(baseDirectory: dir)

            let initial = await store1.loadAll()
            #expect(initial.history.isEmpty)
            #expect(initial.latestReport == nil)
            #expect(initial.settings == .default)

            _ = try await store1.pinBaselineIP("192.0.2.69")
            let report1 = makeReport(ipv4: "192.0.2.69", trigger: .appOpen)
            let (saved1, entry1) = try await store1.recordReport(report1, note: "首次核验")

            #expect(saved1.baselineIP == "192.0.2.69")
            #expect(saved1.matchesBaseline == true)
            #expect(!saved1.ipChangedFromPrevious)
            #expect(entry1.note == "首次核验")

            #expect(FileManager.default.fileExists(atPath: store1.historyFileURL.path))
            #expect(FileManager.default.fileExists(atPath: store1.latestReportFileURL.path))
            #expect(FileManager.default.fileExists(atPath: store1.settingsFileURL.path))

            let store2 = HistoryStore(baseDirectory: dir)
            let reloaded = await store2.loadAll()
            #expect(reloaded.history.count == 1)
            #expect(reloaded.history.first?.ipv4 == "192.0.2.69")
            #expect(reloaded.history.first?.note == "首次核验")
            #expect(reloaded.latestReport?.id == saved1.id)
            #expect(reloaded.settings.baselineIP == "192.0.2.69")
        }
    }

    @Test("Partial settings recovery preserves unrelated preferences and rejects unsafe subsequent writes")
    func partialRecoveryKeepsUserChoices() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            let pause = Date(timeIntervalSince1970: 4_000_000_000)
            let valid = AppSettings(allowedCountryCodes: ["JP"], passiveMonitoringEnabled: false,
                passiveCheckIntervalMinutes: 30, notifyOnIPChange: false, launchAtLogin: true,
                killOnBlockedVerdict: false, confirmBaselineMismatchBeforeKill: true, guardPausedUntil: pause,
                guardTargetApps: [GuardTargetApp.defaultTargets[1]])
            try await store.saveSettings(valid)
            let file = store.settingsFileURL
            var object = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
            object["additionalBaselineIPs"] = ["192.0.2.1", "broken"]
            let original = try JSONSerialization.data(withJSONObject: object)
            try original.write(to: file)
            await store.reloadFromDisk()
            #expect(await store.getSettings() == valid)
            #expect(await store.consumeCorruptionWarnings().count == 1)
            #expect(try Data(contentsOf: file) == original)
            _ = try await store.updateSettings { $0.autoKillOnAnomalyEnabled = true }
            await #expect(throws: HistoryStoreError.self) {
                try await store.updateSettings { $0.allowedCountryCodes.append("ZZ") }
            }
            await #expect(throws: HistoryStoreError.self) { try await store.pinBaselineIP("broken") }
            var enabled = valid
            enabled.autoKillOnAnomalyEnabled = true
            let restored = await HistoryStore(baseDirectory: dir).getSettings()
            #expect(restored == enabled)
            #expect(restored.isGuardPaused() && !restored.guardEnabled)
        }
    }

    @Test("An empty policy retains ordinary monitoring and resumes rapid checks after a real rule is added")
    @MainActor
    func noRuleStopsSupplementaryChecks() async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            let quick = MockQuickIPProbe(results: [], fallback: safe)
            let backend = FakeProcesses([desktopProcess(203)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false,
                autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: false), quick: quick,
                full: MockStabilityProbe(nextIPv4: safe.ipv4), backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            await vm.guardStatusScanTask?.value
            #expect(vm.settings.guardEnabled && !vm.settings.hasEffectiveGuardRule)
            let scans = backend.enumerations
            let requests = await quick.callCount
            try await Task.sleep(for: .milliseconds(1150))
            #expect(backend.enumerations == scans)
            #expect(await quick.callCount == requests)
            await vm.passiveMonitor.handleSystemWake()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await quick.callCount == requests + 1)
            #expect(await quick.guardCalls == 0)
            vm.addGuardTarget(GuardTargetApp(displayName: "invalid", processName: "/not/a/name"))
            #expect(vm.settings.guardTargetApps == GuardTargetApp.defaultTargets)
            #expect(vm.pinBaselineIP(safe.ipv4))
            await vm.monitorUpdateTask?.value
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(vm.settings.hasEffectiveGuardRule)
            let count = await quick.guardCalls
            #expect(await eventually { await quick.guardCalls > count })
            #expect(backend.attempts.isEmpty)
            await vm.shutdown()
        }
    }

    @Test("Removing the final mismatch rule revokes stale launch decisions and preserves independent risk",
          arguments: ["keep", "region", "clearRegions", "primary", "backup", "inFlight", "otherRule", "security"])
    @MainActor
    func retireMismatchTrip(_ change: String) async throws {
        actor UnreachableAfterTrip: QuickIPProbing {
            let gate = ProbeGate()
            var first = true
            func fetchQuickIP() async -> QuickIPResult? {
                defer { first = false }
                return first ? QuickIPResult(ipv4: "203.0.113.9", loc: "JP", source: "mock") : nil
            }
            func fetchClaudeTraceQuickIP() async -> QuickIPResult? {
                await gate.wait()
                return nil
            }
        }
        actor FullReports: StabilityProbing {
            let verdict: OverallVerdict
            var first = true
            init(_ verdict: OverallVerdict) { self.verdict = verdict }
            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                guard first else { return makeReport(ipv4: nil, trigger: trigger, verdict: .caution) }
                first = false
                return StabilityReport(trigger: trigger, snapshot: IPSnapshot(ipv4: "203.0.113.9", countryCode: "JP"),
                    checks: [], overallVerdict: verdict, summary: "mock", ipChangedFromPrevious: false,
                    matchesBaseline: nil, durationMs: 1)
            }
        }
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let policy = AppSettings(baselineIP: change == "primary" ? ip : nil,
                additionalBaselineIPs: change == "backup" ? [ip] : [],
                allowedCountryCodes: ["primary", "backup"].contains(change) ? [] : ["US"],
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                killOnBlockedVerdict: ["otherRule", "security"].contains(change))
            let quick = UnreachableAfterTrip()
            let backend = FakeProcesses()
            let vm = try await testViewModel(dir: dir, settings: policy, quick: quick,
                full: FullReports(change == "otherRule" ? .caution : .blocked), backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(vm.isGuardTripped)
            #expect(vm.isGuardTrippedByBaselineOnly == (change != "security"))
            let app = desktopProcess(204)
            backend.processes = [app]
            let launch = { @MainActor in
                await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                    executablePath: app.executablePath, bundlePath: app.appBundlePath)
            }
            let pending = change == "inFlight" ? Task { await launch() } : nil
            if pending != nil { #expect(await eventually { await quick.gate.count == 1 }) }
            switch change {
            case "keep": break
            case "primary": vm.clearBaselineIP()
            case "backup": vm.removeAdditionalBaselineIP(ip)
            case "clearRegions": vm.clearAllowedCountryCodes()
            default: vm.removeAllowedCountryCode("US")
            }
            let blocked = ["keep", "security"].contains(change)
            #expect(vm.isGuardTripped == blocked)
            await quick.gate.open()
            await vm.monitorUpdateTask?.value
            await vm.passiveMonitor.waitForRequestedCheck()
            if let pending { #expect(await !pending.value) }
            #expect(await launch() == blocked)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(backend.attempts == (blocked ? [204] : []))
            await vm.shutdown()
        }
    }

    @Test("HistoryStore IP change detection, baseline pinning/clearing, and filtering")
    func historyStoreChangeDetectionBaselineAndFiltering() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            let baseDate = Date(timeIntervalSince1970: 1_764_000_000)

            _ = try await store.pinBaselineIP("192.0.2.69")

            let (_, e1) = try await store.recordReport(
                makeReport(ipv4: "192.0.2.69", trigger: .appOpen, timestamp: baseDate)
            )
            #expect(!e1.ipChangedFromPrevious)
            #expect(e1.matchesBaseline == true)

            let (_, e2) = try await store.recordReport(
                makeReport(ipv4: "192.0.2.69", trigger: .manualClick, timestamp: baseDate.addingTimeInterval(60))
            )
            #expect(!e2.ipChangedFromPrevious)
            #expect(e2.matchesBaseline == true)

            let (_, e3) = try await store.recordReport(
                makeReport(
                    ipv4: "203.0.113.88",
                    trigger: .passiveIPChange,
                    verdict: .caution,
                    timestamp: baseDate.addingTimeInterval(120)
                )
            )
            #expect(e3.ipChangedFromPrevious)
            #expect(e3.matchesBaseline == false)

            let cmpSame = await store.compareIPv4("203.0.113.88")
            #expect(cmpSame.previousIP == "203.0.113.88")
            #expect(!cmpSame.ipChangedFromPrevious)
            #expect(cmpSame.matchesBaseline == false)

            let cmpBackToBaseline = await store.compareIPv4("192.0.2.69")
            #expect(cmpBackToBaseline.ipChangedFromPrevious)
            #expect(cmpBackToBaseline.matchesBaseline == true)

            let changedOnly = await store.filterHistory(changedOnly: true)
            #expect(changedOnly.map(\.id) == [e3.id])

            let passiveOnly = await store.filterHistory(triggers: [.passiveIPChange])
            #expect(passiveOnly.map(\.id) == [e3.id])

            let mismatchOnly = await store.filterHistory(baselineMismatchOnly: true)
            #expect(mismatchOnly.map(\.id) == [e3.id])

            let searchMatch = await store.filterHistory(searchText: "203.0.113")
            #expect(searchMatch.map(\.id) == [e3.id])

            let cleared = try await store.clearBaselineIP()
            #expect(cleared.baselineIP == nil)
            let cmpAfterClear = await store.compareIPv4("192.0.2.69")
            #expect(cmpAfterClear.matchesBaseline == nil)
        }
    }

    @Test("HistoryStore CSV (UTF-8 BOM + RFC 4180 escaping) and pretty JSON export")
    func historyStoreCSVAndJSONExport() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)

            _ = try await store.pinBaselineIP("192.0.2.69")
            let report = makeReport(
                ipv4: "192.0.2.69",
                trigger: .manualClick,
                org: #"NTT, "US" Backbone"#
            )
            _ = try await store.recordReport(report, note: "第一行\n含逗号,和\"引号\"")

            let csvData = await store.exportCSV()
            #expect(csvData.count >= 3)
            #expect([csvData[0], csvData[1], csvData[2]] == [0xEF, 0xBB, 0xBF])

            let csvText = try #require(String(data: csvData, encoding: .utf8))
            #expect(csvText.contains(expectedTranslation(
                "时间,触发方式,IPv4,IPv6,ASN,运营商/组织", "時間,觸發方式,IPv4,IPv6,ASN,電信業者/組織",
                "Время,Событие,IPv4,IPv6,ASN,Провайдер / организация", "Time,Trigger,IPv4,IPv6,ASN,ISP / organization"
            )))
            #expect(csvText.contains(#""NTT, ""US"" Backbone""#))
            #expect(csvText.contains("\"第一行\n含逗号,和\"\"引号\"\"\""))
            #expect(csvText.contains(expectedTranslation("手动点击", "手動檢測", "Вручную", "Manual")))
            #expect(csvText.contains(expectedTranslation("检测通过", "檢測通過", "Проверка пройдена", "Checks passed")))

            let jsonData = try await store.exportJSON()
            let jsonString = try #require(String(data: jsonData, encoding: .utf8))
            #expect(jsonString.contains("\n"))
            #expect(jsonString.contains("192.0.2.69"))

            let csvOut = dir.appendingPathComponent("export.csv")
            let jsonOut = dir.appendingPathComponent("export.json")
            try await store.exportCSV(to: csvOut)
            try await store.exportJSON(to: jsonOut)
            #expect(FileManager.default.fileExists(atPath: csvOut.path))
            #expect(FileManager.default.fileExists(atPath: jsonOut.path))
        }
    }

    @Test("HistoryStore retention cap, note editing, and deletion")
    func historyStoreRetentionCapAndMutations() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir, maxEntries: 5)
            let baseDate = Date(timeIntervalSince1970: 1_764_100_000)

            for i in 1...8 {
                let report = makeReport(
                    ipv4: "192.0.2.\(i)",
                    trigger: .manualClick,
                    timestamp: baseDate.addingTimeInterval(TimeInterval(i * 10))
                )
                _ = try await store.recordReport(report)
            }

            let all = await store.getHistory()
            #expect(all.count == 5)
            #expect(all.compactMap(\.ipv4) == [
                "192.0.2.8",
                "192.0.2.7",
                "192.0.2.6",
                "192.0.2.5",
                "192.0.2.4"
            ])

            let newestID = try #require(all.first?.id)
            let updated = try await store.updateNote(for: newestID, note: "已确认稳定")
            #expect(updated?.note == "已确认稳定")

            try await store.deleteEntry(id: newestID)
            let afterDelete = await store.getHistory()
            #expect(afterDelete.count == 4)
            #expect(afterDelete.first?.ipv4 == "192.0.2.7")
        }
    }

    @Test("PassiveMonitor performs zero full checks and zero disk writes when IP is unchanged")
    func passiveMonitorUnchangedIPIsSilent() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)

            _ = try await store.pinBaselineIP("192.0.2.69")
            _ = try await store.recordReport(makeReport(ipv4: "192.0.2.69", trigger: .appOpen))

            let historyMTimeBefore = try FileManager.default.attributesOfItem(atPath: store.historyFileURL.path)[.modificationDate] as? Date
            let reportMTimeBefore = try FileManager.default.attributesOfItem(atPath: store.latestReportFileURL.path)[.modificationDate] as? Date

            try await Task.sleep(nanoseconds: 50_000_000)

            let quickProbe = MockQuickIPProbe(results: [
                QuickIPResult(ipv4: "192.0.2.69", colo: "SJC", source: "1.1.1.1/cdn-cgi/trace")
            ])
            let fullProbe = MockStabilityProbe(nextIPv4: "192.0.2.69")
            let recorder = EventRecorder()

            let monitor = PassiveMonitor(
                quickProbe: quickProbe,
                stabilityProbe: fullProbe,
                historyStore: store,
                enableSystemObservers: false
            ) { event in
                await recorder.record(event)
            }

            let event = await monitor.performCheck(trigger: .passiveIPChange)
            #expect(event == nil)

            let quickCount = await quickProbe.callCount
            let fullCalls = await fullProbe.calls
            let recordedEvents = await recorder.events
            let history = await store.getHistory()

            #expect(quickCount == 1)
            #expect(await quickProbe.guardCalls == 0)
            #expect(fullCalls.isEmpty)
            #expect(recordedEvents.isEmpty)
            #expect(history.count == 1)

            let historyMTimeAfter = try FileManager.default.attributesOfItem(atPath: store.historyFileURL.path)[.modificationDate] as? Date
            let reportMTimeAfter = try FileManager.default.attributesOfItem(atPath: store.latestReportFileURL.path)[.modificationDate] as? Date
            #expect(historyMTimeBefore == historyMTimeAfter)
            #expect(reportMTimeBefore == reportMTimeAfter)

            let status = await monitor.currentStatus()
            #expect(status.lastQuickIP == "192.0.2.69")
            #expect(status.lastQuickColo == "SJC")
            #expect(status.lastQuickCheckAt != nil)
            #expect(status.lastEscalationAt == nil)
        }
    }

    @Test("PassiveMonitor escalates and persists passive record exactly once when IP changes")
    func passiveMonitorChangedIPEscalatesOnce() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)

            _ = try await store.pinBaselineIP("192.0.2.69")
            _ = try await store.recordReport(makeReport(ipv4: "192.0.2.69", trigger: .appOpen))

            let quickProbe = MockQuickIPProbe(results: [
                QuickIPResult(ipv4: "203.0.113.42", colo: "LAX", source: "1.1.1.1/cdn-cgi/trace"),
                QuickIPResult(ipv4: "203.0.113.42", colo: "LAX", source: "1.1.1.1/cdn-cgi/trace")
            ])
            let fullProbe = MockStabilityProbe(nextIPv4: "203.0.113.42", nextColo: "LAX")
            let recorder = EventRecorder()

            let monitor = PassiveMonitor(
                quickProbe: quickProbe,
                stabilityProbe: fullProbe,
                historyStore: store,
                enableSystemObservers: false
            ) { event in
                await recorder.record(event)
            }

            let event1 = try #require(await monitor.performCheck(trigger: .passiveIPChange))
            #expect(event1.previousIP == "192.0.2.69")
            #expect(event1.newIP == "203.0.113.42")
            #expect(event1.trigger == .passiveIPChange)
            #expect(event1.entry.ipChangedFromPrevious == true)
            #expect(event1.entry.matchesBaseline == false)

            // Subsequent check with same new IP must NOT escalate again
            let event2 = await monitor.performCheck(trigger: .passiveIPChange)
            #expect(event2 == nil)

            let fullCalls = await fullProbe.calls
            #expect(fullCalls.count == 1)
            #expect(fullCalls.first == MockStabilityProbe.Call(
                trigger: .passiveIPChange,
                baselineIP: "192.0.2.69",
                previousIP: "192.0.2.69"
            ))

            let recordedEvents = await recorder.events
            #expect(recordedEvents.count == 1)

            let history = await store.getHistory()
            #expect(history.count == 2)
            #expect(history.first?.ipv4 == "203.0.113.42")
            #expect(history.first?.trigger == .passiveIPChange)
        }
    }

    @Test("PassiveMonitor handles nil quick probe safely and establishes initial record on empty history")
    func passiveMonitorNilQuickProbeAndEmptyHistory() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)

            let quickProbe = MockQuickIPProbe(results: [
                nil,
                QuickIPResult(ipv4: "192.0.2.69", colo: "SJC", source: "api.ipify.org")
            ])
            let fullProbe = MockStabilityProbe(nextIPv4: "192.0.2.69")

            let monitor = PassiveMonitor(
                quickProbe: quickProbe,
                stabilityProbe: fullProbe,
                historyStore: store,
                enableSystemObservers: false
            )

            let offlineEvent = await monitor.performCheck(trigger: .passiveWake)
            #expect(offlineEvent == nil)
            #expect(await fullProbe.calls.isEmpty)
            #expect(!FileManager.default.fileExists(atPath: store.historyFileURL.path))

            let firstEvent = try #require(await monitor.performCheck(trigger: .passiveNetworkChange))
            #expect(firstEvent.previousIP == nil)
            #expect(firstEvent.newIP == "192.0.2.69")
            #expect(firstEvent.trigger == .passiveNetworkChange)
            #expect(!firstEvent.entry.ipChangedFromPrevious)
            #expect(await fullProbe.calls.count == 1)
        }
    }

    @Test("PassiveMonitor timer fires and stops cleanly on configuration changes")
    func passiveMonitorTimerAndConfigLifecycle() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            _ = try await store.recordReport(makeReport(ipv4: "192.0.2.69", trigger: .appOpen))

            let quickProbe = MockQuickIPProbe(
                results: [QuickIPResult(ipv4: "203.0.113.99", colo: "LAX", source: "mock")],
                fallback: QuickIPResult(ipv4: "203.0.113.99", colo: "LAX", source: "mock")
            )
            let fullProbe = MockStabilityProbe(nextIPv4: "203.0.113.99", nextColo: "LAX")
            let recorder = EventRecorder()

            let monitor = PassiveMonitor(
                quickProbe: quickProbe,
                stabilityProbe: fullProbe,
                historyStore: store,
                pathDebounceSeconds: 0.05,
                wakeDebounceSeconds: 0.05,
                timerLeewaySeconds: 0,
                timerIntervalOverrideSeconds: 0.12,
                enableSystemObservers: false
            ) { event in
                await recorder.record(event)
            }

            await monitor.start(intervalMinutes: 10)
            let runningStatus = await monitor.currentStatus()
            #expect(runningStatus.isRunning == true)
            #expect(runningStatus.intervalMinutes == 10)

            for _ in 0..<30 {
                if await !recorder.events.isEmpty { break }
                try await Task.sleep(nanoseconds: 50_000_000)
            }

            await monitor.updateConfiguration(enabled: false, intervalMinutes: 30)
            let stoppedStatus = await monitor.currentStatus()
            #expect(stoppedStatus.isRunning == false)
            #expect(stoppedStatus.intervalMinutes == 30)

            let events = await recorder.events
            #expect(events.count == 1)
            #expect(events.first?.newIP == "203.0.113.99")
        }
    }

    @Test("LaunchAtLoginManager opt-in plist install and clean removal", .enabled(if: ProcessInfo.processInfo.environment["SHADOWSTABLE_TEST_LOGIN_PLIST"] == "1"))
    func launchAtLoginManagerOptIn() async throws {
        try await withTempDirectory { dir in
            let agentsDir = dir.appendingPathComponent("LaunchAgents", isDirectory: true)
            let fakeExec = "/Applications/shadowStable.app/Contents/MacOS/shadowStable"

            let manager = LaunchAtLoginManager(
                launchAgentsDirectory: agentsDir,
                executablePathProvider: { fakeExec }
            )

            #expect(!manager.isEnabled)
            #expect(manager.plistURL.lastPathComponent == "com.shadowstable.app.plist")

            try manager.setEnabled(true)
            #expect(manager.isEnabled)

            let plist = try #require(manager.readInstalledPlist())
            #expect(plist["Label"] as? String == "com.shadowstable.app")
            #expect(plist["ProgramArguments"] as? [String] == [fakeExec])
            #expect(plist["RunAtLoad"] as? Bool == true)
            #expect(plist["KeepAlive"] as? Bool == false)
            #expect(plist["LimitLoadToSessionType"] as? String == "Aqua")
            let env = plist["EnvironmentVariables"] as? [String: String]
            #expect(env?[LaunchAtLoginManager.loginLaunchEnvironmentKey] == "1")

            try manager.setEnabled(false)
            #expect(!manager.isEnabled)
            #expect(!FileManager.default.fileExists(atPath: manager.plistURL.path))

            // Idempotent disable
            try manager.disable()
            #expect(!manager.isEnabled)
        }
    }

    @Test("ProcessGuardManager matches Claude app + helpers + CLI strictly, never kills self or system processes")
    func processGuardManagerMatchingAndSafety() {
        final class MockBackend: ProcessControlBackend, @unchecked Sendable {
            let currentPID: Int32 = 9000
            let currentUID: UInt32 = 501
            let processes: [RunningProcessSnapshot]
            var terminatedPIDs: [Int32] = []

            init(processes: [RunningProcessSnapshot]) {
                self.processes = processes
            }

            func listUserProcesses() -> [RunningProcessSnapshot] {
                processes
            }

            func forceTerminate(pid: Int32, bundleIdentifier: String?) -> Bool {
                terminatedPIDs.append(pid)
                return true
            }
        }

        let processes: [RunningProcessSnapshot] = [
            // Self — MUST NEVER be killed
            RunningProcessSnapshot(
                pid: 9000,
                uid: 501,
                executablePath: "/Applications/shadowStable.app/Contents/MacOS/shadowStable",
                bundleIdentifier: "com.shadowstable.app",
                appBundlePath: "/Applications/shadowStable.app"
            ),
            // macOS system Finder — MUST NEVER be killed even if added manually
            RunningProcessSnapshot(
                pid: 400,
                uid: 501,
                executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                bundleIdentifier: "com.apple.finder",
                appBundlePath: "/System/Library/CoreServices/Finder.app"
            ),
            // Root-owned daemon — MUST NEVER be killed (different UID)
            RunningProcessSnapshot(
                pid: 500,
                uid: 0,
                executablePath: "/usr/local/bin/claude",
                bundleIdentifier: nil,
                appBundlePath: nil
            ),
            // Claude Desktop main process — MUST be killed
            RunningProcessSnapshot(
                pid: 2001,
                uid: 501,
                executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
                bundleIdentifier: GuardTargetApp.claudeDesktopID,
                appBundlePath: "/Applications/Claude.app"
            ),
            // Claude Desktop Electron Renderer Helper — MUST be killed via AppBundle sweep
            RunningProcessSnapshot(
                pid: 2002,
                uid: 501,
                executablePath: "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)",
                bundleIdentifier: nil,
                appBundlePath: "/Applications/Claude.app"
            ),
            // Claude Code CLI — MUST be killed via exact basename
            RunningProcessSnapshot(
                pid: 2003,
                uid: 501,
                executablePath: "/Users/example/.local/bin/claude",
                bundleIdentifier: nil,
                appBundlePath: nil
            ),
            // Unrelated app containing "claude" substring — MUST NOT be killed
            RunningProcessSnapshot(
                pid: 2004,
                uid: 501,
                executablePath: "/Applications/MyClaudeNotes.app/Contents/MacOS/MyClaudeNotes",
                bundleIdentifier: "com.example.myclaudenotes",
                appBundlePath: "/Applications/MyClaudeNotes.app"
            ),
            // Custom user-added app (Cursor) — MUST be killed
            RunningProcessSnapshot(
                pid: 2005,
                uid: 501,
                executablePath: "/Applications/Cursor.app/Contents/MacOS/Cursor",
                bundleIdentifier: "com.todesktop.230313mzl4w4u92",
                appBundlePath: "/Applications/Cursor.app"
            )
        ]

        let backend = MockBackend(processes: processes)
        let guardManager = ProcessGuardManager(backend: backend)

        var targets = GuardTargetApp.defaultTargets
        targets.append(GuardTargetApp(
            displayName: "Cursor",
            bundleIdentifier: "com.todesktop.230313mzl4w4u92",
            processName: "Cursor",
            appBundlePath: "/Applications/Cursor.app",
            isEnabled: true
        ))
        // Hostile/accidental Finder & self targets must be silently blocked by safety guardrails
        targets.append(GuardTargetApp(displayName: "Finder", bundleIdentifier: "com.apple.finder", processName: "Finder"))
        targets.append(GuardTargetApp(displayName: "Self", bundleIdentifier: "com.shadowstable.app", processName: "ShadowStable"))

        let record = guardManager.forceQuitTargets(
            targets,
            reason: "出口 IP 偏离基线",
            trigger: .passiveIPChange,
            detectedIP: "203.0.113.55",
            baselineIP: "192.0.2.69"
        )

        #expect(Set(backend.terminatedPIDs) == Set([2001, 2002, 2003, 2005]))
        #expect(!backend.terminatedPIDs.contains(9000))
        #expect(!backend.terminatedPIDs.contains(400))
        #expect(!backend.terminatedPIDs.contains(500))
        #expect(!backend.terminatedPIDs.contains(2004))
        #expect(record.terminatedApps.count == 4)
        #expect(record.checkedTargetsCount == 3) // Claude + Claude Code CLI + Cursor (protected targets excluded)
    }

    @Test("PassiveMonitor fires immediate anomaly callback BEFORE full check on baseline IP mismatch and attaches diagnostic note")
    func passiveMonitorImmediateBaselineMismatchKillAndDiagnosticNote() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            _ = try await store.saveSettings(AppSettings(baselineIP: "192.0.2.69", autoKillOnAnomalyEnabled: true))
            _ = try await store.recordReport(makeReport(ipv4: "192.0.2.69", trigger: .appOpen))

            actor TimelineRecorder {
                var steps: [String] = []
                func append(_ s: String) { steps.append(s) }
            }
            let timeline = TimelineRecorder()

            actor OrderingStabilityProbe: StabilityProbing {
                let timeline: TimelineRecorder
                init(timeline: TimelineRecorder) { self.timeline = timeline }
                func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                    await timeline.append("full_check_started")
                    return StabilityReport(
                        trigger: trigger,
                        snapshot: IPSnapshot(ipv4: "203.0.113.77", country: "JP", cloudflareColo: "NRT"),
                        checks: [
                            CheckItemResult(
                                id: "ip.stability_baseline",
                                category: .ipIdentity,
                                title: "出口稳定性与基线对比",
                                status: .warn,
                                value: "偏离基线 IP",
                                detail: "当前出口 203.0.113.77 与置顶基线 192.0.2.69 不一致"
                            )
                        ],
                        overallVerdict: .caution,
                        summary: "出口偏离基线",
                        baselineIP: baselineIP,
                        previousIP: previousIP,
                        ipChangedFromPrevious: true,
                        matchesBaseline: false,
                        durationMs: 120
                    )
                }
            }

            let quickProbe = MockQuickIPProbe(results: [
                QuickIPResult(ipv4: "203.0.113.77", colo: "NRT", source: "1.1.1.1/cdn-cgi/trace")
            ])
            let fullProbe = OrderingStabilityProbe(timeline: timeline)

            let monitor = PassiveMonitor(
                quickProbe: quickProbe,
                stabilityProbe: fullProbe,
                historyStore: store,
                enableSystemObservers: false,
                onImmediateAnomaly: { event in
                    await timeline.append("immediate_kill:\(event.detectedIP ?? "nil")")
                    return GuardActionRecord(
                        reason: event.kind.reasonDescription,
                        trigger: event.trigger,
                        detectedIP: event.detectedIP,
                        baselineIP: event.baselineIP,
                        terminatedApps: [TerminatedAppInfo(displayName: "Claude", pid: 4321, matchRule: "BundleID")],
                        checkedTargetsCount: 2
                    )
                }
            )

            let event = try #require(await monitor.performCheck(trigger: .passiveIPChange))
            let steps = await timeline.steps
            #expect(steps == ["immediate_kill:203.0.113.77", "full_check_started"])
            #expect(event.entry.note?.contains(expectedTranslation(
                "已发送 SIGKILL：Claude", "已傳送 SIGKILL：Claude",
                "SIGKILL отправлен: Claude", "SIGKILL sent to Claude"
            )) == true)
            #expect(event.entry.note?.contains(expectedTranslation("偏离基线 IP", "偏離基線 IP", "Отклонение от эталонного IP", "Baseline IP mismatch")) == true)
        }
    }

    @Test("HistoryStore automatically writes concise failure diagnostic note for blocked reports")
    func historyStoreAutomaticFailureNote() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            let blockedReport = StabilityReport(
                trigger: .manualClick,
                snapshot: .empty,
                checks: [
                    CheckItemResult(
                        id: "ip.claude_exit",
                        category: .ipIdentity,
                        title: "Claude 出口 IP",
                        status: .fail,
                        value: "不可达",
                        detail: "无法连接 claude.ai/cdn-cgi/trace（TLS 握手中断/EOF (-1200)）"
                    )
                ],
                overallVerdict: .blocked,
                summary: "检测到 1 项高风险异常（Claude 出口 IP）",
                baselineIP: "192.0.2.69",
                previousIP: "192.0.2.69",
                ipChangedFromPrevious: false,
                matchesBaseline: nil,
                durationMs: 5012
            )

            let (_, entry) = try await store.recordReport(blockedReport)
            #expect(entry.note?.contains("TLS 握手中断/EOF (-1200)") == true)
        }
    }

    @Test("GuardPolicyEvaluator does NOT kill on pure offline disconnect when killOnNetworkUnreachable is false, but STILL kills on leaks/proxy conflicts/baseline drift")
    func guardPolicySeparatesDisconnectFromRealSecurityRisks() {
        let settingsNoOfflineKill = AppSettings(
            baselineIP: "192.0.2.69",
            autoKillOnAnomalyEnabled: true,
            killOnBaselineMismatch: true,
            killOnBlockedVerdict: true,
            killOnNetworkUnreachable: false,
            guardTargetApps: GuardTargetApp.defaultTargets
        )

        // 1. Pure offline timeout (ipv4 == nil, no security/leak/proxy failure) -> MUST NOT kill
        let pureOfflineReport = StabilityReport(
            trigger: .appOpen,
            snapshot: .empty,
            checks: [
                CheckItemResult(id: "ip.claude_exit", category: .ipIdentity, title: "Claude 出口 IP", status: .fail, value: "不可达", detail: "请求超时 (-1001)"),
                CheckItemResult(id: "ip.stability_baseline", category: .ipIdentity, title: "出口稳定性与基线对比", status: .fail, value: "无法校验", detail: "未能获取当前出口 IPv4"),
                CheckItemResult(id: "ip.split_consistency", category: .ipIdentity, title: "Claude 服务分流一致性", status: .fail, value: "0/9 核心域不可达", detail: "超时"),
                CheckItemResult(id: "local.proxy_processes", category: .localEnv, title: "本地代理软件冲突检查", status: .pass, value: "未发现冲突")
            ],
            overallVerdict: .blocked,
            summary: "出口不可达",
            baselineIP: "192.0.2.69",
            previousIP: "192.0.2.69",
            ipChangedFromPrevious: false,
            matchesBaseline: nil,
            durationMs: 5010
        )
        #expect(GuardPolicyEvaluator.triggerReason(for: pureOfflineReport, settings: settingsNoOfflineKill) == nil)

        // 2. Same offline report when killOnNetworkUnreachable == true -> MUST kill
        var settingsWithOfflineKill = settingsNoOfflineKill
        settingsWithOfflineKill.killOnNetworkUnreachable = true
        let offlineReason = GuardPolicyEvaluator.triggerReason(for: pureOfflineReport, settings: settingsWithOfflineKill)
        #expect(offlineReason?.contains(expectedTranslation("出口不可达", "出口不可達", "Нет соединения", "Connection unavailable")) == true)

        // 3. Offline + local proxy conflict -> MUST STILL kill even with killOnNetworkUnreachable == false
        let offlineWithProxyConflict = StabilityReport(
            trigger: .appOpen,
            snapshot: .empty,
            checks: [
                CheckItemResult(id: "ip.claude_exit", category: .ipIdentity, title: "Claude 出口 IP", status: .fail, value: "不可达"),
                CheckItemResult(id: "local.proxy_processes", category: .localEnv, title: "本地代理软件冲突检查", status: .fail, value: "Clash Verge")
            ],
            overallVerdict: .blocked,
            summary: "代理冲突",
            baselineIP: "192.0.2.69",
            previousIP: "192.0.2.69",
            ipChangedFromPrevious: false,
            matchesBaseline: nil,
            durationMs: 1200
        )
        let proxyReason = GuardPolicyEvaluator.triggerReason(for: offlineWithProxyConflict, settings: settingsNoOfflineKill)
        #expect(proxyReason?.contains("本地代理软件冲突检查") == true)

        // 4. Online + restricted region or DNS leak -> MUST kill
        let onlineRestrictedReport = StabilityReport(
            trigger: .manualClick,
            snapshot: IPSnapshot(ipv4: "198.51.100.96", country: "CN"),
            checks: [
                CheckItemResult(id: "rep.region_support", category: .reputation, title: "Claude 支持地区", status: .fail, value: "CN（受限地区）")
            ],
            overallVerdict: .blocked,
            summary: "受限地区",
            baselineIP: "192.0.2.69",
            previousIP: "192.0.2.69",
            ipChangedFromPrevious: true,
            matchesBaseline: false,
            durationMs: 900
        )
        let driftReason = GuardPolicyEvaluator.triggerReason(for: onlineRestrictedReport, settings: settingsNoOfflineKill)
        #expect(driftReason?.contains(expectedTranslation(
            "偏离基线", "偏離基線",
            "Внешний IP отличается от эталона", "Public IP differs from baseline"
        )) == true)

        // 5. Compact multi-process note keeps full diagnostic reason without truncating
        let multiKill = GuardActionRecord(
            reason: "出口 IP 偏离基线",
            trigger: .appOpen,
            terminatedApps: (1...11).map { TerminatedAppInfo(displayName: "Claude", pid: Int32(40000 + $0), matchRule: "AppBundle") },
            checkedTargetsCount: 2
        )
        let compactNote = pureOfflineReport.automaticDiagnosticNote(guardAction: multiKill)
        #expect(compactNote?.contains(expectedTranslation(
            "已发送 SIGKILL：Claude (11 个进程)", "已傳送 SIGKILL：Claude (11 個程序)",
            "SIGKILL отправлен: Claude (процессов: 11)", "SIGKILL sent to Claude (processes: 11)"
        )) == true)
        #expect(compactNote?.contains("请求超时 (-1001)") == true)
    }

    @Test("ProcessGuardManager kills main GUI process before helpers, sweeps out-of-bundle descendants, and reports failed kills honestly")
    func processGuardManagerOrderingDescendantsAndFailures() {
        final class OrderedMockBackend: ProcessControlBackend, @unchecked Sendable {
            let currentPID: Int32 = 9000
            let currentUID: UInt32 = 501
            let processes: [RunningProcessSnapshot]
            let failingPIDs: Set<Int32>
            var terminationOrder: [Int32] = []

            init(processes: [RunningProcessSnapshot], failingPIDs: Set<Int32> = []) {
                self.processes = processes
                self.failingPIDs = failingPIDs
            }

            func listUserProcesses() -> [RunningProcessSnapshot] {
                processes
            }

            func forceTerminate(pid: Int32, bundleIdentifier: String?) -> Bool {
                terminationOrder.append(pid)
                return !failingPIDs.contains(pid)
            }
        }

        // Deliberately put newer helper/descendant PIDs BEFORE older main GUI PID (matching kernel `proc_listallpids` order).
        let processes: [RunningProcessSnapshot] = [
            // Out-of-bundle descendant of ChatGPT (e.g. SkyComputerUseService)
            RunningProcessSnapshot(
                pid: 84686,
                parentPID: 84588,
                uid: 501,
                executablePath: "/Users/example/.codex/computer-use/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService",
                bundleIdentifier: "com.openai.sky.CUAService",
                appBundlePath: "/Users/example/.codex/computer-use/Codex Computer Use.app"
            ),
            // Newer ChatGPT helper inside bundle
            RunningProcessSnapshot(
                pid: 84608,
                parentPID: 84588,
                uid: 501,
                executablePath: "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)",
                bundleIdentifier: nil,
                appBundlePath: "/Applications/ChatGPT.app"
            ),
            // Out-of-bundle grandchild of Claude (Claude -> disclaimer -> embedded claude)
            RunningProcessSnapshot(
                pid: 84563,
                parentPID: 84562,
                uid: 501,
                executablePath: "/Users/example/Library/Application Support/Claude/claude-code/1.0.0/claude.app/Contents/MacOS/claude",
                bundleIdentifier: nil,
                appBundlePath: "/Users/example/Library/Application Support/Claude/claude-code/1.0.0/claude.app"
            ),
            // Claude helper inside bundle
            RunningProcessSnapshot(
                pid: 84562,
                parentPID: 13237,
                uid: 501,
                executablePath: "/Applications/Claude.app/Contents/Helpers/disclaimer",
                bundleIdentifier: nil,
                appBundlePath: "/Applications/Claude.app"
            ),
            // Protected Finder artificially parented under Claude — MUST NEVER be killed!
            RunningProcessSnapshot(
                pid: 84999,
                parentPID: 13237,
                uid: 501,
                executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                bundleIdentifier: "com.apple.finder",
                appBundlePath: "/System/Library/CoreServices/Finder.app"
            ),
            // Main ChatGPT GUI process (older PID)
            RunningProcessSnapshot(
                pid: 84588,
                parentPID: 1,
                uid: 501,
                executablePath: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
                bundleIdentifier: "com.openai.codex",
                appBundlePath: "/Applications/ChatGPT.app"
            ),
            // Main Claude GUI process (very old PID)
            RunningProcessSnapshot(
                pid: 13237,
                parentPID: 1,
                uid: 501,
                executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
                bundleIdentifier: GuardTargetApp.claudeDesktopID,
                appBundlePath: "/Applications/Claude.app"
            )
        ]

        let backend = OrderedMockBackend(processes: processes, failingPIDs: [84686])
        let manager = ProcessGuardManager(backend: backend)

        let targets = [
            GuardTargetApp(
                displayName: "Claude",
                bundleIdentifier: GuardTargetApp.claudeDesktopID,
                processName: "Claude",
                appBundlePath: "/Applications/Claude.app",
                isEnabled: true
            ),
            GuardTargetApp(
                displayName: "ChatGPT",
                bundleIdentifier: "com.openai.codex",
                processName: "ChatGPT",
                appBundlePath: "/Applications/ChatGPT.app",
                isEnabled: true
            )
        ]

        let record = manager.forceQuitTargets(
            targets,
            reason: "测试排序与子进程清扫",
            trigger: .manualClick
        )

        // Main GUI processes (13237, 84588) MUST be killed before helpers (84562, 84608) and descendants (84563, 84686).
        #expect(backend.terminationOrder.prefix(2) == [13237, 84588])
        #expect(backend.terminationOrder == [13237, 84588, 84562, 84608, 84563, 84686])
        #expect(!backend.terminationOrder.contains(84999))
        #expect(record.terminatedApps.map(\.pid) == [13237, 84588, 84562, 84608, 84563])
        #expect(record.failedApps.map(\.pid) == [84686])
        #expect(record.failedSummary == "ChatGPT")
    }

    @Test("DarwinProcessControlBackend enumerates full user process list (no /4 truncation) and genuinely SIGKILLs a real child process", .enabled(if: ProcessInfo.processInfo.environment["SHADOWSTABLE_TEST_REAL_TERMINATION"] == "1"))
    func darwinProcessControlBackendLiveEnumerationAndTermination() throws {
        let backend = DarwinProcessControlBackend()

        // 1. Live enumeration must see our own process and ALL current-user running regular GUI apps
        //    (verifies the `proc_listallpids` PID-count bug is permanently fixed).
        let before = backend.listUserProcesses()
        let myPID = getpid()
        let selfSnap = before.first(where: { $0.pid == myPID })
        #expect(selfSnap != nil)
        #expect(selfSnap?.uid == getuid())

        // Every non-terminated regular GUI app from NSWorkspace owned by current user must be discoverable.
        let workspacePIDs = Set(
            NSWorkspace.shared.runningApplications
                .filter { $0.activationPolicy == .regular && !$0.isTerminated && $0.processIdentifier > 1 }
                .map(\.processIdentifier)
        )
        let listedPIDs = Set(before.map(\.pid))
        for guiPID in workspacePIDs {
            var bsd = proc_bsdinfo()
            let readSize = proc_pidinfo(guiPID, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.stride))
            if readSize == MemoryLayout<proc_bsdinfo>.stride && bsd.pbi_uid == getuid() {
                #expect(listedPIDs.contains(guiPID))
            }
        }

        // 2. Spawn a harmless real child process (`/bin/sleep 30`), discover it, and SIGKILL it via `forceTerminate`.
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        let childPID = child.processIdentifier
        defer {
            if child.isRunning {
                kill(childPID, SIGKILL)
                child.waitUntilExit()
            }
        }

        let withChild = backend.listUserProcesses()
        let childSnap = withChild.first(where: { $0.pid == childPID })
        #expect(childSnap != nil)
        #expect(childSnap?.parentPID == myPID)
        #expect(childSnap?.basename == "sleep")

        let killed = backend.forceTerminate(pid: childPID, bundleIdentifier: nil)
        #expect(killed == true)

        child.waitUntilExit()
        #expect(!child.isRunning)
        #expect(child.terminationReason == .uncaughtSignal)
        #expect(child.terminationStatus == SIGKILL)
    }

    @Test("Multi-baseline allowlist, allowed country codes, timed pause, and pure offline detection")
    func multiBaselineCountryAllowlistTimedPauseAndOfflineHelper() throws {
        // Legacy partial JSON decodes safely with conservative defaults (confirmBeforeKill == false)
        let legacyJSON = Data(#"{"baselineIP": "192.0.2.69"}"#.utf8)
        let decoded = try JSONDecoder().decode(AppSettings.self, from: legacyJSON)
        #expect(decoded.additionalBaselineIPs.isEmpty)
        #expect(decoded.allowedCountryCodes.isEmpty)
        #expect(decoded.confirmBaselineMismatchBeforeKill == false)
        #expect(decoded.blockRelaunchWhileTripped == true)
        #expect(decoded.guardPausedUntil == nil)

        let settings = AppSettings(
            baselineIP: "192.0.2.69",
            additionalBaselineIPs: ["192.0.2.70", "192.0.2.69", " 192.0.2.70 "],
            allowedCountryCodes: ["us", "JP", "invalid", "us"],
            autoKillOnAnomalyEnabled: true,
            killOnBaselineMismatch: true,
            killOnBlockedVerdict: true,
            killOnNetworkUnreachable: false,
            guardTargetApps: GuardTargetApp.defaultTargets
        )
        #expect(settings.additionalBaselineIPs == ["192.0.2.70"])
        #expect(settings.allBaselineIPs == ["192.0.2.69", "192.0.2.70"])
        #expect(settings.allowedCountryCodes == ["US", "JP"])
        #expect(settings.matchesAllowedBaseline(ip: "192.0.2.69") == true)
        #expect(settings.matchesAllowedBaseline(ip: "192.0.2.70") == true)
        #expect(settings.matchesAllowedBaseline(ip: "203.0.113.99") == false)
        #expect(settings.matchesAllowedCountry(countryCode: "us") == true)
        #expect(settings.matchesAllowedCountry(countryCode: "DE") == false)

        // Switching to an approved backup IP must NOT trigger kill
        let backupReport = StabilityReport(
            trigger: .manualClick,
            snapshot: IPSnapshot(ipv4: "192.0.2.70", country: "United States", countryCode: "US"),
            checks: [],
            overallVerdict: .ready,
            summary: "命中备用基线",
            baselineIP: "192.0.2.69",
            additionalBaselineIPs: ["192.0.2.70"],
            ipChangedFromPrevious: false,
            matchesBaseline: true,
            durationMs: 100
        )
        #expect(GuardPolicyEvaluator.triggerReason(for: backupReport, settings: settings) == nil)

        // Country outside allowlist triggers kill
        let wrongCountryReport = StabilityReport(
            trigger: .manualClick,
            snapshot: IPSnapshot(ipv4: "192.0.2.69", country: "Germany", countryCode: "DE"),
            checks: [],
            overallVerdict: .caution,
            summary: "地区偏离",
            baselineIP: "192.0.2.69",
            ipChangedFromPrevious: false,
            matchesBaseline: true,
            durationMs: 100
        )
        let countryReason = GuardPolicyEvaluator.triggerReason(for: wrongCountryReport, settings: settings)
        #expect(countryReason?.contains(expectedTranslation("出口地区不在白名单内", "出口地區不在允許清單內", "Регион вне списка", "Region outside the allowed list")) == true)

        // Timed pause suppresses kill while active, resumes once expired
        let now = Date()
        var pausedSettings = settings
        pausedSettings.guardPausedUntil = now.addingTimeInterval(900)
        #expect(pausedSettings.isGuardPaused(at: now) == true)
        #expect(GuardPolicyEvaluator.triggerReason(for: wrongCountryReport, settings: pausedSettings, now: now) == nil)
        #expect(pausedSettings.isGuardPaused(at: now.addingTimeInterval(901)) == false)
        #expect(GuardPolicyEvaluator.triggerReason(for: wrongCountryReport, settings: pausedSettings, now: now.addingTimeInterval(901)) != nil)

        // Pure offline helper
        let offlineClean = StabilityReport(
            trigger: .manualClick,
            snapshot: .empty,
            checks: [CheckItemResult(id: "ip.claude_exit", category: .ipIdentity, title: "Claude 出口 IP", status: .fail, value: "不可达")],
            overallVerdict: .blocked,
            summary: "断网",
            ipChangedFromPrevious: false,
            matchesBaseline: nil,
            durationMs: 500
        )
        #expect(GuardPolicyEvaluator.isPureOfflineDisconnect(offlineClean) == true)
        #expect(GuardPolicyEvaluator.isPureOfflineDisconnect(backupReport) == false)
    }

    @Test("PassiveMonitor opt-in claude.ai re-confirmation suppresses false alarms and confirms real drift; timed pause suppresses kills")
    func passiveMonitorReconfirmAndTimedPause() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            _ = try await store.saveSettings(AppSettings(
                baselineIP: "192.0.2.69",
                autoKillOnAnomalyEnabled: true,
                killOnBaselineMismatch: true,
                confirmBaselineMismatchBeforeKill: true,
                guardTargetApps: GuardTargetApp.defaultTargets
            ))
            _ = try await store.recordReport(makeReport(ipv4: "192.0.2.69", trigger: .appOpen))

            actor KillCounter {
                var events: [ImmediateAnomalyEvent] = []
                func record(_ e: ImmediateAnomalyEvent) { events.append(e) }
            }
            let kills = KillCounter()

            // Case 1: 1.1.1.1 transiently deviates, claude.ai confirms baseline -> MUST NOT kill or escalate!
            let falseAlarmQuick = MockQuickIPProbe(
                results: [QuickIPResult(ipv4: "203.0.113.55", colo: "LAX", loc: "US", source: "1.1.1.1/cdn-cgi/trace")],
                claudeConfirmResults: [QuickIPResult(ipv4: "192.0.2.69", colo: "SJC", loc: "US", source: "claude.ai/cdn-cgi/trace")]
            )
            let fullProbe1 = MockStabilityProbe(nextIPv4: "192.0.2.69")
            let monitor1 = PassiveMonitor(
                quickProbe: falseAlarmQuick,
                stabilityProbe: fullProbe1,
                historyStore: store,
                enableSystemObservers: false,
                onImmediateAnomaly: { event in
                    await kills.record(event)
                    return nil
                }
            )
            let event1 = await monitor1.performCheck(trigger: .passiveIPChange)
            #expect(event1 == nil)
            #expect(await falseAlarmQuick.claudeConfirmCallCount == 1)
            #expect(await kills.events.isEmpty)
            #expect(await fullProbe1.calls.isEmpty)

            // Case 2: Both 1.1.1.1 and claude.ai confirm drift -> MUST fire immediate kill with confirmed IP!
            let realDriftQuick = MockQuickIPProbe(
                results: [QuickIPResult(ipv4: "203.0.113.55", colo: "LAX", loc: "JP", source: "1.1.1.1/cdn-cgi/trace")],
                claudeConfirmResults: [QuickIPResult(ipv4: "203.0.113.88", colo: "NRT", loc: "JP", source: "claude.ai/cdn-cgi/trace")]
            )
            let fullProbe2 = MockStabilityProbe(nextIPv4: "203.0.113.88")
            let monitor2 = PassiveMonitor(
                quickProbe: realDriftQuick,
                stabilityProbe: fullProbe2,
                historyStore: store,
                enableSystemObservers: false,
                onImmediateAnomaly: { event in
                    await kills.record(event)
                    return nil
                }
            )
            _ = await monitor2.performCheck(trigger: .passiveIPChange)
            #expect(await realDriftQuick.claudeConfirmCallCount == 1)
            #expect(await kills.events.count == 1)
            #expect(await kills.events.first?.detectedIP == "203.0.113.88")

            // Case 3: Guard paused -> drift is still recorded in history, but NO immediate kill fires!
            _ = try await store.updateSettings { s in
                s.guardPausedUntil = Date().addingTimeInterval(600)
                s.confirmBaselineMismatchBeforeKill = false
            }
            let pausedDriftQuick = MockQuickIPProbe(
                results: [QuickIPResult(ipv4: "198.51.100.44", colo: "SIN", loc: "SG", source: "1.1.1.1/cdn-cgi/trace")]
            )
            let fullProbe3 = MockStabilityProbe(nextIPv4: "198.51.100.44")
            let monitor3 = PassiveMonitor(
                quickProbe: pausedDriftQuick,
                stabilityProbe: fullProbe3,
                historyStore: store,
                enableSystemObservers: false,
                onImmediateAnomaly: { event in
                    await kills.record(event)
                    return nil
                }
            )
            let pausedEvent = await monitor3.performCheck(trigger: .passiveIPChange)
            #expect(pausedEvent != nil)
            #expect(await kills.events.count == 1) // unchanged!
        }
    }

    @Test("Launch Gate intercepts relaunch while tripped, auto-recovers when egress returns to baseline, and respects timed pause")
    @MainActor
    func launchGateInterceptsAndRecovers() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let dir = scratch.url

        let store = HistoryStore(baseDirectory: dir)
        _ = try await store.saveSettings(AppSettings(
            baselineIP: "192.0.2.69",
            passiveMonitoringEnabled: false,
            notifyOnIPChange: false,
            autoKillOnAnomalyEnabled: true,
            killOnBaselineMismatch: true,
            blockRelaunchWhileTripped: true,
            guardTargetApps: GuardTargetApp.defaultTargets
        ))

        let backend = FakeProcesses()
        let claudeSnap = RunningProcessSnapshot(
            pid: 41001,
            parentPID: 1,
            uid: 501,
            executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
            bundleIdentifier: GuardTargetApp.claudeDesktopID,
            appBundlePath: "/Applications/Claude.app"
        )
        backend.processes = [claudeSnap]

        let quickProbe = MockQuickIPProbe(
            results: [
                QuickIPResult(ipv4: "203.0.113.99", colo: "NRT", loc: "JP", source: "1.1.1.1/cdn-cgi/trace")
            ],
            claudeConfirmResults: [
                // First relaunch check: still deviated -> intercept & kill!
                QuickIPResult(ipv4: "203.0.113.99", colo: "NRT", loc: "JP", source: "claude.ai/cdn-cgi/trace"),
                // Second relaunch check: recovered to baseline -> auto-unlock & allow!
                QuickIPResult(ipv4: "192.0.2.69", colo: "SJC", loc: "US", source: "claude.ai/cdn-cgi/trace")
            ]
        )
        let fullProbe = MockStabilityProbe(nextIPv4: "203.0.113.99")
        let passiveMonitor = PassiveMonitor(
            quickProbe: quickProbe,
            stabilityProbe: fullProbe,
            historyStore: store,
            enableSystemObservers: false
        )
        let vm = AppViewModel(
            quickProbe: quickProbe,
            stabilityProbe: fullProbe,
            historyStore: store,
            passiveMonitor: passiveMonitor,
            launchAtLoginManager: LaunchAtLoginManager(launchAgentsDirectory: dir),
            processGuard: ProcessGuardManager(backend: backend),
            enableLaunchGateObserver: false
        )
        await vm.bootstrap()

        // The guard runs before a quiet login launch would return.
        await vm.passiveMonitor.waitForRequestedCheck()
        #expect(vm.isGuardTripped == true)
        #expect(backend.killedPIDs == [41001])
        // A backend which omitted the birth time can only attest to a sent signal.
        #expect(vm.lastGuardObservation?.sentCount == 1)
        #expect(vm.lastGuardObservation?.finished == true)
        #expect(vm.lastGuardObservation?.exitMS == nil)
        #expect(backend.queries.isEmpty)

        // Simulate user relaunching Claude while still deviated -> MUST intercept & kill!
        let relaunchedClaude = RunningProcessSnapshot(
            pid: 41002,
            parentPID: 1,
            uid: 501,
            executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
            bundleIdentifier: GuardTargetApp.claudeDesktopID,
            appBundlePath: "/Applications/Claude.app"
        )
        backend.processes = [relaunchedClaude]
        let intercepted = await vm.handleLaunchedApplication(
            pid: 41002,
            bundleIdentifier: GuardTargetApp.claudeDesktopID,
            executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
            bundlePath: "/Applications/Claude.app"
        )
        #expect(intercepted == true)
        #expect(backend.killedPIDs.contains(41002))
        #expect(vm.lastGuardAction?.trigger == .launchGate)
        let untracked = try #require(vm.lastGuardObservation)
        #expect(untracked.finished && untracked.sentCount == 1 && untracked.confirmedCount == 0)
        #expect(untracked.exitMS == nil && backend.queries.isEmpty)
        #expect(vm.isGuardTripped == true)

        // Pause guard -> relaunch must NOT be intercepted while paused
        vm.pauseGuard(minutes: 15)
        let interceptedWhilePaused = await vm.handleLaunchedApplication(
            pid: 41003,
            bundleIdentifier: GuardTargetApp.claudeDesktopID,
            executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
            bundlePath: "/Applications/Claude.app"
        )
        #expect(interceptedWhilePaused == false)
        vm.resumeGuardImmediately()
        await vm.monitorUpdateTask?.value
        await vm.passiveMonitor.waitForRequestedCheck()

        // Simulate user relaunching Claude after router recovered to baseline -> auto-unlocks & allows!
        backend.processes = [desktopProcess(41004)]
        let recoveredIntercepted = await vm.handleLaunchedApplication(
            pid: 41004,
            bundleIdentifier: GuardTargetApp.claudeDesktopID,
            executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
            bundlePath: "/Applications/Claude.app"
        )
        #expect(recoveredIntercepted == false)
        #expect(vm.isGuardTripped == false)
        #expect(!backend.killedPIDs.contains(41004))
        await vm.shutdown()
    }

    @Test("ProcessSocketAuditProbe inspects live loopback TCP socket on current PID with accurate host-order port", .enabled(if: ProcessInfo.processInfo.environment["SHADOWSTABLE_TEST_SYSTEM"] == "1"))
    func liveDarwinSocketInspection() throws {
        // Ensure basic Darwin libproc inspection always executes cleanly on our own PID.
        _ = ProcessSocketAuditProbe.inspectActiveSockets(pid: getpid(), appName: "SelfTest")

        // Bind a local ephemeral TCP listener on 127.0.0.1 and connect a client socket to it.
        let listenFD = socket(AF_INET, SOCK_STREAM, 0)
        guard listenFD >= 0 else {
            Issue.record("Failed to create listen socket (errno=\(errno))")
            return
        }
        defer { close(listenFD) }

        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        _ = setsockopt(listenFD, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var listenAddr = sockaddr_in()
        listenAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        listenAddr.sin_family = sa_family_t(AF_INET)
        listenAddr.sin_port = 0
        listenAddr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let bindRC = withUnsafePointer(to: &listenAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(listenFD, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if bindRC != 0 && (errno == EPERM || errno == EACCES) {
            return // Restricted sandbox prohibits local port binding
        }
        try #require(bindRC == 0)
        try #require(listen(listenFD, 4) == 0)

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRC = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                getsockname(listenFD, sockPtr, &boundLen)
            }
        }
        try #require(nameRC == 0)
        let listenPort = UInt16(bigEndian: boundAddr.sin_port)
        try #require(listenPort > 0)

        let clientFD = socket(AF_INET, SOCK_STREAM, 0)
        try #require(clientFD >= 0)
        defer { close(clientFD) }

        let connectRC = withUnsafePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(clientFD, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if connectRC != 0 && (errno == EPERM || errno == EACCES) {
            return // Restricted sandbox prohibits outbound loopback TCP connect
        }
        try #require(connectRC == 0)

        let acceptedFD = accept(listenFD, nil, nil)
        try #require(acceptedFD >= 0)
        defer { close(acceptedFD) }

        let inspected = ProcessSocketAuditProbe.inspectActiveSockets(pid: getpid(), appName: "SelfTest")
        let matched = inspected.contains { conn in
            conn.protocolName == "TCP" && conn.remoteIP == "127.0.0.1" && conn.remotePort == listenPort && !conn.isIPv6
        }
        #expect(matched == true)
    }

    @Test("StatusBarController keeps button.toolTip permanently nil, deduplicates icon updates, and decouples menu passive refresh", .enabled(if: ProcessInfo.processInfo.environment["SHADOWSTABLE_TEST_SYSTEM"] == "1"))
    @MainActor
    func statusBarTooltipNeverAttachedAndIconDeduplicated() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let dir = scratch.url

        let store = HistoryStore(baseDirectory: dir)
        _ = try await store.saveSettings(AppSettings(
            baselineIP: "198.51.100.181",
            additionalBaselineIPs: ["192.0.2.69"],
            passiveMonitoringEnabled: false,
            notifyOnIPChange: false,
            autoKillOnAnomalyEnabled: false
        ))
        _ = try await store.recordReport(makeReport(ipv4: "198.51.100.181", trigger: .manualClick, verdict: .caution))

        let quickProbe = MockQuickIPProbe(results: [])
        let fullProbe = MockStabilityProbe(nextIPv4: "198.51.100.181", nextColo: "SEA")
        let passiveMonitor = PassiveMonitor(
            quickProbe: quickProbe,
            stabilityProbe: fullProbe,
            historyStore: store,
            enableSystemObservers: false
        )
        let vm = AppViewModel(
            quickProbe: quickProbe,
            stabilityProbe: fullProbe,
            historyStore: store,
            passiveMonitor: passiveMonitor,
            launchAtLoginManager: LaunchAtLoginManager(launchAgentsDirectory: dir),
            processGuard: ProcessGuardManager(backend: FakeProcesses()),
            enableLaunchGateObserver: false
        )
        await vm.bootstrap()
        defer { Task { await vm.shutdown() } }

        var statusBarNotifyCount = 0
        vm.onStatusBarNeedsUpdate = {
            statusBarNotifyCount += 1
        }

        // Menu-open refresh must NOT call back into status-bar button redraws
        await vm.refreshPassiveStatus(notifyStatusBar: false)
        #expect(statusBarNotifyCount == 0)
        // Standard refresh keeps notifying listeners
        await vm.refreshPassiveStatus()
        #expect(statusBarNotifyCount == 1)

        let controller = StatusBarController(
            viewModel: vm,
            onOpenMainWindow: {},
            onQuitApp: {}
        )
        let button = NSButton()
        button.toolTip = "stale tooltip should be cleared"

        #expect(controller.currentButtonVisualState() == .off)
        #expect(vm.currentIPv4 == nil)
        vm.latestReport = makeReport(ipv4: "198.51.100.181", trigger: .manualClick, verdict: .caution)
        controller.applyStatusButtonAppearance(to: button)
        #expect(button.toolTip == nil)
        let firstImage = button.image
        #expect(firstImage != nil)
        #expect(controller.currentButtonVisualState() == .verdict(.caution))
        #expect(button.accessibilityLabel()?.contains("198.51.100.181") == true)
        #expect(button.accessibilityLabel()?.contains(expectedTranslation("基线：一致", "基線：一致", "Совпадает с эталоном", "Baseline matches")) == true)

        // Calling again with identical visual state must reuse the same NSImage instance
        controller.applyStatusButtonAppearance(to: button)
        #expect(button.toolTip == nil)
        #expect(button.image === firstImage)

        // Switch contrast without changing the alert, then change risk while tracking.
        let wasDark = button.effectiveAppearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
        button.appearance = NSAppearance(named: wasDark ? .aqua : .darkAqua)
        controller.applyStatusButtonAppearance(to: button)
        let themed = try #require(button.image)
        #expect(themed !== firstImage)
        let dummyMenu = NSMenu()
        controller.menuWillOpen(dummyMenu)
        vm.latestReport = makeReport(ipv4: "198.51.100.181", trigger: .manualClick, verdict: .blocked)
        controller.applyStatusButtonAppearance(to: button)
        let warning = try #require(button.image)
        #expect(controller.currentButtonVisualState() == .verdict(.blocked))
        #expect(warning !== themed)
        controller.refresh()
        controller.menuDidClose(dummyMenu)
        controller.applyStatusButtonAppearance(to: button)
        #expect(button.image === warning)
        #expect(button.toolTip == nil)
    }

    @Test("Menu alert summaries use localized check titles and hide when clean")
    @MainActor
    func localizedMenuAlertSummary() {
        let warning = StabilityProbeService().buildProxyProcessesCheck(
            conflicts: ProxyConflictReport(conflictingProcesses: ["Fixture"], activeTUNs: [])
        )
        #expect(warning.status == .warn)
        let warnReport = StabilityReport(
            trigger: .manualClick,
            snapshot: IPSnapshot(ipv4: "203.0.113.10"),
            checks: [warning],
            overallVerdict: .caution,
            summary: "",
            ipChangedFromPrevious: false,
            matchesBaseline: true,
            durationMs: 500
        )
        let warnLine = StatusBarController.MenuAlerts(report: warnReport, rules: [:]).summaryLine
        #expect(warnLine?.text == expectedTranslation(
            "留意项：本地代理软件冲突检查", "留意項：本機代理軟體衝突檢查",
            "Предупреждения: Конфликты локальных прокси", "Warnings: Local proxy conflicts"
        ))

        let cleanReport = makeReport(ipv4: "203.0.113.10", trigger: .manualClick, verdict: .ready)
        #expect(StatusBarController.MenuAlerts(report: cleanReport, rules: [:]).summaryLine == nil)
    }

    @Test("Muting both warnings turns the live monitor green immediately and restoring one brings it back")
    @MainActor
    func statusMenuRespectsSavedMutes() async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let quick = MockQuickIPProbe(results: [])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: ip, passiveMonitoringEnabled: true, notifyOnIPChange: false),
                quick: quick, full: MockStabilityProbe(nextIPv4: ip), backend: FakeProcesses(),
                timerIntervalOverrideSeconds: 3600)
            let first = CheckItemResult(id: "dns.udp_stun_leak", category: .dnsAndLeak, title: "STUN", status: .warn, value: "")
            let second = CheckItemResult(id: "claude.dependencies", category: .claudeReachability, title: "Payment", status: .warn, value: "")
            let report = StabilityReport(trigger: .manualClick, snapshot: IPSnapshot(ipv4: ip),
                checks: [first, second], overallVerdict: .caution, summary: "fixture",
                baselineIP: ip, ipChangedFromPrevious: false, matchesBaseline: true, durationMs: 1)
            let menu = StatusBarController(viewModel: vm, onOpenMainWindow: {}, onQuitApp: {})
            #expect(menu.currentButtonVisualState() == .off)
            vm.latestReport = report
            #expect(menu.currentButtonVisualState() == .verdict(.caution))
            var refreshed: StatusBarController.StatusButtonVisualState?
            vm.onStatusBarNeedsUpdate = { refreshed = menu.currentButtonVisualState() }
            let revision = vm.passiveMonitor.revision.current
            let one = try #require(vm.setCheckAlert(.init(warn: .mute), for: first.id))
            #expect(refreshed == .verdict(.caution))
            #expect(menu.menuAlerts.summaryLine?.text.contains("STUN") == false)
            #expect(menu.menuAlerts.summaryLine?.text.contains("Payment") == true)
            let two = try #require(vm.setCheckAlert(.init(warn: .mute), for: second.id))
            #expect(refreshed == .monitorOnlyClear)
            #expect(await one.value)
            #expect(await two.value)
            #expect(menu.menuAlerts.summaryLine == nil)
            let label = menu.buildAccessibilitySummary(menu.menuAlerts)
            #expect(label.contains(L10n.text("ui.menu.noAlerts")))
            #expect(label.contains(L10n.text("ui.menu.mutedCount", 2)))
            #expect(!label.contains(L10n.text("ui.pastWarn")))
            #expect(vm.latestReport == report && vm.lastReportTitle == L10n.text("ui.pastWarn"))
            #expect(!vm.settings.guardEnabled)
            let saved = await HistoryStore(baseDirectory: dir).getSettings()
            #expect(StatusBarController.MenuAlerts(report: report, rules: saved.checkAlerts).verdict == .ready)
            let restore = try #require(vm.setCheckAlert(.init(), for: second.id))
            #expect(refreshed == .verdict(.caution))
            #expect(await restore.value)
            #expect(vm.passiveMonitor.revision.current == revision)
            #expect(await quick.callCount == 0)
            vm.onStatusBarNeedsUpdate = nil
            await vm.shutdown()
        }
    }

    @Test("Menu mutes are severity-specific and cannot hide independent network or protection states")
    @MainActor
    func menuAlertPriorities() async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.16"
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: []), full: MockStabilityProbe(nextIPv4: ip),
                backend: FakeProcesses(), timerIntervalOverrideSeconds: 3600)
            let menu = StatusBarController(viewModel: vm, onOpenMainWindow: {}, onQuitApp: {})
            let key = "dns.udp_stun_leak"
            func report(_ verdict: OverallVerdict, changed: Bool = false, matches: Bool = true,
                        includeWarning: Bool = false) -> StabilityReport {
                var rows = [CheckItemResult(id: key, category: .dnsAndLeak, title: "STUN",
                    status: verdict == .blocked ? .fail : .warn, value: "", latencyMs: 500)]
                if includeWarning {
                    rows.insert(CheckItemResult(id: "claude.dependencies", category: .claudeReachability,
                        title: "Payment", status: .warn, value: ""), at: 0)
                }
                return StabilityReport(trigger: .manualClick, snapshot: IPSnapshot(ipv4: ip),
                    checks: rows, overallVerdict: verdict, summary: "",
                    ipChangedFromPrevious: changed, matchesBaseline: matches, durationMs: 1)
            }
            vm.settings.checkAlerts[key] = .init(warn: .mute, overMS: 200)
            vm.latestReport = report(.caution, changed: true)
            #expect(menu.currentButtonVisualState() == .verdict(.caution))
            vm.latestReport = report(.caution, matches: false)
            #expect(menu.currentButtonVisualState() == .verdict(.caution))
            vm.latestReport = report(.blocked, includeWarning: true)
            #expect(menu.currentButtonVisualState() == .verdict(.blocked))
            #expect(menu.menuAlerts.summaryLine?.text.contains("STUN") == true)
            #expect(menu.menuAlerts.summaryLine?.text.contains("Payment") == false)
            vm.settings.checkAlerts[key] = .init(fail: .mute)
            #expect(menu.currentButtonVisualState() == .verdict(.caution))
            #expect(menu.menuAlerts.summaryLine?.text.contains("Payment") == true)
            vm.latestReport = report(.blocked)
            #expect(menu.currentButtonVisualState() == .monitorOnlyClear)
            #expect(vm.latestReport?.overallVerdict == .blocked)
            vm.settings.autoKillOnAnomalyEnabled = true
            #expect(menu.currentButtonVisualState() == .verdict(.ready))
            vm.settings.guardPausedUntil = Date().addingTimeInterval(60)
            #expect(menu.currentButtonVisualState() == .paused)
            vm.settings.guardPausedUntil = nil
            vm.isChecking = true
            #expect(menu.currentButtonVisualState() == .checking)
            vm.markGuardTripped(reason: "fixture", baselineOnly: false)
            #expect(menu.currentButtonVisualState() == .guardTripped)
            vm.settings.blockRelaunchWhileTripped = false
            #expect(menu.currentButtonVisualState() == .triggeredWithoutGate)
            await vm.shutdown()
        }
    }

    @Test("HistoryStore backs up corrupt JSON files instead of silently overwriting them, and matches verdict displayName")
    func historyStoreCorruptJSONBackupAndUnifiedSearch() async throws {
        try await withTempDirectory { dir in
            let corruptHistoryURL = dir.appendingPathComponent("history.json")
            let corruptSettingsURL = dir.appendingPathComponent("settings.json")
            try Data("{not-valid-json".utf8).write(to: corruptHistoryURL)
            try Data("[broken".utf8).write(to: corruptSettingsURL)

            let store = HistoryStore(baseDirectory: dir)
            let loaded = await store.loadAll()
            #expect(loaded.history.isEmpty)
            #expect(loaded.settings == .default)

            let warnings = await store.consumeCorruptionWarnings()
            #expect(warnings.count == 2)
            #expect(warnings.contains(where: { $0.contains("history.json") }))
            #expect(warnings.contains(where: { $0.contains("settings.json") }))
            #expect(await store.consumeCorruptionWarnings().isEmpty)

            let files = try FileManager.default.contentsOfDirectory(atPath: dir.path)
            #expect(files.contains(where: { $0.hasPrefix("history.corrupt.") && $0.hasSuffix(".json") }))
            #expect(files.contains(where: { $0.hasPrefix("settings.corrupt.") && $0.hasSuffix(".json") }))

            // Unified search matches verdict displayName consistently with AppViewModel
            _ = try await store.recordReport(makeReport(ipv4: "203.0.113.10", trigger: .manualClick, verdict: .caution))
            let matchedByVerdict = await store.filterHistory(searchText: expectedTranslation("需留意提示", "需留意提示", "Обратите внимание", "Review warnings"))
            #expect(matchedByVerdict.count == 1)
        }
    }

    @Test("PassiveMonitor escalates once for sustained country drift on unchanged IP instead of writing disk every interval")
    func passiveMonitorSustainedCountryDriftDoesNotSpamDisk() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            _ = try await store.saveSettings(AppSettings(
                allowedCountryCodes: ["US"],
                autoKillOnAnomalyEnabled: false
            ))
            _ = try await store.recordReport(makeReport(ipv4: "203.0.113.55", trigger: .appOpen))

            let quick = MockQuickIPProbe(
                results: [
                    QuickIPResult(ipv4: "203.0.113.55", colo: "NRT", loc: "JP", source: "1.1.1.1/cdn-cgi/trace"),
                    QuickIPResult(ipv4: "203.0.113.55", colo: "NRT", loc: "JP", source: "1.1.1.1/cdn-cgi/trace")
                ]
            )
            let full = MockStabilityProbe(nextIPv4: "203.0.113.55", nextColo: "NRT")
            let monitor = PassiveMonitor(
                quickProbe: quick,
                stabilityProbe: full,
                historyStore: store,
                enableSystemObservers: false
            )

            // First check: new country deviation -> escalates once
            let first = await monitor.performCheck(trigger: .passiveIPChange)
            #expect(first != nil)
            #expect(await full.calls.count == 1)

            // Second check: same IP + same deviated country -> zero extra full check, zero disk write
            let second = await monitor.performCheck(trigger: .passiveIPChange)
            #expect(second == nil)
            #expect(await full.calls.count == 1)
        }
    }

    @Test("AppViewModel serializes rapid settings toggles in order and builds masked diagnostic summary")
    @MainActor
    func appViewModelSerializedSettingsAndSanitizedDiagnostics() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let dir = scratch.url

        let store = HistoryStore(baseDirectory: dir)
        let quick = MockQuickIPProbe(results: [])
        let full = MockStabilityProbe(nextIPv4: "203.0.113.42", nextColo: "SJC")
        let vm = AppViewModel(
            quickProbe: quick,
            stabilityProbe: full,
            historyStore: store,
            passiveMonitor: PassiveMonitor(quickProbe: quick, stabilityProbe: full, historyStore: store, enableSystemObservers: false),
            launchAtLoginManager: LaunchAtLoginManager(launchAgentsDirectory: dir),
            processGuard: ProcessGuardManager(backend: FakeProcesses()),
            enableLaunchGateObserver: false
        )
        await vm.bootstrap()

        // Rapid sequential mutations must persist the final combined state without out-of-order clobbering
        vm.setIgnoreStripeDependencyWarning(true)
        vm.setKillOnNetworkUnreachable(true)
        vm.setConfirmBaselineMismatchBeforeKill(true)
        vm.setNotifyOnIPChange(false)
        _ = vm.pinBaselineIP("203.0.113.42")
        await vm.shutdown()

        let persisted = await store.getSettings()
        #expect(persisted.ignoreStripeDependencyWarning == true)
        #expect(persisted.killOnNetworkUnreachable == true)
        #expect(persisted.confirmBaselineMismatchBeforeKill == true)
        #expect(persisted.notifyOnIPChange == false)
        #expect(persisted.baselineIP == "203.0.113.42")

        // Sanitized diagnostic summary masks last two octets of egress IPv4
        #expect(AppViewModel.maskIPv4("203.0.113.42") == "203.0.x.x")
        let summary = vm.buildSanitizedDiagnosticSummary()
        #expect(summary.contains(expectedTranslation(
            "shadowStable 诊断摘要", "shadowStable 診斷摘要",
            "Диагностика shadowStable", "shadowStable diagnostics"
        )))
        #expect(!summary.contains("203.0.113.42"))
    }
}

extension CoreTests {
    @Test("The default one-second guard timer switches back to ordinary monitoring on pause")
    @MainActor
    func defaultGuardTimerAndPause() async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            let quick = MockQuickIPProbe(results: [], fallback: safe)
            let full = MockStabilityProbe(nextIPv4: safe.ipv4)
            let backend = FakeProcesses([desktopProcess(150)])
            let start = ContinuousClock.now
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: quick, full: full, backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await eventually { await quick.guardCalls >= 2 })
            #expect(ContinuousClock.now - start >= .milliseconds(850))
            #expect(await full.calls.count == 1)
            #expect(await vm.historyStore.getHistory().count == 1)
            vm.pauseGuard(minutes: 15)
            await vm.monitorUpdateTask?.value
            let before = await quick.callCount
            try await Task.sleep(for: .milliseconds(1150))
            #expect(await quick.callCount == before)
            // A real wake still checks the network, using the ordinary service.
            await vm.passiveMonitor.handleSystemWake()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await quick.callCount == before + 1)
            #expect(await quick.guardCalls == before)
            #expect(backend.attempts.isEmpty)
            await vm.shutdown()
        }
    }

    @Test("Empty local scans never accelerate network probes, including fast CLI discovery", arguments: [true, false])
    @MainActor
    func noTargetKeepsOrdinaryMinutes(_ cli: Bool) async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            let quick = MockQuickIPProbe(results: [], fallback: safe)
            let full = MockStabilityProbe(nextIPv4: safe.ipv4)
            let backend = FakeProcesses()
            let vm = try await testViewModel(dir: dir, settings: AppSettings(
                passiveCheckIntervalMinutes: 1, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                guardTargetApps: cli ? GuardTargetApp.defaultTargets : [GuardTargetApp.defaultTargets[0]]),
                quick: quick, full: full, backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            await vm.guardStatusScanTask?.value
            let scans = backend.enumerations
            for _ in 0..<59 { await vm.passiveMonitor.handleTimerTick() }
            #expect(await quick.callCount == 1)
            #expect(backend.enumerations - scans == (cli ? 59 : 12))
            await vm.passiveMonitor.handleTimerTick()
            #expect(await quick.guardCalls == 2)
            #expect(await full.calls.count == 1)
            #expect(await vm.historyStore.getHistory().count == 1)
            await vm.shutdown()
        }
    }

    @Test("Busy quick probes skip activity scans and stale failures never become offline actions",
          arguments: [true, false])
    @MainActor
    func slowGuardProbeAndCancelledFailure(_ cancel: Bool) async throws {
        actor HeldQuick: QuickIPProbing {
            let gate = ProbeGate()
            private(set) var calls = 0
            func fetchQuickIP() async -> QuickIPResult? {
                calls += 1
                if calls == 2 {
                    await gate.wait()
                    return nil
                }
                return QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            }
        }
        try await withTempDirectory { dir in
            let quick = HeldQuick()
            let backend = FakeProcesses([desktopProcess(151)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnNetworkUnreachable: true),
                quick: quick, full: MockStabilityProbe(nextIPv4: "192.0.2.11"), backend: backend)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            let sample = Task { await monitor.handleTimerTick() }
            #expect(await eventually { await quick.gate.count == 1 })
            for _ in 0..<20 { await monitor.handleTimerTick() }
            #expect(await quick.calls == 2)
            #expect(backend.identityChecks.isEmpty)
            if cancel {
                sample.cancel()
            } else {
                await monitor.handleSystemWake()
                await monitor.waitForRequestedCheck()
                #expect(await quick.calls == 3)
            }
            await quick.gate.open()
            await sample.value
            #expect(backend.attempts.isEmpty)
            #expect(!vm.isGuardTripped)
            await monitor.handleTimerTick()
            #expect(await quick.calls == (cancel ? 3 : 4))
            await vm.shutdown()
        }
    }

    @Test("Slow periodic diagnostics retain only the latest review while quick enforcement stays live")
    @MainActor
    func boundedPeriodicReviews() async throws {
        actor SlowFull: StabilityProbing {
            let gate = ProbeGate()
            private(set) var calls = 0
            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                calls += 1
                if calls == 2 { await gate.wait() }
                return makeReport(ipv4: calls == 1 ? "192.0.2.11" : "203.0.113.44", trigger: trigger)
            }
        }
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "mock")
            let moved = QuickIPResult(ipv4: "203.0.113.44", loc: "US", source: "mock")
            let fallback = QuickIPResult(ipv4: moved.ipv4, source: "fallback")
            let blocked = QuickIPResult(ipv4: moved.ipv4, loc: "JP", source: "mock")
            let noLocation = (0..<12).map { $0.isMultiple(of: 2) ? fallback : moved }
            let alternating = (0..<12).map { $0.isMultiple(of: 2) ? safe : moved }
            let quick = MockQuickIPProbe(results: [safe, moved] + noLocation + alternating + [blocked])
            let full = SlowFull()
            let backend = FakeProcesses([desktopProcess(152)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(
                allowedCountryCodes: ["US"], notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: quick, full: full, backend: backend)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            let firstPoll = Task { await monitor.handleTimerTick() }
            #expect(await eventually { await full.gate.count == 1 })
            let original = monitor.revision.current
            for _ in noLocation { await monitor.handleTimerTick() }
            #expect(monitor.revision.current == original)
            for _ in alternating { await monitor.handleTimerTick() }
            #expect(backend.attempts.isEmpty)
            await monitor.handleTimerTick()
            #expect(backend.attempts == [152])
            #expect(await full.calls == 2)
            #expect(monitor.revision.isChecking)
            await full.gate.open()
            await firstPoll.value
            #expect(await full.calls == 3)
            #expect(!monitor.revision.isChecking)
            #expect(await vm.historyStore.getHistory().count == 2)
            #expect(backend.attempts == [152])
            await vm.shutdown()
        }
    }

    @Test("Rapid alternation between allowed addresses cannot force a full report per second")
    @MainActor
    func stablePollingLimitsDiagnostics() async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "mock")
            let moved = QuickIPResult(ipv4: "203.0.113.44", loc: "US", source: "mock")
            let blocked = QuickIPResult(ipv4: moved.ipv4, loc: "JP", source: "mock")
            let changes = (0..<10).map { $0.isMultiple(of: 2) ? moved : safe }
            let quick = MockQuickIPProbe(results: [safe] + changes + [blocked])
            let backend = FakeProcesses([desktopProcess(153)])
            let full = MockStabilityProbe(nextIPv4: safe.ipv4)
            let vm = try await testViewModel(dir: dir, settings: AppSettings(
                allowedCountryCodes: ["US"], notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: quick, full: full, backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            for _ in changes { await vm.passiveMonitor.handleTimerTick() }
            #expect(await full.calls.count == 2)
            #expect(await vm.historyStore.getHistory().count == 2)
            #expect(backend.attempts.isEmpty)
            await vm.passiveMonitor.handleTimerTick()
            #expect(backend.attempts == [153])
            await vm.shutdown()
        }
    }

    @Test("A previous safe review cannot suppress a newly inconclusive second probe")
    @MainActor
    func immediateReviewAfterSafeConfirmation() async throws {
        actor Reviews: StabilityProbing {
            private(set) var calls = 0
            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                calls += 1
                return makeReport(ipv4: calls == 1 ? baselineIP : "203.0.113.44", trigger: trigger)
            }
        }
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            let drift = QuickIPResult(ipv4: "203.0.113.44", source: "mock")
            let quick = MockQuickIPProbe(results: [drift, drift], claudeConfirmResults: [safe, nil])
            let backend = FakeProcesses([desktopProcess(154)])
            let full = Reviews()
            let vm = try await testViewModel(dir: dir, settings: AppSettings(
                baselineIP: safe.ipv4, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                confirmBaselineMismatchBeforeKill: true), quick: quick, full: full, backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(backend.attempts.isEmpty)
            await vm.passiveMonitor.handleTimerTick()
            #expect(await quick.claudeConfirmCallCount == 2)
            #expect(await full.calls == 2)
            #expect(backend.attempts == [154])
            await vm.shutdown()
        }
    }

    @Test("An unchanged first hop must not let an older full report override a new confirmation",
          arguments: ["drift", "recovery", "unchanged", "region"])
    @MainActor
    func supersedeByConfirmation(_ scenario: String) async throws {
        actor Reports: StabilityProbing {
            let gate = ProbeGate()
            let old: StabilityReport
            let fresh: StabilityReport
            private(set) var count = 0
            init(_ old: StabilityReport, _ fresh: StabilityReport) {
                self.old = old
                self.fresh = fresh
            }
            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                count += 1
                if count == 1 { await gate.wait(); return old }
                return fresh
            }
        }
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "mock")
            let drift = QuickIPResult(ipv4: "203.0.113.44", loc: "JP", source: "mock")
            let region = QuickIPResult(ipv4: safe.ipv4, loc: "JP", source: "mock")
            let danger = scenario == "drift" || scenario == "region"
            let latest = scenario == "region" ? region : (danger ? drift : safe)
            let quick = MockQuickIPProbe(results: [drift, drift],
                claudeConfirmResults: [scenario == "recovery" ? nil : safe, latest])
            let old = makeReport(ipv4: scenario == "recovery" ? drift.ipv4 : safe.ipv4)
            let fresh = StabilityReport(trigger: .passiveIPChange,
                snapshot: IPSnapshot(ipv4: latest.ipv4, countryCode: latest.loc), checks: [],
                overallVerdict: danger ? .blocked : .ready, summary: "fresh", ipChangedFromPrevious: false,
                matchesBaseline: latest.ipv4 == safe.ipv4, durationMs: 1)
            let full = Reports(old, fresh)
            let fake = FakeProcesses([desktopProcess(155)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: safe.ipv4,
                allowedCountryCodes: ["US"], notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                confirmBaselineMismatchBeforeKill: true), quick: quick, full: full, backend: fake, recordedIP: safe.ipv4)
            let monitor = vm.passiveMonitor
            #expect(await eventually { await full.gate.count == 1 })
            await monitor.handleTimerTick()
            #expect(fake.attempts == (danger ? [155] : []))
            await full.gate.open()
            await monitor.waitForRequestedCheck()
            #expect(await quick.claudeConfirmCallCount == 2)
            #expect(await full.count == (scenario == "unchanged" ? 1 : 2))
            #expect(vm.latestReport?.id == (scenario == "unchanged" ? old.id : fresh.id))
            #expect(vm.isGuardTripped == danger)
            if scenario != "unchanged" { #expect(vm.canSafelyLaunchProtectedApps == !danger) }
            #expect(fake.attempts == (danger ? [155] : []))
            #expect(await vm.historyStore.getHistory().count == 2)
            await vm.shutdown()
        }
    }

    @Test("Direct confirmation wins over fallback-only drift and preserves independent risk",
          arguments: ["fallback", "newMain", "leak", "conflictingReady"])
    @MainActor
    func conflictingRouteEvidence(_ source: String) async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "mock")
            let drift = QuickIPResult(ipv4: "203.0.113.44", loc: "US", source: "mock")
            let quick = MockQuickIPProbe(results: [drift],
                claudeConfirmResults: [source == "conflictingReady" ? drift : safe])
            let checks = source == "leak" ? [CheckItemResult(id: "dns.a_record_leak", category: .dnsAndLeak,
                title: "DNS", status: .fail, value: "leak")] : []
            let allowed = source == "conflictingReady"
            let gate = ProbeGate()
            await gate.open()
            let full = HeldFullProbe(gate: gate, report: StabilityReport(trigger: .passiveNetworkChange,
                snapshot: IPSnapshot(ipv4: allowed ? safe.ipv4 : drift.ipv4, countryCode: "US",
                                     mainSiteIPv4Verified: source == "newMain"),
                checks: checks, overallVerdict: allowed ? .ready : (checks.isEmpty ? .caution : .blocked),
                summary: "mock", ipChangedFromPrevious: !allowed, matchesBaseline: allowed, durationMs: 1))
            let backend = FakeProcesses([desktopProcess(159)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: safe.ipv4,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, confirmBaselineMismatchBeforeKill: true),
                quick: quick, full: full, backend: backend, recordedIP: safe.ipv4)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(backend.attempts == (source == "fallback" ? [] : [159]))
            #expect(vm.isGuardTripped == (source != "fallback"))
            #expect(!vm.canSafelyLaunchProtectedApps)
            await vm.shutdown()
        }
    }

    @Test("Launch recovery only disqualifies conflicting fallback evidence in its follow-up check",
          arguments: ["fallback", "newMain", "leak"])
    @MainActor
    func launchRecoveryFollowUp(_ source: String) async throws {
        actor Reports: StabilityProbing {
            let source: String
            let drift: String
            private(set) var calls = 0
            init(_ source: String, drift: String) { self.source = source; self.drift = drift }
            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                calls += 1
                let checks = calls == 2 && source == "leak" ? [CheckItemResult(id: "dns.a_record_leak",
                    category: .dnsAndLeak, title: "DNS", status: .fail, value: "leak")] : []
                return StabilityReport(trigger: trigger, snapshot: IPSnapshot(ipv4: drift, countryCode: "US",
                    mainSiteIPv4Verified: calls == 2 && source == "newMain"), checks: checks,
                    overallVerdict: checks.isEmpty ? .caution : .blocked, summary: "mock", baselineIP: baselineIP,
                    previousIP: previousIP, ipChangedFromPrevious: false, matchesBaseline: false, durationMs: 1)
            }
        }
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "direct")
            let drift = QuickIPResult(ipv4: "203.0.113.44", loc: "US", source: "mock")
            let quick = MockQuickIPProbe(results: [drift], claudeConfirmResults: [drift, safe])
            let full = Reports(source, drift: drift.ipv4)
            let backend = FakeProcesses([desktopProcess(5010)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: safe.ipv4,
                passiveMonitoringEnabled: false, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                killOnBlockedVerdict: source == "leak", confirmBaselineMismatchBeforeKill: true),
                quick: quick, full: full, backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(vm.isGuardTrippedByBaselineOnly && backend.attempts == [5010])
            #expect(await full.calls == 1)

            let app = desktopProcess(5019, start: 2)
            backend.processes = [app]
            let intercepted = await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                executablePath: app.executablePath, bundlePath: app.appBundlePath)
            #expect(!intercepted)
            await vm.activeCheckTask?.value
            #expect(await quick.claudeConfirmCallCount == 2)
            #expect(await full.calls == 2)
            #expect(backend.attempts == (source == "fallback" ? [5010] : [5010, 5019]))
            #expect(backend.processes == (source == "fallback" ? [app] : []))
            #expect(vm.isGuardTripped == (source != "fallback"))
            #expect(vm.isGuardTrippedByBaselineOnly == (source == "newMain"))
            await vm.shutdown()
        }
    }

    @Test("Interval edits and target removal preserve one live risk decision and revoke old authority",
          arguments: ["interval", "remove", "removeAndReschedule", "disable"])
    @MainActor
    func retainIndependentRisk(_ change: String) async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            let quick = MockQuickIPProbe(results: [], fallback: safe)
            let gate = ProbeGate()
            let leak = CheckItemResult(id: "dns.a_record_leak", category: .dnsAndLeak, title: "DNS", status: .fail, value: "leak")
            let full = HeldFullProbe(gate: gate, report: StabilityReport(trigger: .passiveNetworkChange,
                snapshot: IPSnapshot(ipv4: safe.ipv4), checks: [leak], overallVerdict: .blocked,
                summary: "DNS", ipChangedFromPrevious: false, matchesBaseline: true, durationMs: 1))
            let cli = RunningProcessSnapshot(pid: 157, parentPID: 1, uid: 501, executablePath: "/opt/bin/claude", startTimeMicros: 1)
            let backend = FakeProcesses([desktopProcess(156), cli])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: safe.ipv4,
                passiveCheckIntervalMinutes: 1, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: quick, full: full, backend: backend, recordedIP: safe.ipv4)
            #expect(await eventually { await gate.count == 1 })
            let removing = change.hasPrefix("remove")
            if removing { vm.removeGuardTarget(id: GuardTargetApp.defaultTargets[1].id) }
            if change == "disable" { vm.setPassiveMonitoringEnabled(false) }
            if change != "remove" { vm.setPassiveCheckIntervalMinutes(2) }
            await vm.monitorUpdateTask?.value
            if removing { #expect(await eventually { await gate.count == 2 }) }
            await gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await quick.guardCalls == (removing ? 2 : 1))
            let expected: [Int32] = change == "disable" ? [] : (removing ? [156] : [156, 157])
            #expect(backend.attempts.sorted() == expected)
            #expect(vm.isGuardTripped == (change != "disable"))
            await vm.shutdown()
        }
    }

    @Test("Invalid responses cannot activate the disconnect rule or indicate an IP change")
    @MainActor
    func invalidQuickResponse() async throws {
        struct Invalid: QuickIPProbing {
            func fetchQuickIP() async -> QuickIPResult? { nil }
            func fetchQuickIPOutcome(guardEnabled: Bool) async -> QuickIPOutcome { .invalidResponse }
        }
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(158)])
            let gate = ProbeGate()
            await gate.open()
            let noIP = makeReport(ipv4: nil, verdict: .caution)
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false,
                autoKillOnAnomalyEnabled: true, killOnNetworkUnreachable: true), quick: Invalid(),
                full: HeldFullProbe(gate: gate, report: noIP), backend: backend, recordedIP: "192.0.2.11")
            await vm.passiveMonitor.waitForRequestedCheck()
            vm.markGuardTripped(reason: "existing", baselineOnly: false)
            let event = try #require(await vm.passiveMonitor.performCheck(trigger: .passiveNetworkChange))
            #expect(event.previousIP == "192.0.2.11")
            #expect(!event.hasIPChange && event.newIP == nil)
            #expect(backend.attempts.isEmpty)
            #expect(vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            await vm.shutdown()
        }
    }

    @Test("Desktop and CLI are independent, exact, and place main processes before inherited-ID helpers")
    func desktopAndCLIIdentity() {
        let desktop = desktopProcess(100)
        let helper = RunningProcessSnapshot(pid: 40, parentPID: 100, uid: 501,
            executablePath: "/Applications/Claude.app/Contents/Frameworks/Helper",
            bundleIdentifier: desktop.bundleIdentifier, appBundlePath: desktop.appBundlePath)
        let embedded = RunningProcessSnapshot(pid: 41, parentPID: 40, uid: 501, executablePath: "/opt/bin/claude")
        let cli = RunningProcessSnapshot(pid: 42, parentPID: 1, uid: 501, executablePath: "/opt/bin/claude")
        let cliChild = RunningProcessSnapshot(pid: 43, parentPID: 42, uid: 501, executablePath: "/opt/bin/node")
        let other = RunningProcessSnapshot(pid: 44, uid: 501, executablePath: "/Other.app/Contents/MacOS/claude",
                                           bundleIdentifier: "org.other", appBundlePath: "/Other.app")
        let replacement = RunningProcessSnapshot(pid: 45, uid: 501, executablePath: desktop.executablePath,
                                                 bundleIdentifier: "org.other", appBundlePath: desktop.appBundlePath)
        let fake = FakeProcesses([helper, embedded, cli, cliChild, desktop, other, replacement])
        let manager = ProcessGuardManager(backend: fake)
        let targets = GuardTargetApp.defaultTargets
        let byTarget = manager.runningPIDsByTarget(targets)
        #expect(byTarget[targets[0].id] == [40, 41, 100])
        #expect(byTarget[targets[1].id] == [42, 43])
        _ = manager.forceQuitTargets([targets[1]], reason: "test", trigger: .manualClick)
        #expect(fake.attempts == [42, 43])
        _ = manager.forceQuitTargets([targets[0]], reason: "test", trigger: .manualClick)
        #expect(fake.attempts == [42, 43, 100, 40, 41])
        #expect(fake.processes == [other, replacement])
        fake.processes = [desktopProcess(100, start: 2)]
        let reused = fake.forceTerminate(desktop, ifCurrent: { true })
        let revoked = fake.forceTerminate(desktopProcess(100, start: 2), ifCurrent: { false })
        #expect(!reused && !revoked)
    }

    @Test("No gateway follows the disconnect switch, unknown exit is never a positive failure")
    func gatewayAndUnknownEvidence() {
        func report(_ check: CheckItemResult, ip: String? = nil) -> StabilityReport {
            StabilityReport(trigger: .passiveWake, snapshot: IPSnapshot(ipv4: ip), checks: [check],
                            overallVerdict: check.status == .fail ? .blocked : .caution, summary: "",
                            ipChangedFromPrevious: false, matchesBaseline: false, durationMs: 1)
        }
        let gateway = CheckItemResult(id: "local.gateway_dns", category: .localEnv, title: "gateway",
                                      status: .fail, value: "no route")
        var settings = AppSettings(autoKillOnAnomalyEnabled: true)
        #expect(GuardPolicyEvaluator.isPureOfflineDisconnect(report(gateway)))
        #expect(GuardPolicyEvaluator.triggerReason(for: report(gateway), settings: settings) == nil)
        #expect(GuardPolicyEvaluator.triggerReason(for: report(gateway, ip: "203.0.113.11"), settings: settings) == nil)
        settings.killOnNetworkUnreachable = true
        #expect(GuardPolicyEvaluator.triggerReason(for: report(gateway), settings: settings) != nil)
        let unknown = CheckItemResult(id: "ip.claude_exit", category: .ipIdentity, title: "exit", status: .warn, value: "unknown")
        #expect(GuardPolicyEvaluator.triggerReason(for: report(unknown), settings: settings) == nil)
        #expect(!GuardPolicyEvaluator.isPureOfflineDisconnect(report(unknown)))
        #expect(AppSettings(allowedCountryCodes: ["US"]).matchesAllowedCountry(countryCode: "ZZ") == nil)
    }

    @Test("Same-interface changes, wake and restoration signal before suspended full probes and storage resume")
    @MainActor
    func urgentChecksBypassFullProbeAndHistory() async throws {
        try await withTempDirectory { dir in
            let baseline = "192.0.2.11"
            let safe = QuickIPResult(ipv4: baseline, loc: "US", source: "mock")
            let drift = QuickIPResult(ipv4: "203.0.113.44", loc: "JP", source: "mock")
            let quick = MockQuickIPProbe(results: [safe], fallback: drift)
            let gate = ProbeGate()
            let backend = FakeProcesses([desktopProcess(101)])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: baseline, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: quick, full: HeldFullProbe(gate: gate, report: makeReport(ipv4: drift.ipv4)), backend: backend)
            let monitor = vm.passiveMonitor
            #expect(await eventually { await gate.count == 1 })
            #expect(backend.attempts.isEmpty)

            // Deliberately occupy the real store's actor, without blocking the main actor.
            let store = vm.historyStore
            let entered = OSAllocatedUnfairLock(initialState: false)
            let release = DispatchSemaphore(value: 0)
            let write = Task.detached {
                try await store.updateSettings { _ in
                    entered.withLock { $0 = true }
                    _ = release.wait(timeout: .now() + 12)
                }
            }
            #expect(await eventually { entered.withLock { $0 } })
            await monitor.handlePathUpdate(satisfied: true) // initial NWPath snapshot
            await monitor.handlePathUpdate(satisfied: true) // same interface, new route
            #expect(await eventually { backend.killedPIDs == [101] })
            #expect(await eventually { await gate.count == 2 })
            backend.processes = [desktopProcess(102)]
            await monitor.handleSystemWake()
            #expect(await eventually { backend.killedPIDs == [101, 102] })
            await monitor.handlePathUpdate(satisfied: false)
            backend.processes = [desktopProcess(103)]
            await monitor.handlePathUpdate(satisfied: true)
            #expect(await eventually { backend.killedPIDs == [101, 102, 103] })
            #expect(await quick.callCount == 4)
            #expect(await gate.count >= 2)
            release.signal()
            _ = try await write.value
            await gate.open()
            await monitor.waitForRequestedCheck()
            #expect(backend.attempts == [101, 102, 103])
            #expect(await store.getHistory().count == 1)
            await vm.shutdown()
        }
    }

    @Test("An unanswered second check falls back to full policy before failed persistence")
    @MainActor
    func confirmationFallbackAndWriteFailure() async throws {
        try await withTempDirectory { dir in
            let drift = "203.0.113.44"
            let quick = MockQuickIPProbe(results: [QuickIPResult(ipv4: drift, source: "mock")], claudeConfirmResults: [nil])
            let gate = ProbeGate()
            let fake = FakeProcesses([desktopProcess(105)], failures: [105])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: "192.0.2.11", notifyOnIPChange: false,
                                      autoKillOnAnomalyEnabled: true, confirmBaselineMismatchBeforeKill: true),
                quick: quick, full: HeldFullProbe(gate: gate, report: makeReport(ipv4: drift, verdict: .caution)), backend: fake)
            #expect(await eventually { await gate.count == 1 })
            #expect(await quick.claudeConfirmCallCount == 1)
            #expect(fake.attempts.isEmpty)
            // A directory at the destination makes the isolated atomic replacement fail.
            try FileManager.default.createDirectory(at: vm.historyStore.latestReportFileURL, withIntermediateDirectories: false)
            await gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(fake.attempts == [105])
            #expect(vm.isGuardTripped)
            #expect(vm.lastGuardAction?.failedApps.map(\.pid) == [105])
            #expect(vm.lastGuardAction?.terminatedApps.isEmpty == true)
            let observation = try #require(vm.lastGuardObservation)
            #expect(observation.finished && observation.sentCount == 0 && observation.failedCount == 1)
            #expect(observation.signalMS == nil && observation.exitMS == nil)
            #expect(fake.queries.isEmpty)
            #expect(vm.lastErrorMessage != nil)
            #expect(vm.latestReport?.snapshot.ipv4 == drift)
            // The failed report rolled back. The only persisted row is
            // the failed signal, with its own action identity.
            await vm.guardHistoryTask?.value
            let action = try #require(vm.lastGuardAction)
            let rows = await vm.historyStore.getHistory()
            #expect(await vm.historyStore.getLatestReport() == nil)
            #expect(rows.count == 1 && rows.first?.guardActionID == action.id)
            #expect(rows.first?.id != action.id)
            let exported = String(decoding: try await vm.historyStore.exportJSON(), as: UTF8.self)
            #expect(!exported.contains(action.id.uuidString))
            #expect(rows.first?.note?.contains(L10n.text("note.failed", action.failedSummary)) == true)
            await vm.shutdown()
        }
    }

    @Test("A foreground report write failure preserves only actual interventions", arguments: [true, false])
    @MainActor
    func activeGuardReceiptAfterReportFailure(_ leak: Bool) async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let full = GuardReviewProbe([guardReview(ip, trigger: .passiveNetworkChange, leak: false),
                                         guardReview(ip, trigger: .manualClick, leak: leak)], holdAt: 1)
            let backend = FakeProcesses([desktopProcess(5582)])
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: ip, source: "fixture"))
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: ip,
                passiveMonitoringEnabled: false, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: quick, full: full, backend: backend)
            #expect(await eventually { await full.gate.count == 1 })
            try FileManager.default.createDirectory(at: vm.historyStore.latestReportFileURL,
                                                    withIntermediateDirectories: false)
            await full.gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await vm.historyStore.getHistory().isEmpty)
            vm.triggerActiveCheck(.manualClick)
            await vm.activeCheckTask?.value
            await vm.guardHistoryTask?.value
            #expect(await full.calls == 2)
            #expect(backend.attempts == (leak ? [5582] : []))
            #expect(vm.lastErrorMessage != nil)
            #expect(await vm.historyStore.getLatestReport() == nil)
            let rows = await vm.historyStore.getHistory()
            if leak {
                let action = try #require(vm.lastGuardAction)
                #expect(rows.count == 1 && rows.first?.guardActionID == action.id)
                #expect(rows.first?.id != action.id)
                let exported = String(decoding: try await vm.historyStore.exportJSON(), as: UTF8.self)
                #expect(!exported.contains(action.id.uuidString))
                #expect(rows.first?.trigger == .manualClick)
                #expect(rows.first?.note?.contains(L10n.text("note.closed", action.terminatedSummary)) == true)
            } else {
                #expect(rows.isEmpty)
            }
            await vm.shutdown()
        }
    }

    @Test("Opening during or just after the startup review cannot override a direct confirmation",
          arguments: [true, false], [true, false])
    @MainActor
    func overlappingStartup(_ approved: Bool, _ after: Bool) async throws {
        // Only the startup check is held. Manual recovery must observe the
        // route again, with a new report identity and a fresh sample time.
        struct StartupProbe: StabilityProbing {
            let initial: HeldFullProbe
            let recovery: MockStabilityProbe

            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                if trigger == .manualClick {
                    return await recovery.runFullCheck(trigger: trigger, baselineIP: baselineIP, previousIP: previousIP)
                }
                return await initial.runFullCheck(trigger: trigger, baselineIP: baselineIP, previousIP: previousIP)
            }
        }
        try await withTempDirectory { dir in
            let a = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "direct")
            let b = QuickIPResult(ipv4: "203.0.113.44", loc: "US", source: "other")
            let quick = MockQuickIPProbe(results: [b], claudeConfirmResults: [approved ? a : b])
            let gate = ProbeGate()
            let report = makeReport(ipv4: approved ? b.ipv4 : a.ipv4, verdict: approved ? .caution : .ready)
            let backend = FakeProcesses([desktopProcess(167)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: a.ipv4,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: false,
                confirmBaselineMismatchBeforeKill: true),
                quick: quick, full: StartupProbe(initial: HeldFullProbe(gate: gate, report: report),
                                                recovery: MockStabilityProbe(nextIPv4: a.ipv4)), backend: backend)
            #expect(await eventually { await gate.count == 1 })
            if !after { vm.triggerActiveCheck(.appOpen) }
            await gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            if after { vm.triggerActiveCheck(.appOpen) }
            await vm.activeCheckTask?.value
            #expect(backend.attempts == (approved ? [] : [167]))
            #expect(vm.isGuardTripped == !approved)
            #expect(!vm.canSafelyLaunchProtectedApps)
            #expect(await vm.historyStore.getHistory().count == 1)
            if !approved {
                vm.triggerActiveCheck(.manualClick)
                await vm.activeCheckTask?.value
                #expect(!vm.isGuardTripped && vm.canSafelyLaunchProtectedApps)
                #expect(vm.latestReport?.id != report.id && vm.currentIPv4 == a.ipv4)
            }
            await vm.shutdown()
        }
    }

    @Test("Each independent rule retains its own lock and launch gate until removed",
          arguments: ["risk", "disconnect", "both"], [true, false])
    @MainActor
    func revokeOneRule(_ source: String, _ removeRisk: Bool) async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let backend = FakeProcesses()
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: ip,
                passiveMonitoringEnabled: false, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                killOnBlockedVerdict: true, killOnNetworkUnreachable: true),
                quick: MockQuickIPProbe(results: [.init(ipv4: ip, source: "test")]),
                full: MockStabilityProbe(nextIPv4: ip), backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            var checks: [CheckItemResult] = []
            if source != "disconnect" {
                checks.append(.init(id: "dns.a_record_leak", category: .dnsAndLeak, title: "DNS", status: .fail, value: "leak"))
            }
            if source != "risk" {
                checks.append(.init(id: "ip.claude_exit", category: .dnsAndLeak, title: "IP", status: .fail, value: "-", failureReason: .unreachable))
            }
            let report = StabilityReport(trigger: .manualClick, snapshot: IPSnapshot(ipv4: nil), checks: checks,
                overallVerdict: .blocked, summary: "test", ipChangedFromPrevious: false, matchesBaseline: nil, durationMs: 1)
            _ = await vm.acceptReport(report, priorAction: nil, stamp: vm.passiveMonitor.revision.current)
            #expect(vm.isGuardTripped)
            if removeRisk { vm.setKillOnBlockedVerdict(false) } else { vm.setKillOnNetworkUnreachable(false) }
            await vm.monitorUpdateTask?.value
            let locked = source == "both" || source == (removeRisk ? "disconnect" : "risk")
            #expect(vm.isGuardTripped == locked)
            if locked {
                let app = desktopProcess(168)
                backend.processes = [app]
                #expect(await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                    executablePath: app.executablePath, bundlePath: app.appBundlePath))
                #expect(backend.attempts == [168])
                vm.releaseGuardTripManually()
                #expect(!vm.isGuardTripped && vm.guardTripReason == nil)
            }
            await vm.shutdown()
        }
    }

    @Test("Pause cannot erase an issued signal or let its late reply overwrite a newer action", arguments: [true, false])
    @MainActor
    func pauseDuringSignal(_ newer: Bool) async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(171)])
            backend.holdFirstSignal.withLock { $0 = true }
            defer { backend.completeSignal.signal() }
            let b = QuickIPResult(ipv4: "203.0.113.44", source: "test")
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: "192.0.2.11",
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: MockQuickIPProbe(results: [b]), full: MockStabilityProbe(nextIPv4: b.ipv4), backend: backend)
            #expect(await eventually { backend.attempts == [171] })
            vm.pauseGuard(minutes: 15)
            if newer {
                backend.processes = [desktopProcess(172)]
                vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps))
            }
            backend.completeSignal.signal()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(vm.lastGuardAction?.terminatedApps.first?.pid == (newer ? 172 : 171))
            #expect(!vm.isGuardTripped)
            if newer {
                #expect(vm.lastGuardObservation == nil)
            } else {
                #expect(await eventually { vm.lastGuardObservation?.confirmedCount == 1 })
            }
            await vm.shutdown()
        }
    }

    @Test("Slow confirmation overlaps one full check but keeps the final decision", arguments: [true, false])
    @MainActor
    func slowConfirmation(_ approved: Bool) async throws {
        actor Slow: QuickIPProbing {
            let gate = ProbeGate()
            let approved: Bool
            init(_ approved: Bool) { self.approved = approved }
            func fetchQuickIP() async -> QuickIPResult? { .init(ipv4: "203.0.113.44", source: "mock") }
            func fetchClaudeTraceQuickIP() async -> QuickIPResult? {
                await gate.wait()
                return approved ? .init(ipv4: "192.0.2.11", source: "direct") : nil
            }
        }
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(173)])
            let quick = Slow(approved)
            let full = MockStabilityProbe(nextIPv4: "203.0.113.44")
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: "192.0.2.11",
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: false,
                confirmBaselineMismatchBeforeKill: true), quick: quick, full: full, backend: backend,
                recordedIP: "192.0.2.11")
            #expect(await eventually { await full.calls.count == 1 })
            #expect(backend.attempts.isEmpty && !vm.isGuardTripped)
            await quick.gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await full.calls.count == 1)
            #expect(backend.attempts == (approved ? [] : [173]))
            #expect(vm.isGuardTripped == !approved)
            await vm.shutdown()
        }
    }

    @Test("Enabling protection with monitoring off reviews existing targets exactly once")
    @MainActor
    func enableOneShot() async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(169)])
            let b = QuickIPResult(ipv4: "203.0.113.44", source: "mock")
            let quick = MockQuickIPProbe(results: [b])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: "192.0.2.11",
                passiveMonitoringEnabled: false, notifyOnIPChange: false), quick: quick,
                full: MockStabilityProbe(nextIPv4: b.ipv4), backend: backend)
            vm.setAutoKillOnAnomalyEnabled(true)
            await vm.monitorUpdateTask?.value
            await vm.passiveMonitor.waitForRequestedCheck()
            for _ in 0..<5 { await vm.passiveMonitor.handleTimerTick() }
            #expect(await quick.guardCalls == 1)
            #expect(backend.attempts == [169] && vm.isGuardTripped)
            #expect(await !vm.passiveMonitor.currentStatus().isRunning)
            await vm.shutdown()
        }
    }

    @Test("Manual checks overlapping a periodic confirmation must respect the direct answer")
    @MainActor
    func manualDuringConfirmation() async throws {
        actor Direct: QuickIPProbing {
            var first = true
            let gate = ProbeGate()
            func fetchQuickIP() async -> QuickIPResult? { .init(ipv4: "203.0.113.44", source: "other") }
            func fetchClaudeTraceQuickIP() async -> QuickIPResult? {
                if !first { await gate.wait() }
                first = false
                return .init(ipv4: "192.0.2.11", source: "direct")
            }
        }
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(174)])
            let quick = Direct()
            let full = MockStabilityProbe(nextIPv4: "203.0.113.44")
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: "192.0.2.11",
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: false,
                confirmBaselineMismatchBeforeKill: true), quick: quick, full: full, backend: backend,
                recordedIP: "192.0.2.11")
            await vm.passiveMonitor.waitForRequestedCheck()
            let tick = Task { await vm.passiveMonitor.handleTimerTick() }
            #expect(await eventually { await quick.gate.count == 1 })
            vm.triggerActiveCheck(.manualClick)
            try await Task.sleep(for: .milliseconds(40))
            #expect(await full.calls.isEmpty)
            await quick.gate.open()
            await tick.value
            await vm.activeCheckTask?.value
            #expect(await full.calls.count == 1)
            #expect(backend.attempts.isEmpty && !vm.isGuardTripped)
            await vm.shutdown()
        }
    }

    @Test("A new restricted region on the same IP warrants a single full review, not a quick-only kill")
    @MainActor
    func sameAddressRisk() async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            func sample(_ loc: String?) -> QuickIPResult { .init(ipv4: ip, loc: loc, source: "test") }
            let changed = "203.0.113.44"
            let quick = MockQuickIPProbe(results: [sample("US"), sample("CN"), sample(nil), sample("CN"),
                .init(ipv4: changed, source: "other"), .init(ipv4: changed, loc: "CN", source: "other")])
            let full = MockStabilityProbe(nextIPv4: ip)
            let backend = FakeProcesses([desktopProcess(170)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false,
                autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false, killOnBlockedVerdict: true),
                quick: quick, full: full, backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            for _ in 0..<3 { await vm.passiveMonitor.handleTimerTick() }
            #expect(await full.calls.count == 2)
            await vm.passiveMonitor.handleTimerTick()
            let before = await full.calls.count
            await vm.passiveMonitor.handleTimerTick()
            #expect(await full.calls.count == before + 1)
            #expect(backend.attempts.isEmpty && !vm.isGuardTripped)
            await vm.shutdown()
        }
    }

    @Test("Timer probes only with a running protected process and detects drift without path events")
    @MainActor
    func conditionalGuardPolling() async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            let wrong = QuickIPResult(ipv4: "203.0.113.44", source: "mock")
            let quick = MockQuickIPProbe(results: [safe, wrong])
            let backend = FakeProcesses()
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: safe.ipv4, notifyOnIPChange: false),
                quick: quick, full: MockStabilityProbe(nextIPv4: safe.ipv4), backend: backend)
            #expect(await quick.callCount == 0)
            vm.setAutoKillOnAnomalyEnabled(true)
            await vm.monitorUpdateTask?.value
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await quick.callCount == 1)
            await vm.passiveMonitor.handleTimerTick()
            #expect(await quick.callCount == 1)
            backend.processes = [RunningProcessSnapshot(pid: 106, parentPID: 1, uid: 501,
                executablePath: "/opt/bin/claude", startTimeMicros: 1)]
            // No GUI launch notification is available. The very next tick must act.
            await vm.passiveMonitor.handleTimerTick()
            #expect(await quick.callCount == 2)
            #expect(await quick.guardCalls == 2)
            #expect(backend.attempts == [106])
            await vm.shutdown()
            await vm.passiveMonitor.handleTimerTick()
            #expect(await quick.callCount == 2)
        }
    }

    @Test("A trailing timer cannot cancel confirmation, but pause, removal, disable and stop revoke it",
          arguments: ["complete", "pause", "remove", "disable", "stop", "release"])
    @MainActor
    func revokePendingConfirmation(_ change: String) async throws {
        try await withTempDirectory { dir in
            let gate = ProbeGate()
            let backend = FakeProcesses([desktopProcess(107)])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: "192.0.2.11", notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                                      confirmBaselineMismatchBeforeKill: true, guardTargetApps: [GuardTargetApp.defaultTargets[0]]),
                quick: HeldConfirmation(gate: gate), full: MockStabilityProbe(nextIPv4: "203.0.113.44"), backend: backend)
            #expect(await eventually { await gate.count == 1 })
            for _ in 0..<12 { await vm.passiveMonitor.handleTimerTick() }
            #expect(await gate.count == 1)
            #expect(backend.identityChecks.isEmpty)
            switch change {
            case "pause": vm.pauseGuard(minutes: 15)
            case "remove": vm.removeGuardTarget(id: GuardTargetApp.defaultTargets[0].id)
            case "disable": vm.setAutoKillOnAnomalyEnabled(false)
            case "stop": await vm.passiveMonitor.stop()
            case "release":
                vm.markGuardTripped(reason: "test", baselineOnly: true)
                vm.releaseGuardTripManually()
            default: break
            }
            await gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            await vm.monitorUpdateTask?.value
            #expect(backend.attempts == (change == "complete" ? [107] : []))
            await vm.shutdown()
        }
    }

    @Test("Launch gate rechecks the exact instance after suspension and exposes failures",
          arguments: ["release", "remove", "replace", "failure", "cancel"])
    @MainActor
    func launchGateInvalidation(_ change: String) async throws {
        try await withTempDirectory { dir in
            let gate = ProbeGate()
            let backend = FakeProcesses(failures: [108])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: "192.0.2.11", notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                                      guardTargetApps: [GuardTargetApp.defaultTargets[0]]),
                quick: HeldConfirmation(gate: gate), full: MockStabilityProbe(nextIPv4: "203.0.113.44"), backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(vm.isGuardTripped)
            let instance = desktopProcess(108)
            backend.processes = [instance, desktopProcess(109)]
            let intercepted = Task {
                await vm.handleLaunchedApplication(pid: instance.pid, bundleIdentifier: instance.bundleIdentifier,
                                                   executablePath: instance.executablePath, bundlePath: instance.appBundlePath)
            }
            #expect(await eventually { await gate.count == 1 })
            switch change {
            case "release": vm.releaseGuardTripManually()
            case "remove": vm.removeGuardTarget(id: GuardTargetApp.defaultTargets[0].id)
            case "replace": backend.processes = [desktopProcess(108, start: 2)]
            case "cancel": intercepted.cancel()
            default: break
            }
            await gate.open()
            #expect(await intercepted.value == false)
            #expect(backend.attempts == (change == "failure" ? [108] : []))
            if change == "failure" {
                #expect(vm.lastGuardAction?.failedApps.map(\.pid) == [108])
                #expect(vm.toastMessage?.text.contains(expectedTranslation(
                    "SIGKILL 发送失败", "SIGKILL 傳送失敗", "Не удалось отправить SIGKILL", "Couldn’t send SIGKILL"
                )) == true)
            }
            await vm.shutdown()
        }
    }

    @Test("Safe launch requires a fresh in-session ready report with verified region and no checks in flight")
    @MainActor
    func safeLaunchRequiresFreshEvidence() async throws {
        try await withTempDirectory { dir in
            let vm = try await testViewModel(dir: dir, settings: AppSettings(allowedCountryCodes: ["US"], notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: []), full: MockStabilityProbe(nextIPv4: "192.0.2.11"), backend: FakeProcesses())
            func report(_ country: String?, age: TimeInterval = 0) -> StabilityReport {
                StabilityReport(timestamp: Date().addingTimeInterval(-age), trigger: .manualClick,
                    snapshot: IPSnapshot(ipv4: "192.0.2.11", countryCode: country), checks: [],
                    overallVerdict: .ready, summary: "", ipChangedFromPrevious: false, matchesBaseline: nil, durationMs: 1)
            }
            vm.latestReport = report("US")
            #expect(!vm.canSafelyLaunchProtectedApps)
            let stamp = vm.passiveMonitor.revision.current
            for invalid in [report("JP"), report(nil), report("US", age: 120)] {
                _ = await vm.acceptReport(invalid, priorAction: nil, stamp: stamp)
                #expect(!vm.canSafelyLaunchProtectedApps)
            }
            _ = await vm.acceptReport(report("US"), priorAction: nil, stamp: stamp)
            #expect(vm.canSafelyLaunchProtectedApps)
            vm.isChecking = true
            #expect(!vm.canSafelyLaunchProtectedApps)
            vm.isChecking = false
            await vm.passiveMonitor.stop()
            #expect(!vm.canSafelyLaunchProtectedApps)
            await vm.shutdown()
        }
    }
}

extension CoreTests {
    @Test("A recovered trailing sample must carry forward the unfinished independent security check")
    @MainActor
    func recoveredTailContinuesSecurityCheck() async throws {
        actor TwoReports: StabilityProbing {
            let gate = ProbeGate()
            private(set) var calls = 0
            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                calls += 1
                if calls == 1 {
                    await gate.wait()
                    return makeReport(ipv4: baselineIP)
                }
                let leak = CheckItemResult(id: "dns.ipv6_leak", category: .dnsAndLeak, title: "IPv6", status: .fail, value: "leak")
                return StabilityReport(trigger: trigger, snapshot: IPSnapshot(ipv4: baselineIP), checks: [leak],
                    overallVerdict: .blocked, summary: "leak", ipChangedFromPrevious: false, matchesBaseline: true, durationMs: 1)
            }
        }
        try await withTempDirectory { dir in
            let baseline = "192.0.2.11"
            let probe = TwoReports()
            let quick = MockQuickIPProbe(results: [nil, QuickIPResult(ipv4: baseline, source: "mock")])
            let fake = FakeProcesses([desktopProcess(110)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: baseline,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnNetworkUnreachable: false),
                quick: quick, full: probe, backend: fake, recordedIP: baseline)
            #expect(await eventually { await probe.gate.count == 1 })
            #expect(fake.attempts.isEmpty)
            await vm.passiveMonitor.scheduleDebouncedCheck(trigger: .passiveNetworkChange, delaySeconds: 0)
            #expect(await eventually { vm.isGuardTripped && fake.attempts == [110] })
            #expect(await probe.calls == 2)
            await probe.gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(vm.latestReport?.overallVerdict == .blocked)
            #expect(vm.isGuardTripped)
            await vm.shutdown()
        }
    }

    @Test("A timer sample matching history cannot retire an in-flight GUI launch review")
    @MainActor
    func timerDuringLaunchScan() async throws {
        actor Reports: StabilityProbing {
            private(set) var triggers: [RecordTrigger] = []
            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                triggers.append(trigger)
                let ip = "192.0.2.11"
                if triggers.count == 1 { return makeReport(ipv4: ip, trigger: trigger) }
                let leak = CheckItemResult(id: "dns.a_record_leak", category: .dnsAndLeak,
                    title: "DNS", status: .fail, value: "fixture")
                return StabilityReport(trigger: trigger, snapshot: .init(ipv4: ip, countryCode: "US"),
                    checks: [leak], overallVerdict: .blocked, summary: "fixture", ipChangedFromPrevious: false,
                    matchesBaseline: nil, durationMs: 1)
            }
        }
        try await withTempDirectory { dir in
            let backend = FakeProcesses()
            let safe = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "mock")
            let quick = MockQuickIPProbe(results: [nil], fallback: safe)
            let full = Reports()
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false,
                autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false, killOnBlockedVerdict: true,
                killOnNetworkUnreachable: false), quick: quick, full: full, backend: backend,
                timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            await vm.guardStatusScanTask?.value
            #expect(!vm.isGuardTripped && vm.previousRecordedIP == safe.ipv4)

            let app = desktopProcess(5011)
            backend.processes = [app]
            let scans = backend.enumerations
            let gate = DispatchSemaphore(value: 0)
            backend.holdNextScan(until: gate)
            defer { gate.signal() }
            let launch = Task {
                await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                    executablePath: app.executablePath, bundlePath: app.appBundlePath, startTimeMicros: app.startTimeMicros)
            }
            #expect(await eventually { backend.enumerations > scans })
            let stamp = monitor.revision.current
            await monitor.handleTimerTick()
            #expect(monitor.revision.current != stamp)
            #expect(await full.triggers == [.passiveNetworkChange])
            gate.signal()
            _ = await launch.value
            await monitor.waitForRequestedCheck()
            #expect(await full.triggers == [.passiveNetworkChange, .launchGate])
            #expect(vm.isGuardTripped && backend.attempts == [app.pid])
            await vm.shutdown()
        }
    }

    @Test("A sampling revision alone cannot revoke the final GUI launch signal", .serialized,
          arguments: ["control", "sample", "pause", "release", "remove", "disable", "shutdown", "reuse"])
    @MainActor
    func finalLaunchAuthorization(_ change: String) async throws {
        final class GatedBackend: ProcessControlBackend {
            let currentPID: Int32 = 9000
            let currentUID: UInt32 = 501
            let fake = FakeProcesses([desktopProcess(5010)])
            let waiting = OSAllocatedUnfairLock(initialState: false)
            let resume = DispatchSemaphore(value: 0)
            let beforeIdentity: Bool

            init(beforeIdentity: Bool) { self.beforeIdentity = beforeIdentity }
            func listUserProcesses() -> [RunningProcessSnapshot] { fake.listUserProcesses() }
            func forceTerminate(pid: Int32, bundleIdentifier: String?) -> Bool {
                fake.forceTerminate(pid: pid, bundleIdentifier: bundleIdentifier)
            }
            func hold() {
                waiting.withLock { $0 = true }
                if resume.wait(timeout: .now() + 4) == .timedOut {
                    Issue.record("Timed out waiting for the final launch authorization")
                }
            }
            func forceTerminate(_ expected: RunningProcessSnapshot, ifCurrent: @Sendable () -> Bool) -> Bool {
                // Reuse must precede the backend's identity lookup. Other changes land
                // between that lookup and the product's last authorization callback.
                if expected.pid == 5019 && beforeIdentity { hold() }
                return fake.forceTerminate(expected) {
                    if expected.pid == 5019 && !self.beforeIdentity { self.hold() }
                    return ifCurrent()
                }
            }
        }
        try await withTempDirectory { dir in
            let backend = GatedBackend(beforeIdentity: change == "reuse")
            let ip = "192.0.2.11"
            let target = GuardTargetApp.defaultTargets[0]
            let quick = MockQuickIPProbe(results: [nil], fallback: .init(ipv4: ip, loc: "US", source: "mock"))
            let full = HeldFullProbe(gate: ProbeGate(), report: guardReview(ip, trigger: .passiveNetworkChange, leak: true))
            await full.gate.open()
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: ip,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false,
                guardTargetApps: [target]), quick: quick, full: full, backend: backend,
                timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            #expect(vm.isGuardTripped && backend.fake.attempts == [5010])
            let app = desktopProcess(5019)
            backend.fake.processes = [app]
            let launch = Task {
                await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                    executablePath: app.executablePath, bundlePath: app.appBundlePath, startTimeMicros: app.startTimeMicros)
            }
            #expect(await eventually { backend.waiting.withLock { $0 } })
            if change != "control" {
                let stamp = monitor.revision.current
                await monitor.handleTimerTick()
                #expect(monitor.revision.current != stamp)
                #expect(backend.fake.attempts == [5010])
            }
            switch change {
            case "pause": vm.pauseGuard(minutes: 15)
            case "release": vm.releaseGuardTripManually()
            case "remove": vm.removeGuardTarget(id: target.id)
            case "disable": vm.setAutoKillOnAnomalyEnabled(false)
            case "shutdown": vm.beginShutdown()
            case "reuse": backend.fake.processes = [desktopProcess(app.pid, start: 2)]
            default: break
            }
            backend.resume.signal()
            let authorized = change == "control" || change == "sample"
            #expect(await launch.value == authorized)
            await vm.monitorUpdateTask?.value
            await monitor.waitForRequestedCheck()
            #expect(backend.fake.attempts == (authorized ? [5010, 5019] : [5010]))
            if authorized { #expect(vm.isGuardTripped && backend.fake.processes.isEmpty) }
            if change == "reuse" { #expect(backend.fake.processes == [desktopProcess(app.pid, start: 2)]) }
            await vm.shutdown()
        }
    }

    @Test("A superseded launch recovery review uses exactly one current report",
          arguments: ["control", "freshRisk", "freshReady", "bothRisk"])
    @MainActor
    func supersededLaunchRecovery(_ scenario: String) async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "mock")
            let drift = QuickIPResult(ipv4: "203.0.113.44", loc: "US", source: "mock")
            let quick = MockQuickIPProbe(results: [drift], claudeConfirmResults: [drift, safe], fallback: safe)
            let initial = guardReview(safe.ipv4, trigger: .passiveNetworkChange, leak: false)
            let held = guardReview(safe.ipv4, trigger: .passiveIPChange, leak: scenario != "freshRisk")
            let current = guardReview(safe.ipv4, trigger: .passiveIPChange, leak: scenario != "freshReady")
            let full = GuardReviewProbe([initial, held, current], holdAt: 2)
            let backend = FakeProcesses([desktopProcess(5010)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: safe.ipv4,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, confirmBaselineMismatchBeforeKill: true,
                guardTargetApps: [GuardTargetApp.defaultTargets[0]]), quick: quick, full: full, backend: backend,
                timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            #expect(vm.isGuardTrippedByBaselineOnly && backend.attempts == [5010])
            #expect(vm.previousRecordedIP == safe.ipv4)
            let app = desktopProcess(5019)
            backend.processes = [app]
            let intercepted = await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                executablePath: app.executablePath, bundlePath: app.appBundlePath, startTimeMicros: app.startTimeMicros)
            #expect(!intercepted && !vm.isGuardTripped)
            #expect(await eventually { await full.gate.count == 1 })
            #expect(!vm.canSafelyLaunchProtectedApps)
            let superseded = scenario != "control"
            if superseded {
                let stamp = monitor.revision.current
                await monitor.handleTimerTick()
                #expect(monitor.revision.current != stamp)
            }
            await full.gate.open()
            await vm.activeCheckTask?.value
            await monitor.waitForRequestedCheck()
            let expected = superseded ? current : held
            let blocked = expected.overallVerdict == .blocked
            #expect(await full.calls == (superseded ? 3 : 2))
            #expect(await quick.claudeConfirmCallCount == 2)
            #expect(vm.latestReport?.id == expected.id)
            #expect(await vm.historyStore.getLatestReport()?.id == expected.id)
            #expect(await vm.historyStore.getHistory().count == 2)
            #expect(vm.isGuardTripped == blocked)
            #expect(backend.attempts == (blocked ? [5010, 5019] : [5010]))
            #expect(backend.processes == (blocked ? [] : [app]))
            await vm.shutdown()
        }
    }

    @Test("Changing targets during a one-shot review preserves only the remaining authorization",
          arguments: ["unchanged", "removeCLI", "removeAll", "disable"], [false, true])
    @MainActor
    func oneShotTargetChange(_ change: String, _ enableAfterBootstrap: Bool) async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: ip, loc: "US", source: "mock"))
            let full = GuardReviewProbe([guardReview(ip, trigger: .passiveNetworkChange, leak: true)], holdAt: 1)
            let cli = RunningProcessSnapshot(pid: 111, parentPID: 1, uid: 501,
                executablePath: "/opt/bin/claude", startTimeMicros: 1)
            let backend = FakeProcesses([desktopProcess(5010), cli])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: ip,
                passiveMonitoringEnabled: false, notifyOnIPChange: false,
                autoKillOnAnomalyEnabled: !enableAfterBootstrap, killOnBaselineMismatch: false),
                quick: quick, full: full, backend: backend)
            if enableAfterBootstrap { vm.setAutoKillOnAnomalyEnabled(true) }
            await vm.monitorUpdateTask?.value
            #expect(await eventually { await full.gate.count == 1 })
            #expect(backend.attempts.isEmpty)
            if change == "removeCLI" || change == "removeAll" {
                vm.removeGuardTarget(id: GuardTargetApp.defaultTargets[1].id)
            }
            if change == "removeAll" { vm.removeGuardTarget(id: GuardTargetApp.defaultTargets[0].id) }
            if change == "disable" { vm.setAutoKillOnAnomalyEnabled(false) }
            await vm.monitorUpdateTask?.value
            await full.gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await eventually { await full.heldReportReturned })
            let expected: [Int32] = change == "unchanged" ? [111, 5010] : (change == "removeCLI" ? [5010] : [])
            #expect(backend.attempts.sorted() == expected)
            #expect(vm.isGuardTripped == !expected.isEmpty)
            if change == "removeCLI" { #expect(backend.processes == [cli]) }
            let calls = await quick.callCount
            #expect(await !vm.passiveMonitor.currentStatus().isRunning)
            for _ in 0..<5 { await vm.passiveMonitor.handleTimerTick() }
            #expect(await quick.callCount == calls)
            #expect(backend.attempts.sorted() == expected)
            await vm.shutdown()
        }
    }

    @Test("Emergency termination requires loaded, enabled targets", arguments: ["empty", "disabled", "custom"])
    @MainActor
    func emergencyKillBeforeBootstrap(_ mode: String) async throws {
        try await withTempDirectory { dir in
            var disabled = GuardTargetApp.defaultTargets[0]
            disabled.isEnabled = false
            var targets = mode == "empty" ? [] : [disabled]
            if mode == "custom" { targets.append(GuardTargetApp(displayName: "Fixture", processName: "testcli")) }
            let custom = RunningProcessSnapshot(pid: 111, parentPID: 1, uid: 501,
                executablePath: "/fixture/testcli", startTimeMicros: 1)
            let backend = FakeProcesses([desktopProcess(100), custom])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(passiveMonitoringEnabled: false,
                notifyOnIPChange: false, guardTargetApps: targets), quick: MockQuickIPProbe(results: []),
                full: MockStabilityProbe(nextIPv4: "192.0.2.11"), backend: backend, bootstrap: false)
            vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps), fromMenuBar: true)
            vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps))
            #expect(backend.attempts.isEmpty)
            await vm.bootstrap()
            #expect(backend.attempts.isEmpty)
            vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps), fromMenuBar: true)
            #expect(backend.attempts == (mode == "custom" ? [111] : []))
            #expect(backend.processes.contains(desktopProcess(100)))
            await vm.shutdown()
        }
    }

    @Test("An unchanged exit cannot hide CLI relaunches behind an active GUI or a pending probe",
          arguments: ["locked", "disabled", "released", "paused", "baselineOnly", "removed"])
    @MainActor
    func lockedCLIRelaunch(_ mode: String) async throws {
        actor SlowQuick: QuickIPProbing {
            let wait = ProbeGate()
            var count = 0
            func fetchQuickIP() async -> QuickIPResult? {
                count += 1
                if count > 1 { await wait.wait() }
                return .init(ipv4: "192.0.2.11", loc: "US", source: "fixture")
            }
        }
        try await withTempDirectory { dir in
            func cli(_ pid: Int32, birth: UInt64 = 1) -> RunningProcessSnapshot {
                .init(pid: pid, uid: 501, executablePath: "/opt/bin/claude", startTimeMicros: birth)
            }
            let quick = SlowQuick()
            let backend = FakeProcesses([cli(111)])
            let ip = "192.0.2.11"
            let leak = CheckItemResult(id: "dns.a_record_leak", category: .dnsAndLeak, title: "DNS", status: .fail, value: "fixture")
            let full = HeldFullProbe(gate: ProbeGate(), report: StabilityReport(trigger: .passiveNetworkChange,
                snapshot: .init(ipv4: ip, countryCode: "US"), checks: [leak], overallVerdict: .blocked,
                summary: "fixture", ipChangedFromPrevious: false, matchesBaseline: true, durationMs: 1))
            await full.gate.open()
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: ip,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: true,
                blockRelaunchWhileTripped: mode != "disabled"), quick: quick, full: full, backend: backend,
                timerIntervalOverrideSeconds: 3600)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(vm.isGuardTripped && backend.attempts == [111])
            switch mode {
            case "released": vm.releaseGuardTripManually()
            case "paused":
                await quick.wait.open()
                vm.pauseGuard(minutes: 15)
            case "removed": vm.removeGuardTarget(id: GuardTargetApp.defaultTargets[1].id)
            case "baselineOnly":
                vm.releaseGuardTripManually()
                vm.markGuardTripped(reason: "baseline", baselineOnly: true)
            default: break
            }
            await vm.monitorUpdateTask?.value
            let gui = desktopProcess(113)
            let other = RunningProcessSnapshot(pid: 114, uid: 501, executablePath: "/opt/bin/other", startTimeMicros: 2)
            backend.processes = [gui, other]
            let tick = Task { await vm.passiveMonitor.handleTimerTick() }
            if mode != "paused" { #expect(await eventually { await quick.wait.count == 1 }) }
            backend.processes = [gui, other, cli(112), cli(111, birth: 2)]
            await vm.passiveMonitor.handleTimerTick()
            #expect(backend.attempts.sorted() == (mode == "locked" ? [111, 111, 112] : [111]))
            #expect(backend.processes.contains(gui) && backend.processes.contains(other))
            if mode == "locked" {
                #expect(vm.lastGuardAction?.trigger == .launchGate)
                #expect(await eventually { vm.lastGuardObservation?.confirmedCount == 2 })
                #expect(await quick.count == 2)
            }
            await quick.wait.open()
            await tick.value
            await vm.passiveMonitor.waitForRequestedCheck()
            await vm.shutdown()
        }
    }

    @Test("An unreachable but satisfied path still stops a newly restarted CLI")
    @MainActor
    func offlineRestartIsNotDeduplicated() async throws {
        try await withTempDirectory { dir in
            func cli(_ pid: Int32) -> RunningProcessSnapshot {
                RunningProcessSnapshot(pid: pid, uid: 501, executablePath: "/opt/bin/claude", startTimeMicros: 1)
            }
            let fake = FakeProcesses([cli(111)])
            let quick = MockQuickIPProbe(results: [nil, nil])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false,
                autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false, killOnBlockedVerdict: false,
                killOnNetworkUnreachable: true), quick: quick, full: MockStabilityProbe(nextIPv4: "192.0.2.11"), backend: fake)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(fake.attempts == [111])
            fake.processes = [cli(112)]
            await vm.passiveMonitor.handleTimerTick()
            #expect(fake.attempts == [111, 112])
            await vm.passiveMonitor.handleTimerTick()
            #expect(vm.lastGuardObservation?.trigger == .passiveIPChange)
            fake.processes = [cli(113)]
            await vm.passiveMonitor.handlePathUpdate(satisfied: false, receivedAt: .now - .milliseconds(40))
            #expect(await eventually {
                vm.lastGuardObservation?.trigger == .passiveNetworkChange && vm.lastGuardObservation?.exitMS != nil
            })
            #expect((vm.lastGuardObservation?.decisionMS ?? 0) >= 40)
            #expect(fake.attempts == [111, 112, 113])
            #expect(await quick.callCount == 2)
            await vm.shutdown()
        }
    }

    @Test("An old manual result cannot unlock while another path-loss signal awaits its backend reply")
    @MainActor
    func manualRecoveryDuringPathLossSignal() async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses()
            let safe = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "mock")
            let full = HeldReadyReports()
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: safe.ipv4,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false,
                killOnBlockedVerdict: false, killOnNetworkUnreachable: true),
                quick: MockQuickIPProbe(results: [safe]), full: full, backend: backend,
                recordedIP: safe.ipv4, timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            await monitor.handlePathUpdate(satisfied: false)
            #expect(await eventually { vm.isGuardTripped })
            #expect(backend.attempts.isEmpty)

            vm.triggerActiveCheck(.manualClick)
            #expect(await eventually { await full.gate.count == 1 })
            backend.processes = [desktopProcess(112)]
            backend.holdFirstSignal.withLock { $0 = true }
            defer { backend.completeSignal.signal() }
            let tick = Task { await monitor.handleTimerTick() }
            #expect(await eventually { backend.attempts == [112] })
            await full.gate.open()
            await vm.activeCheckTask?.value
            #expect(!vm.isChecking && vm.isGuardTripped)
            #expect(!vm.canSafelyLaunchProtectedApps)
            #expect(vm.lastGuardAction == nil)
            backend.completeSignal.signal()
            await tick.value
            #expect(vm.lastGuardAction?.terminatedApps.first?.pid == 112)
            #expect(vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            await vm.shutdown()
        }
    }

    @Test("An older manual report cannot release a repeated outage lock, but a fresh check can")
    @MainActor
    func manualRecoveryAfterRepeatedOutage() async throws {
        try await withTempDirectory { dir in
            func cli(_ pid: Int32) -> RunningProcessSnapshot {
                RunningProcessSnapshot(pid: pid, uid: 501, executablePath: "/opt/bin/claude", startTimeMicros: 1)
            }
            let backend = FakeProcesses([cli(111)])
            let quick = MockQuickIPProbe(results: [nil, nil])
            let full = HeldReadyReports()
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: "192.0.2.11",
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false,
                killOnBlockedVerdict: false, killOnNetworkUnreachable: true),
                quick: quick, full: full, backend: backend, timerIntervalOverrideSeconds: 3600)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(vm.isGuardTripped && backend.attempts == [111])

            vm.triggerActiveCheck(.manualClick)
            #expect(await eventually { await full.gate.count == 1 })
            backend.processes = [cli(112)]
            await vm.passiveMonitor.handleTimerTick()
            #expect(await quick.callCount == 2)
            #expect(vm.isGuardTripped && backend.attempts == [111, 112])
            await full.gate.open()
            await vm.activeCheckTask?.value
            #expect(!vm.isChecking && vm.isGuardTripped)
            #expect(!vm.canSafelyLaunchProtectedApps)

            vm.triggerActiveCheck(.manualClick)
            await vm.activeCheckTask?.value
            #expect(await full.probe.calls.map(\.trigger) == [.manualClick, .manualClick])
            #expect(!vm.isGuardTripped && vm.canSafelyLaunchProtectedApps)
            await vm.shutdown()
        }
    }

    @Test("Confirmed IP deviation fires before full diagnostics even if the second location is missing",
          arguments: [true, false])
    @MainActor
    func confirmedIPAndUnknownCountry(_ outside: Bool) async throws {
        try await withTempDirectory { dir in
            let baseline = "192.0.2.11"
            let changed = "203.0.113.44"
            let quick = MockQuickIPProbe(results: [QuickIPResult(ipv4: changed, loc: "JP", source: "mock")],
                claudeConfirmResults: [QuickIPResult(ipv4: outside ? changed : baseline, loc: nil, source: "second")])
            let gate = ProbeGate()
            let fake = FakeProcesses([desktopProcess(113)])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: baseline, allowedCountryCodes: ["US"], notifyOnIPChange: false,
                                      autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: false,
                                      confirmBaselineMismatchBeforeKill: true),
                quick: quick, full: HeldFullProbe(gate: gate, report: makeReport(ipv4: outside ? changed : baseline)),
                backend: fake, recordedIP: baseline)
            #expect(await eventually { await gate.count == 1 })
            #expect(fake.attempts == (outside ? [113] : []))
            await gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(fake.attempts == (outside ? [113] : []))
            await vm.shutdown()
        }
    }
}

extension CoreTests {
    @Test("A single active identity replaces process-table caching and detects exec, PID reuse and target changes")
    func shellExecRequiresNewSnapshot() async {
        let shell = RunningProcessSnapshot(pid: 200, parentPID: 11, uid: 501, executablePath: "/bin/zsh", startTimeMicros: 19)
        let cli = RunningProcessSnapshot(pid: 200, parentPID: 11, uid: 501, executablePath: "/opt/bin/claude", startTimeMicros: 19)
        let backend = FakeProcesses([shell])
        let sampler = ProcessGuardManager.ActivitySampler(manager: ProcessGuardManager(backend: backend))
        let targets = GuardTargetApp.defaultTargets
        #expect(await !sampler.hasRunningTarget(targets))
        backend.processes = [cli]
        #expect(await sampler.hasRunningTarget(targets))
        backend.processes = [cli, desktopProcess(201)]
        for _ in 0..<100 { #expect(await sampler.hasRunningTarget(targets)) }
        #expect(backend.enumerations == 2)
        #expect(backend.identityChecks == Array(repeating: 200, count: 100))
        backend.processes = [shell]
        #expect(await !sampler.hasRunningTarget(targets))
        backend.processes = [desktopProcess(201)]
        #expect(await sampler.hasRunningTarget(targets))
        backend.processes = [desktopProcess(201, start: 2)]
        #expect(await sampler.hasRunningTarget(targets))
        #expect(backend.enumerations == 5)
        #expect(await !sampler.hasRunningTarget([targets[1]]))
        #expect(await sampler.hasRunningTarget(targets))
        await sampler.reset()
        #expect(await sampler.hasRunningTarget(targets))
        #expect(backend.enumerations == 8)
        #expect(backend.attempts.isEmpty)
    }

    @Test("A malformed baseline cannot make every egress a kill target")
    func corruptGuardBaselineDefaultsToMonitoring() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            try Data(#"{"autoKillOnAnomalyEnabled":true,"baselineIP":"invalid"}"#.utf8).write(to: store.settingsFileURL)
            #expect(await store.getSettings() == .default)
            #expect(await store.consumeCorruptionWarnings().count == 1)
        }
    }

    @Test("A newly launched guarded GUI triggers a fresh region check even before a trip")
    @MainActor
    func freshGUICheckOnLaunch() async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let quick = MockQuickIPProbe(results: [QuickIPResult(ipv4: ip, loc: "US", source: "mock"),
                                                   QuickIPResult(ipv4: ip, loc: "JP", source: "mock")])
            let backend = FakeProcesses()
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(allowedCountryCodes: ["US"], notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: quick, full: MockStabilityProbe(nextIPv4: ip), backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(!vm.isGuardTripped)
            let instance = desktopProcess(114)
            backend.processes = [instance]
            _ = await vm.handleLaunchedApplication(pid: instance.pid, bundleIdentifier: "com.example.other",
                executablePath: "/Other.app/Contents/MacOS/Claude", bundlePath: "/Other.app")
            #expect(await quick.callCount == 1)
            _ = await vm.handleLaunchedApplication(pid: instance.pid, bundleIdentifier: instance.bundleIdentifier,
                executablePath: instance.executablePath, bundlePath: instance.appBundlePath)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await quick.callCount == 2)
            #expect(backend.attempts == [114])
            #expect(vm.lastGuardAction?.trigger == .launchGate)
            await vm.guardObservationTask?.value
            let observation = try #require(vm.lastGuardObservation)
            #expect(observation.trigger == .launchGate && observation.confirmedCount == 1)
            #expect(observation.finished && observation.exitMS != nil)
            #expect(backend.queries.map(\.pid) == [114])
            #expect(vm.isGuardTripped)
            await vm.shutdown()
        }
    }

    @Test("Only disappearance, zombie status or PID reuse confirms the original instance exited")
    func processInstanceClassification() {
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        var info = proc_bsdinfo()
        info.pbi_pid = 121
        info.pbi_start_tvsec = 2
        info.pbi_start_tvusec = 37
        info.pbi_status = UInt32(SRUN)
        func classify(_ count: Int32, _ error: Int32 = 0) -> ProcessInstanceState {
            DarwinProcessControlBackend.classifyInstance(pid: 121, startTimeMicros: 2_000_037,
                                                         info: info, count: count, error: error)
        }
        #expect(classify(0, EPERM) == .unknown)
        #expect(classify(-1, EACCES) == .unknown)
        #expect(classify(0) == .unknown)
        #expect(classify(size - 1, ESRCH) == .unknown)
        #expect(classify(0, ESRCH) == .exited)
        #expect(classify(size) == .running)
        info.pbi_status = UInt32(SZOMB)
        #expect(classify(size) == .exited)
        info.pbi_status = UInt32(SRUN)
        info.pbi_start_tvusec += 1
        #expect(classify(size) == .reused)
        info.pbi_pid += 1
        #expect(classify(size) == .unknown)
    }

    @Test("Path receipt through delayed exits covers every successful instance while full checks are suspended")
    @MainActor
    func pathObservationWithPartialFailure() async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            let drift = QuickIPResult(ipv4: "203.0.113.44", source: "mock")
            let gate = ProbeGate()
            let backend = FakeProcesses([desktopProcess(122, start: 12), desktopProcess(123, start: 13),
                                         desktopProcess(124, start: 14)], failures: [124],
                                        exits: [122: [.running, .running, .exited], 123: [.reused]])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: safe.ipv4, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: MockQuickIPProbe(results: [safe, drift]),
                full: HeldFullProbe(gate: gate, report: makeReport(ipv4: drift.ipv4)), backend: backend)
            #expect(await eventually { await gate.count == 1 })
            await vm.passiveMonitor.handlePathUpdate(satisfied: true, order: 1)
            await vm.passiveMonitor.handlePathUpdate(satisfied: true, order: 2, receivedAt: .now - .milliseconds(50))
            #expect(await eventually { vm.lastGuardObservation?.finished == true })
            #expect(await eventually { await gate.count == 2 })
            let observed = vm.lastGuardObservation
            await vm.shutdown()
            await gate.open()

            let result = try #require(observed)
            #expect(result.trigger == .passiveNetworkChange && result.actionID == vm.lastGuardAction?.id)
            #expect(result.decisionMS >= 50)
            let signal = try #require(result.signalMS)
            let exit = try #require(result.exitMS)
            #expect(signal >= result.decisionMS && exit >= signal + 20)
            #expect(result.sentCount == 2 && result.failedCount == 1 && result.confirmedCount == 2)
            #expect(backend.attempts.sorted() == [122, 123, 124])
            let queries = backend.queries
            #expect(queries.allSatisfy { $0.attempts == 3 })
            #expect(queries.filter { $0.pid == 122 }.map(\.start) == [12, 12, 12])
            #expect(queries.filter { $0.pid == 123 }.map(\.start) == [13])
            #expect(!queries.contains { $0.pid == 124 })
        }
    }

    @Test("Full policy after inconclusive confirmation retains wake callback timing")
    @MainActor
    func wakeObservationFromFullCheck() async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            let drift = QuickIPResult(ipv4: "203.0.113.44", source: "mock")
            let gate = ProbeGate()
            let backend = FakeProcesses([desktopProcess(125)])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: safe.ipv4, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                                      confirmBaselineMismatchBeforeKill: true),
                quick: MockQuickIPProbe(results: [safe, drift], claudeConfirmResults: [nil]),
                full: HeldFullProbe(gate: gate, report: makeReport(ipv4: drift.ipv4, trigger: .passiveWake)),
                backend: backend)
            #expect(await eventually { await gate.count == 1 })
            await vm.passiveMonitor.handleSystemWake(receivedAt: .now - .milliseconds(80))
            #expect(await eventually { await gate.count == 2 })
            #expect(vm.lastGuardObservation == nil && backend.attempts.isEmpty)
            await gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await eventually { vm.lastGuardObservation?.finished == true })
            let result = try #require(vm.lastGuardObservation)
            #expect(result.trigger == .passiveWake && result.decisionMS >= 80)
            #expect(result.signalMS != nil && result.exitMS != nil && result.confirmedCount == 1)
            #expect(backend.attempts == [125])
            await vm.shutdown()
        }
    }

    @Test("A timer check never treats inaccessible or still running instances as confirmed exits")
    @MainActor
    func timerObservationTimesOut() async throws {
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", source: "mock")
            let drift = QuickIPResult(ipv4: "203.0.113.44", source: "mock")
            let backend = FakeProcesses(exits: [126: [.exited], 127: [.unknown], 128: [.running]])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: safe.ipv4, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: MockQuickIPProbe(results: [safe, drift]), full: MockStabilityProbe(nextIPv4: safe.ipv4),
                backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            backend.processes = [desktopProcess(126), desktopProcess(127), desktopProcess(128)]
            await vm.passiveMonitor.handleTimerTick()
            let initial = try #require(vm.lastGuardObservation)
            #expect(initial.trigger == .passiveIPChange && !initial.finished)
            #expect(initial.signalMS != nil && initial.exitMS == nil)
            #expect(await eventually { vm.lastGuardObservation?.finished == true })
            let final = try #require(vm.lastGuardObservation)
            #expect(final.actionID == initial.actionID && final.signalMS == initial.signalMS)
            #expect(final.sentCount == 3 && final.confirmedCount == 1 && final.failedCount == 0)
            #expect(final.exitMS == nil)
            #expect(backend.attempts.sorted() == [126, 127, 128])
            let polls = backend.queries.map(\.pid)
            #expect(polls.filter { $0 == 126 }.count == 1)
            #expect(polls.filter { $0 == 127 }.count == 1)
            #expect((2...8).contains(polls.filter { $0 == 128 }.count))
            await vm.shutdown()
        }
    }

    @Test("Pending confirmation cannot overwrite dismissal, shutdown or a newer action",
          arguments: ["dismiss", "shutdown", "manual", "wake"])
    @MainActor
    func cancelOldObservation(_ change: String) async throws {
        try await withTempDirectory { dir in
            let drift = QuickIPResult(ipv4: "203.0.113.44", source: "mock")
            let backend = FakeProcesses([desktopProcess(129)], exits: [129: [.running]])
            let vm = try await testViewModel(dir: dir,
                settings: AppSettings(baselineIP: "192.0.2.11", notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: MockQuickIPProbe(results: [], fallback: drift), full: MockStabilityProbe(nextIPv4: drift.ipv4),
                backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await eventually { !backend.queries.isEmpty })
            let initial = try #require(vm.lastGuardObservation)
            let pending = try #require(vm.guardObservationTask)
            #expect(!initial.finished && initial.exitMS == nil)
            switch change {
            case "dismiss":
                vm.dismissLastGuardAction()
            case "shutdown":
                vm.beginShutdown()
            case "manual":
                backend.processes = [desktopProcess(130)]
                vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps))
                #expect(vm.lastGuardAction?.trigger == .manualClick)
            default:
                backend.processes = [desktopProcess(130)]
                await vm.passiveMonitor.handleSystemWake()
                await vm.passiveMonitor.waitForRequestedCheck()
                #expect(await eventually { vm.lastGuardObservation?.finished == true })
            }
            await pending.value
            #expect(pending.isCancelled)
            switch change {
            case "shutdown":
                #expect(vm.lastGuardObservation == initial)
            case "wake":
                let latest = try #require(vm.lastGuardObservation)
                #expect(latest.actionID != initial.actionID && latest.actionID == vm.lastGuardAction?.id)
                #expect(latest.trigger == .passiveWake && latest.exitMS != nil)
            default:
                #expect(vm.lastGuardObservation == nil)
            }
            await vm.shutdown()
        }
    }

    @Test("Sampling during baseline-only relaunch confirmation preserves enforcement while respecting revocation",
          arguments: ["sample", "pause", "release", "remove", "disable", "shutdown", "reuse"])
    @MainActor
    func samplingDuringBaselineLaunchConfirmation(_ change: String) async throws {
        actor InterleavedQuick: QuickIPProbing {
            let confirmGate = ProbeGate()
            private var quickCalls = 0
            private var confirmCalls = 0
            func fetchQuickIP() async -> QuickIPResult? {
                quickCalls += 1
                if quickCalls == 1 { return QuickIPResult(ipv4: "203.0.113.44", loc: "JP", source: "mock") }
                return QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "mock")
            }
            func fetchClaudeTraceQuickIP() async -> QuickIPResult? {
                confirmCalls += 1
                if confirmCalls == 2 { await confirmGate.wait() }
                return QuickIPResult(ipv4: "203.0.113.44", loc: "JP", source: "direct")
            }
        }
        try await withTempDirectory { dir in
            let safe = "192.0.2.11"
            let target = GuardTargetApp.defaultTargets[0]
            let quick = InterleavedQuick()
            let full = MockStabilityProbe(nextIPv4: safe)
            let backend = FakeProcesses([desktopProcess(5110)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: safe,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: false,
                confirmBaselineMismatchBeforeKill: true, guardTargetApps: [target]),
                quick: quick, full: full, backend: backend, recordedIP: safe, timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            #expect(vm.isGuardTrippedByBaselineOnly && backend.attempts == [5110])

            let app = desktopProcess(5119, start: 1)
            backend.processes = [app]
            let launch = Task {
                await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                    executablePath: app.executablePath, bundlePath: app.appBundlePath, startTimeMicros: app.startTimeMicros)
            }
            #expect(await eventually { await quick.confirmGate.count == 1 })
            let stamp = monitor.revision.current
            await monitor.handleTimerTick()
            #expect(monitor.revision.current != stamp)
            switch change {
            case "pause": vm.pauseGuard(minutes: 15)
            case "release": vm.releaseGuardTripManually()
            case "remove": vm.removeGuardTarget(id: target.id)
            case "disable": vm.setAutoKillOnAnomalyEnabled(false)
            case "shutdown": vm.beginShutdown()
            case "reuse": backend.processes = [desktopProcess(app.pid, start: 2)]
            default: break
            }
            await quick.confirmGate.open()
            let authorized = change == "sample"
            #expect(await launch.value == authorized)
            await vm.monitorUpdateTask?.value
            await monitor.waitForRequestedCheck()
            #expect(backend.attempts == (authorized ? [5110, 5119] : [5110]))
            if change == "reuse" { #expect(backend.processes == [desktopProcess(app.pid, start: 2)]) }
            await vm.shutdown()
        }
    }

    @Test("Superseded launch recovery discards stale reports even when the old report finishes first and avoids duplicate work",
          arguments: ["oldBlockedNewReady", "oldReadyNewBlocked", "newIPCoalesced"])
    @MainActor
    func supersededLaunchRecoveryOldFinishesFirst(_ scenario: String) async throws {
        actor DualGateProbe: StabilityProbing {
            let oldGate = ProbeGate()
            let newGate = ProbeGate()
            let reports: [StabilityReport]
            private(set) var calls = 0
            init(_ reports: [StabilityReport]) { self.reports = reports }
            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                calls += 1
                let call = calls
                let idx = call - 1
                if call == 2 {
                    await oldGate.wait()
                } else if call == 3 {
                    await newGate.wait()
                }
                return reports[min(idx, reports.count - 1)]
            }
        }
        try await withTempDirectory { dir in
            let safe = QuickIPResult(ipv4: "192.0.2.11", loc: "US", source: "mock")
            let drift = QuickIPResult(ipv4: "203.0.113.44", loc: "US", source: "mock")
            let newer = QuickIPResult(ipv4: "198.51.100.77", loc: "US", source: "mock")
            let tickSample = scenario == "newIPCoalesced" ? newer : safe
            let quick = MockQuickIPProbe(results: [drift, tickSample], claudeConfirmResults: [drift, safe], fallback: safe)
            let initial = guardReview(safe.ipv4, trigger: .passiveNetworkChange, leak: false)
            let oldReport = guardReview(safe.ipv4, trigger: .passiveIPChange, leak: scenario == "oldBlockedNewReady")
            let newReport = guardReview(tickSample.ipv4, trigger: .passiveIPChange, leak: scenario != "oldBlockedNewReady")
            let full = DualGateProbe([initial, oldReport, newReport])
            let backend = FakeProcesses([desktopProcess(5210)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(
                baselineIP: safe.ipv4, additionalBaselineIPs: [newer.ipv4],
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, confirmBaselineMismatchBeforeKill: true,
                guardTargetApps: [GuardTargetApp.defaultTargets[0]]), quick: quick, full: full, backend: backend,
                timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            #expect(vm.isGuardTrippedByBaselineOnly && backend.attempts == [5210])

            let app = desktopProcess(5219)
            backend.processes = [app]
            let intercepted = await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                executablePath: app.executablePath, bundlePath: app.appBundlePath, startTimeMicros: app.startTimeMicros)
            #expect(!intercepted && !vm.isGuardTripped)
            #expect(await eventually { await full.oldGate.count == 1 })

            let tick = Task { await monitor.handleTimerTick() }
            #expect(await eventually { await full.newGate.count == 1 })
            // Finish the stale recovery report BEFORE the newer report returns.
            await full.oldGate.open()
            await vm.activeCheckTask?.value
            #expect(vm.latestReport?.id == initial.id)
            #expect(backend.attempts == [5210])
            #expect(!vm.isGuardTripped)

            await full.newGate.open()
            await tick.value
            await monitor.waitForRequestedCheck()
            let blocked = newReport.overallVerdict == .blocked
            #expect(await full.calls == 3)
            #expect(vm.latestReport?.id == newReport.id)
            #expect(await vm.historyStore.getLatestReport()?.id == newReport.id)
            #expect(await vm.historyStore.getHistory().count == 2)
            #expect(vm.isGuardTripped == blocked)
            #expect(backend.attempts == (blocked ? [5210, 5219] : [5210]))
            #expect(backend.processes == (blocked ? [] : [app]))
            await vm.shutdown()
        }
    }

    @Test("Disabling or pausing during a one-shot review respects remaining authorization without enabling monitoring",
          arguments: ["disableCLI", "disableAll", "pause"])
    @MainActor
    func oneShotToggleAndPause(_ change: String) async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: ip, loc: "US", source: "mock"))
            let full = GuardReviewProbe([guardReview(ip, trigger: .passiveNetworkChange, leak: true)], holdAt: 1)
            let cli = RunningProcessSnapshot(pid: 111, parentPID: 1, uid: 501,
                executablePath: "/opt/bin/claude", startTimeMicros: 1)
            let backend = FakeProcesses([desktopProcess(5310), cli])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: ip,
                passiveMonitoringEnabled: false, notifyOnIPChange: false,
                autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false),
                quick: quick, full: full, backend: backend)
            #expect(await eventually { await full.gate.count == 1 })
            switch change {
            case "disableCLI":
                vm.toggleGuardTarget(id: GuardTargetApp.defaultTargets[1].id, enabled: false)
            case "disableAll":
                vm.toggleGuardTarget(id: GuardTargetApp.defaultTargets[1].id, enabled: false)
                vm.toggleGuardTarget(id: GuardTargetApp.defaultTargets[0].id, enabled: false)
            default:
                vm.pauseGuard(minutes: 15)
            }
            await vm.monitorUpdateTask?.value
            await full.gate.open()
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(await eventually { await full.heldReportReturned })
            let expected: [Int32] = change == "disableCLI" ? [5310] : []
            #expect(backend.attempts.sorted() == expected)
            #expect(vm.isGuardTripped == !expected.isEmpty)
            if change == "disableCLI" { #expect(backend.processes == [cli]) }
            #expect(await !vm.passiveMonitor.currentStatus().isRunning)
            let calls = await quick.callCount
            for _ in 0..<5 { await vm.passiveMonitor.handleTimerTick() }
            #expect(await quick.callCount == calls)
            await vm.shutdown()
        }
    }

    @Test("Manual emergency kill and menu availability respect load failures, authorization scope, and shutdown",
          arguments: ["corruptJSON", "corruptGuardBaseline", "emptyFile", "unreadableDir", "emptyTargets", "disabledTargets", "normalCustom", "shuttingDown"])
    @MainActor
    func emergencyKillLoadFailureShutdownAndMenuState(_ mode: String) async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            var disabled = GuardTargetApp.defaultTargets[0]
            disabled.isEnabled = false
            let customTarget = GuardTargetApp(displayName: "Fixture", processName: "testcli")
            let settingsURL = store.settingsFileURL

            switch mode {
            case "corruptJSON":
                try Data("{not-valid-json".utf8).write(to: settingsURL)
            case "corruptGuardBaseline":
                try Data(#"{"autoKillOnAnomalyEnabled":true,"baselineIP":"invalid"}"#.utf8).write(to: settingsURL)
            case "emptyFile":
                try Data().write(to: settingsURL)
            case "unreadableDir":
                try FileManager.default.createDirectory(at: settingsURL, withIntermediateDirectories: false)
            case "emptyTargets":
                _ = try await store.saveSettings(AppSettings(passiveMonitoringEnabled: false, notifyOnIPChange: false, guardTargetApps: []))
            case "disabledTargets":
                _ = try await store.saveSettings(AppSettings(passiveMonitoringEnabled: false, notifyOnIPChange: false, guardTargetApps: [disabled]))
            default:
                _ = try await store.saveSettings(AppSettings(passiveMonitoringEnabled: false, notifyOnIPChange: false, guardTargetApps: [disabled, customTarget]))
            }

            let customProc = RunningProcessSnapshot(pid: 111, parentPID: 1, uid: 501,
                executablePath: "/fixture/testcli", startTimeMicros: 1)
            let backend = FakeProcesses([desktopProcess(100), customProc])
            let quick = MockQuickIPProbe(results: [])
            let full = MockStabilityProbe(nextIPv4: "192.0.2.11")
            let monitor = PassiveMonitor(quickProbe: quick, stabilityProbe: full, historyStore: store, enableSystemObservers: false)
            let vm = AppViewModel(quickProbe: quick, stabilityProbe: full, historyStore: store,
                                  passiveMonitor: monitor, launchAtLoginManager: LaunchAtLoginManager(launchAgentsDirectory: dir),
                                  processGuard: ProcessGuardManager(backend: backend), enableLaunchGateObserver: false)
            let statusBar = StatusBarController(viewModel: vm, onOpenMainWindow: {}, onQuitApp: {})
            vm.onStatusBarNeedsUpdate = { [weak statusBar] in statusBar?.refresh() }

            // Before bootstrap: execution entry and menu item must both refuse default targets.
            #expect(!vm.canExecuteManualEmergencyKill)
            #expect(!statusBar.isEmergencyKillMenuItemEnabled)
            statusBar.refresh()
            #expect(!statusBar.isEmergencyKillMenuItemEnabled)
            vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps), fromMenuBar: true)
            vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps))
            #expect(backend.attempts.isEmpty)

            await vm.bootstrap()
            statusBar.refresh()

            let expectFailedLoad = ["corruptJSON", "corruptGuardBaseline", "emptyFile", "unreadableDir"].contains(mode)
            #expect(vm.settingsLoadFailed == expectFailedLoad)
            if expectFailedLoad {
                #expect(vm.settings.guardTargetApps.isEmpty)
                #expect(vm.toastMessage != nil)
            }

            if mode == "shuttingDown" {
                #expect(vm.canExecuteManualEmergencyKill)
                #expect(statusBar.isEmergencyKillMenuItemEnabled)
                vm.showManualKillConfirmation = true
                vm.beginShutdown()
                #expect(!vm.showManualKillConfirmation)
                #expect(!vm.canExecuteManualEmergencyKill)
                #expect(!statusBar.isEmergencyKillMenuItemEnabled)
                vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps), fromMenuBar: true)
                vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps))
                #expect(backend.attempts.isEmpty)
            } else {
                let expectAuthorized = mode == "normalCustom"
                #expect(vm.canExecuteManualEmergencyKill == expectAuthorized)
                #expect(statusBar.isEmergencyKillMenuItemEnabled == expectAuthorized)
                vm.executeManualEmergencyKill(.init(targets: vm.settings.guardTargetApps), fromMenuBar: true)
                #expect(backend.attempts == (expectAuthorized ? [111] : []))
                #expect(backend.processes.contains(desktopProcess(100)))
            }
            await vm.shutdown()
        }
    }
}

extension CoreTests {
    @Test("Changing Stripe mode preserves a manual decision and applies to the next full check",
          arguments: [true, false])
    @MainActor
    func stripeModeDuringGuardCheck(_ monitoring: Bool) async throws {
        actor Reports: StabilityProbing {
            let gate = ProbeGate()
            private(set) var modes: [Bool] = []

            func runFullCheck(trigger: RecordTrigger, context: FullCheckPolicyContext) async -> StabilityReport {
                modes.append(context.ignoreStripeDependencyWarning)
                let held = modes.count == 2
                if held { await gate.wait() }
                return guardReview("192.0.2.11", trigger: trigger, leak: held)
            }

            func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                Issue.record("Expected a policy context")
                return guardReview("192.0.2.11", trigger: trigger, leak: false)
            }
        }
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(5401)])
            let full = Reports()
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: "192.0.2.11", source: "test"))
            let vm = try await testViewModel(dir: dir, settings: AppSettings(
                passiveMonitoringEnabled: monitoring, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true),
                quick: quick, full: full, backend: backend, timerIntervalOverrideSeconds: 3600)
            await vm.passiveMonitor.waitForRequestedCheck()
            let stamp = vm.passiveMonitor.revision.current
            vm.triggerActiveCheck(.manualClick)
            #expect(await eventually { await full.gate.count == 1 })
            vm.setIgnoreStripeDependencyWarning(true)
            await vm.monitorUpdateTask?.value
            #expect(vm.passiveMonitor.revision.current == stamp)
            await full.gate.open()
            await vm.activeCheckTask?.value
            await vm.passiveMonitor.waitForRequestedCheck()
            #expect(backend.attempts == [5401] && vm.isGuardTripped)
            #expect(vm.lastGuardAction?.trigger == .manualClick)
            vm.triggerActiveCheck(.manualClick)
            await vm.activeCheckTask?.value
            #expect(await full.modes == [false, false, true])
            #expect(await quick.callCount == 1)
            await vm.shutdown()
        }
    }

    @Test("Partial revocation reviews remaining targets once even when monitoring is off",
          arguments: ["idle", "manual", "all"])
    @MainActor
    func onDemandRevocation(_ state: String) async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let initial = guardReview(ip, trigger: .passiveNetworkChange, leak: false)
            let manual = guardReview(ip, trigger: .manualClick, leak: true)
            let fresh = guardReview(ip, trigger: .passiveNetworkChange, leak: true)
            let full = GuardReviewProbe(state == "idle" ? [initial, fresh] : [initial, manual, fresh],
                                        holdAt: state == "idle" ? 0 : 2)
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: ip, source: "test"))
            let cli = RunningProcessSnapshot(pid: 5403, uid: 501, executablePath: "/opt/bin/claude", startTimeMicros: 1)
            let backend = FakeProcesses([desktopProcess(5402), cli])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(passiveMonitoringEnabled: false,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true), quick: quick, full: full, backend: backend)
            await vm.passiveMonitor.waitForRequestedCheck()
            if state != "idle" {
                vm.triggerActiveCheck(.manualClick)
                #expect(await eventually { await full.gate.count == 1 })
            }
            let targets = GuardTargetApp.defaultTargets
            if state == "idle" {
                vm.removeGuardTarget(id: targets[1].id)
            } else {
                vm.toggleGuardTarget(id: targets[1].id, enabled: false)
                if state == "all" { vm.toggleGuardTarget(id: targets[0].id, enabled: false) }
            }
            await vm.monitorUpdateTask?.value
            await vm.passiveMonitor.waitForRequestedCheck()
            await full.gate.open()
            await vm.activeCheckTask?.value
            #expect(backend.attempts == (state == "all" ? [] : [5402]))
            #expect(backend.processes.contains(cli))
            #expect(vm.latestReport?.id == (state == "all" ? initial.id : fresh.id))
            #expect(await !vm.passiveMonitor.currentStatus().isRunning)
            await vm.passiveMonitor.handleTimerTick()
            #expect(await quick.callCount == (state == "all" ? 1 : 2))
            await vm.shutdown()
        }
    }

    @Test("A newly restricted direct confirmation requires a full review without a country allowlist",
          arguments: ["steady", "inFlight", "disabled"])
    @MainActor
    func sameAddressConfirmationRisk(_ state: String) async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            func direct(_ loc: String?) -> QuickIPResult { .init(ipv4: ip, loc: loc, source: "direct") }
            let quick = MockQuickIPProbe(results: [],
                claudeConfirmResults: [direct("US"), direct("CN"), direct(nil), direct("CN")],
                fallback: .init(ipv4: "203.0.113.44", loc: "US", source: "fallback"))
            let initial = guardReview(ip, trigger: .passiveNetworkChange, leak: false)
            let restricted = CheckItemResult(id: "ip.claude_exit", category: .ipIdentity, title: "Main",
                status: .fail, value: "fixture", failureReason: .restrictedRegion)
            let blocked = StabilityReport(trigger: .passiveIPChange, snapshot: .init(ipv4: ip, countryCode: "CN"),
                checks: [restricted], overallVerdict: .blocked, summary: "fixture", ipChangedFromPrevious: false,
                matchesBaseline: true, durationMs: 1)
            let fresh = state == "inFlight" ? blocked : guardReview(ip, trigger: .passiveIPChange, leak: false)
            let full = GuardReviewProbe([initial, fresh], holdAt: state == "inFlight" ? 1 : 0)
            let backend = FakeProcesses([desktopProcess(5404)])
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: ip, notifyOnIPChange: false,
                autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: state != "disabled",
                confirmBaselineMismatchBeforeKill: true), quick: quick, full: full, backend: backend,
                timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            if state == "inFlight" {
                #expect(await eventually { await full.gate.count == 1 })
            } else {
                await monitor.waitForRequestedCheck()
            }
            await monitor.handleTimerTick()
            await full.gate.open()
            if state == "inFlight" {
                #expect(await eventually { await full.heldReportReturned })
                #expect(backend.attempts == [5404] && vm.isGuardTripped)
            } else {
                await monitor.handleTimerTick()
                await monitor.handleTimerTick()
                #expect(await quick.claudeConfirmCallCount == 4)
                #expect(backend.attempts.isEmpty && !vm.isGuardTripped)
            }
            #expect(await full.calls == (state == "disabled" ? 1 : 2))
            #expect(vm.latestReport?.id == (state == "disabled" ? initial.id : fresh.id))
            await vm.shutdown()
        }
    }

    @Test("Path loss cannot retire an independent GUI lock or authorize a stale launch", .serialized,
          arguments: ["scan", "signal", "baseline", "pause", "release", "recovery", "remove", "reuse", "stop"])
    @MainActor
    func pathLossDuringLaunch(_ state: String) async throws {
        final class LaunchBackend: ProcessControlBackend {
            let currentPID: Int32 = 9000
            let currentUID: UInt32 = 501
            let fake = FakeProcesses()
            let waiting = OSAllocatedUnfairLock(initialState: false)
            let resume = DispatchSemaphore(value: 0)

            func listUserProcesses() -> [RunningProcessSnapshot] { fake.listUserProcesses() }
            func forceTerminate(pid: Int32, bundleIdentifier: String?) -> Bool {
                fake.forceTerminate(pid: pid, bundleIdentifier: bundleIdentifier)
            }
            func forceTerminate(_ expected: RunningProcessSnapshot, ifCurrent: @Sendable () -> Bool) -> Bool {
                waiting.withLock { $0 = true }
                if resume.wait(timeout: .now() + 4) == .timedOut {
                    Issue.record("Timed out waiting for the path change")
                }
                return fake.forceTerminate(expected, ifCurrent: ifCurrent)
            }
        }
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let backend = LaunchBackend()
            let target = GuardTargetApp.defaultTargets[0]
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: ip, loc: "US", source: "test"))
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: ip,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, guardTargetApps: [target]),
                quick: quick, full: MockStabilityProbe(nextIPv4: ip), backend: backend, timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            await vm.guardStatusScanTask?.value
            vm.markGuardTripped(reason: "fixture", baselineOnly: state == "baseline")
            let app = desktopProcess(5405)
            backend.fake.processes = [app]
            let scan = state == "scan" || state == "baseline"
            let scans = backend.fake.enumerations
            let ready = DispatchSemaphore(value: 0)
            if scan { backend.fake.holdNextScan(until: ready) }
            let launch = Task {
                await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                    executablePath: app.executablePath, bundlePath: app.appBundlePath, startTimeMicros: app.startTimeMicros)
            }
            #expect(await eventually {
                scan ? backend.fake.enumerations > scans : backend.waiting.withLock { $0 }
            })
            await monitor.handlePathUpdate(satisfied: false)
            switch state {
            case "pause": vm.pauseGuard(minutes: 15)
            case "release": vm.releaseGuardTripManually()
            case "recovery":
                await monitor.handlePathUpdate(satisfied: true)
                await monitor.waitForRequestedCheck()
                #expect(!vm.isGuardTripped)
            case "remove": vm.removeGuardTarget(id: target.id)
            case "reuse": backend.fake.processes = [desktopProcess(app.pid, start: 2)]
            case "stop": await monitor.stop()
            default: break
            }
            ready.signal()
            backend.resume.signal()
            let blocked = state == "scan" || state == "signal"
            #expect(await launch.value == blocked)
            await vm.monitorUpdateTask?.value
            #expect(backend.fake.attempts == (blocked ? [app.pid] : []))
            if blocked { #expect(vm.isGuardTripped) }
            if state == "reuse" { #expect(backend.fake.processes == [desktopProcess(app.pid, start: 2)]) }
            if state != "recovery" { #expect(await quick.callCount == 1) }
            await vm.shutdown()
        }
    }

    @Test("Menu and window manual actions require the exact reviewed scope, including exclusions",
          arguments: ["cancel", "confirm", "disable", "changeExclusion", "shutdown", "window"])
    @MainActor
    func manualQuitConsent(_ change: String) async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(5520)])
            var settings = AppSettings(passiveMonitoringEnabled: false, notifyOnIPChange: false)
            if change == "changeExclusion" {
                settings.guardTargetApps.append(GuardTargetApp(displayName: "Excluded", processName: "fixture-worker",
                                                              isEnabled: false))
            }
            let model = try await testViewModel(dir: dir, settings: settings, quick: MockQuickIPProbe(results: []),
                                                full: MockStabilityProbe(nextIPv4: "192.0.2.11"), backend: backend)
            let menu = StatusBarController(viewModel: model, onOpenMainWindow: {}, onQuitApp: {})
            #expect(!model.settings.guardEnabled && model.canExecuteManualEmergencyKill)
            let original = try #require(model.manualQuitRequest)
            var asked = false
            menu.confirmMenuQuit { message in
                asked = true
                #expect(backend.attempts.isEmpty)
                #expect(message == original.warning && message.contains("SIGKILL"))
                #expect(message.contains("/Applications/Claude.app") && message.contains("Claude Code (CLI)"))
                #expect(!message.contains(GuardTargetApp.claudeDesktopID))
                #expect(!message.contains("Excluded"))
                switch change {
                case "cancel", "window": return false
                case "disable": model.toggleGuardTarget(id: settings.guardTargetApps[0].id, enabled: false)
                case "changeExclusion": model.removeGuardTarget(id: settings.guardTargetApps[2].id)
                case "shutdown": model.beginShutdown()
                default: break
                }
                return true
            }
            #expect(asked)
            if change == "window" {
                model.toggleGuardTarget(id: settings.guardTargetApps[1].id, enabled: false)
                model.executeManualEmergencyKill(original)
            }
            #expect(backend.attempts == (change == "confirm" ? [5520] : []))
            await model.shutdown()
        }
    }
}

extension CoreTests {
    @Test("An interval edit while monitoring is off preserves on-demand work", .serialized,
          arguments: ["startup", "manual", "launch", "stop"])
    @MainActor
    func intervalWhileStopped(_ state: String) async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let app = desktopProcess(5601)
            let backend = FakeProcesses([app])
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: ip, source: "fixture"))
            let startup = state == "startup" || state == "stop"
            let full = GuardReviewProbe([guardReview(ip, trigger: .passiveNetworkChange, leak: startup),
                                         guardReview(ip, trigger: .manualClick, leak: true)], holdAt: startup ? 1 : 2)
            let vm = try await testViewModel(dir: dir, settings: AppSettings(passiveMonitoringEnabled: false,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true), quick: quick, full: full, backend: backend)
            let monitor = vm.passiveMonitor
            if !startup { await monitor.waitForRequestedCheck() }
            if state == "manual" { vm.triggerActiveCheck(.manualClick) }
            let resume = DispatchSemaphore(value: 0)
            var launch: Task<Bool, Never>?
            if state == "launch" {
                await vm.guardStatusScanTask?.value
                vm.markGuardTripped(reason: "fixture", baselineOnly: false)
                let scans = backend.enumerations
                backend.holdNextScan(until: resume)
                launch = Task {
                    await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                        executablePath: app.executablePath, bundlePath: app.appBundlePath, startTimeMicros: app.startTimeMicros)
                }
                #expect(await eventually { backend.enumerations > scans })
            } else {
                #expect(await eventually { await full.gate.count == 1 })
            }
            let stamp = monitor.revision.current
            vm.setPassiveCheckIntervalMinutes(3)
            await vm.monitorUpdateTask?.value
            #expect(monitor.revision.current == stamp)
            #expect(await monitor.currentStatus().intervalMinutes == 3)
            if state == "stop" { await monitor.stop() }
            resume.signal()
            await full.gate.open()
            if let launch { #expect(await launch.value) }
            await vm.activeCheckTask?.value
            await monitor.waitForRequestedCheck()
            if state == "stop" { #expect(await eventually { await full.heldReportReturned }) }
            #expect(backend.attempts == (state == "stop" ? [] : [app.pid]))
            #expect(await !monitor.currentStatus().isRunning)
            #expect(await quick.callCount == 1)
            await vm.shutdown()
        }
    }

    @Test("A later CLI intervention on the same route is recorded once without a new report",
          arguments: ["completed", "inFlight", "failedSend", "failedReport", "idle"])
    @MainActor
    func repeatedMismatchHistory(_ state: String) async throws {
        try await withTempDirectory { dir in
            let drift = "203.0.113.44"
            let baseline = "192.0.2.11"
            func cli(_ pid: Int32) -> RunningProcessSnapshot {
                .init(pid: pid, uid: 501, executablePath: "/opt/bin/claude", startTimeMicros: 1)
            }
            let backend = FakeProcesses([cli(5602)], failures: state == "failedSend" ? [5603] : [])
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: drift, source: "fixture"))
            let report = makeReport(ipv4: drift, trigger: .passiveNetworkChange, verdict: .caution, baselineIP: baseline)
            let held = state == "inFlight" || state == "failedReport"
            let full = GuardReviewProbe([report], holdAt: held ? 1 : 0)
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: baseline,
                notifyOnIPChange: false, autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: false),
                quick: quick, full: full, backend: backend, timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            if held { #expect(await eventually { await full.gate.count == 1 }) }
            if state == "failedReport" {
                try FileManager.default.createDirectory(at: vm.historyStore.latestReportFileURL,
                                                        withIntermediateDirectories: false)
                await full.gate.open()
            }
            if state != "inFlight" { await monitor.waitForRequestedCheck() }
            let firstID = vm.lastGuardAction?.id
            #expect(backend.attempts == [5602])
            if state != "idle" { backend.processes = [cli(5603)] }
            await monitor.handleTimerTick()
            await vm.guardHistoryTask?.value
            if state == "inFlight" {
                #expect(await vm.historyStore.getHistory().count == 1)
                #expect(await vm.historyStore.getLatestReport() == nil)
                await full.gate.open()
                await monitor.waitForRequestedCheck()
            }
            backend.processes = []
            await monitor.handleTimerTick()
            await vm.shutdown()
            let reopened = HistoryStore(baseDirectory: dir)
            let rows = await reopened.getHistory()
            #expect(await full.calls == 1)
            #expect(await reopened.getLatestReport()?.id == (state == "failedReport" ? nil : report.id))
            #expect(rows.count == (state == "idle" ? 1 : 2))
            #expect(rows.filter { $0.guardActionID == firstID && $0.id != report.id }.count == (state == "failedReport" ? 1 : 0))
            #expect(!rows.contains { $0.id == firstID })
            if state != "idle" {
                let receipt = try #require(rows.first { $0.guardActionID == vm.lastGuardAction?.id })
                #expect(receipt.id != receipt.guardActionID)
                #expect(receipt.ipv4 == drift && receipt.matchesBaseline == false && receipt.baselineIP == baseline)
                #expect(receipt.verdict == .blocked && receipt.trigger == .passiveIPChange)
                let description = L10n.text(state == "failedSend" ? "note.failed" : "note.closed", "Claude Code (CLI)")
                #expect(receipt.note?.contains(description) == true)
                #expect(backend.attempts == [5602, 5603])
            }
        }
    }

    @Test("A busy store keeps one bounded waiting batch and drains before clear or shutdown", .serialized,
          arguments: [true, false])
    @MainActor
    func guardHistoryBackpressure(_ clear: Bool) async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir, maxEntries: 3)
            let quick = MockQuickIPProbe(results: [])
            let full = MockStabilityProbe(nextIPv4: "192.0.2.11")
            let monitor = PassiveMonitor(quickProbe: quick, stabilityProbe: full, historyStore: store, enableSystemObservers: false)
            let vm = AppViewModel(quickProbe: quick, stabilityProbe: full, historyStore: store, passiveMonitor: monitor,
                processGuard: ProcessGuardManager(backend: FakeProcesses()), enableLaunchGateObserver: false)
            let blocked = OSAllocatedUnfairLock(initialState: false)
            let release = DispatchSemaphore(value: 0)
            let writer = Task.detached {
                try await store.updateSettings { _ in
                    blocked.withLock { $0 = true }
                    if release.wait(timeout: .now() + 5) == .timedOut { Issue.record("Guard waited for disk I/O") }
                }
            }
            defer { release.signal() }
            #expect(await eventually { blocked.withLock { $0 } })
            var records: [GuardActionRecord] = []
            for index in 0...10 {
                let timestamp = Date(timeIntervalSince1970: Double(index))
                let app = TerminatedAppInfo(displayName: "CLI", pid: Int32(5700 + index), matchRule: "fixture")
                records.append(GuardActionRecord(timestamp: timestamp, reason: "fixture",
                    trigger: .passiveIPChange, terminatedApps: index == 0 ? [] : [app], checkedTargetsCount: 1))
            }
            vm.recordImmediateAction(records[0], settings: vm.settings, previousIP: nil)
            #expect(vm.guardHistoryTask == nil)
            vm.recordImmediateAction(records[1], settings: vm.settings, previousIP: nil)
            #expect(await eventually { vm.pendingGuardHistory.isEmpty })
            for record in records.dropFirst(2) {
                vm.recordImmediateAction(record, settings: vm.settings, previousIP: nil)
            }
            #expect(vm.pendingGuardHistory.count == store.maxEntries)
            let drain = Task {
                if clear { await vm.clearAllHistory() }
                await vm.shutdown()
            }
            await Task.yield()
            release.signal()
            _ = try await writer.value
            await drain.value
            #expect(vm.pendingGuardHistory.isEmpty)
            let rows = await HistoryStore(baseDirectory: dir).getHistory()
            let expectedIDs = clear ? [] : records.suffix(3).reversed().map(\.id)
            #expect(rows.compactMap(\.guardActionID) == expectedIDs)
            #expect(rows.count == expectedIDs.count && rows.allSatisfy { $0.id != $0.guardActionID })
            if !clear {
                let newest = try #require(rows.first)
                let deduplicated = try await store.appendGuardActions([newest, newest])
                #expect(deduplicated.map(\.id) == rows.map(\.id))
            }
            #expect(await quick.callCount == 0)
            #expect(await full.calls.isEmpty)
        }
    }

    @Test("A CLI launch lock survives route changes while respecting revocation and process identity", .serialized,
          arguments: ["scan", "signal", "pause", "release", "recovery", "remove", "reuse", "stop", "disable", "shutdown"])
    @MainActor
    func pathLossDuringCLIGate(_ state: String) async throws {
        try await withTempDirectory { dir in
            let ip = "192.0.2.11"
            let backend = FakeProcesses()
            let target = GuardTargetApp.defaultTargets[1]
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: ip, source: "fixture"))
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false,
                autoKillOnAnomalyEnabled: true, guardTargetApps: [target]), quick: quick,
                full: MockStabilityProbe(nextIPv4: ip), backend: backend, timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            await vm.guardStatusScanTask?.value
            vm.markGuardTripped(reason: "fixture", baselineOnly: false)
            let stamp = monitor.revision.current
            let app = desktopProcess(5605)
            func cli(_ birth: UInt64) -> RunningProcessSnapshot {
                .init(pid: 5604, uid: 501, executablePath: "/opt/bin/claude", startTimeMicros: birth)
            }
            backend.processes = [app, cli(1)]
            let scans = backend.enumerations
            let resume = DispatchSemaphore(value: 0)
            backend.holdNextScan(until: resume)
            let launch = Task {
                if state == "scan" { await monitor.handleTimerTick() }
                else { await vm.enforceCLIGate(stamp: stamp, origin: GuardCheckStart(.passiveIPChange)) }
            }
            #expect(await eventually { backend.enumerations > scans })
            await monitor.handlePathUpdate(satisfied: false)
            switch state {
            case "pause": vm.pauseGuard(minutes: 15)
            case "release": vm.releaseGuardTripManually()
            case "recovery":
                await monitor.handlePathUpdate(satisfied: true)
                await monitor.waitForRequestedCheck()
                #expect(!vm.isGuardTripped)
            case "remove": vm.removeGuardTarget(id: target.id)
            case "reuse": backend.processes = [app, cli(2)]
            case "stop": await monitor.stop()
            case "disable": vm.setBlockRelaunchWhileTripped(false)
            case "shutdown": vm.beginShutdown()
            default: break
            }
            resume.signal()
            await launch.value
            await vm.monitorUpdateTask?.value
            // A policy change can start a separate check that is still persisting its report.
            await monitor.waitForRequestedCheck()
            let intercepted = state == "scan" || state == "signal"
            #expect(backend.attempts == (intercepted ? [5604] : []))
            #expect(backend.processes.contains(app))
            if state == "reuse" { #expect(backend.processes.contains(cli(2))) }
            if intercepted {
                #expect(vm.lastGuardAction?.trigger == .launchGate && vm.isGuardTripped)
                #expect(await quick.callCount == 1)
            }
            await vm.shutdown()
        }
    }
}
