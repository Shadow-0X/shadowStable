import Foundation
import Testing
@testable import ShadowStable

@Suite("Exit IP freshness and protection state")
@MainActor
struct EgressTests {
    private let first = "192.0.2.44"
    private let second = "203.0.113.7"

    private func status(ip: String?, time: Date, changed: Date? = nil, checking: Bool = false,
                        online: Bool = true) -> PassiveMonitorStatus {
        .init(isRunning: true, intervalMinutes: 1, lastQuickCheckAt: time, lastQuickIP: ip,
              lastQuickSource: "fixture", lastQuickColo: "NRT", lastEscalationAt: nil,
              networkSatisfied: online, routeChangedAt: changed, isRechecking: checking)
    }

    @Test("A saved report and history alone cannot turn the icon green or become the current baseline")
    func restored() async throws {
        try await withTempDirectory { dir in
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: []), full: MockStabilityProbe(nextIPv4: second),
                backend: FakeProcesses(), recordedIP: first, timerIntervalOverrideSeconds: 3600)
            let menu = StatusBarController(viewModel: vm, onOpenMainWindow: {}, onQuitApp: {})
            #expect(vm.latestReport?.snapshot.ipv4 == first && vm.historyEntries.first?.ipv4 == first)
            #expect(vm.currentIPv4 == nil && vm.egress == .waiting)
            #expect(menu.currentButtonVisualState() == .idle)
            #expect(!menu.buildAccessibilitySummary(menu.menuAlerts).contains(first))
            #expect(await !vm.pinCurrentIPAsBaseline(displayed: first))
            #expect(vm.settings.baselineIP == nil)
            vm.latestReport = nil
            #expect(vm.currentIPv4 == nil && vm.previousRecordedIP == first)
            vm.triggerActiveCheck(.manualClick)
            #expect(menu.currentButtonVisualState() == .checking)
            await vm.activeCheckTask?.value
            #expect(vm.currentIPv4 == second)
            #expect(vm.passiveStatus.lastSuccessfulQuickAt == nil)
            #expect(await !vm.pinCurrentIPAsBaseline(displayed: first))
            #expect(await vm.pinCurrentIPAsBaseline(displayed: second))
            #expect(vm.settings.baselineIP == second)
            await vm.shutdown()
        }
    }

    @Test("Capture order, invalid, future, failed, expired and interrupted samples cannot reuse the old IP")
    func timestamps() async throws {
        try await withTempDirectory { dir in
            let vm = try await testViewModel(dir: dir, settings: AppSettings(baselineIP: first, notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: []), full: MockStabilityProbe(nextIPv4: first),
                backend: FakeProcesses(), timerIntervalOverrideSeconds: 3600)
            let menu = StatusBarController(viewModel: vm, onOpenMainWindow: {}, onQuitApp: {})
            let now = Date()
            let early = now.addingTimeInterval(-5)
            let recent = now.addingTimeInterval(-2)
            let full = StabilityReport(timestamp: now, egressObservedAt: early, trigger: .manualClick,
                snapshot: .init(ipv4: first, cloudflareColo: "LHR"), checks: [], overallVerdict: .ready,
                summary: "", baselineIP: first, ipChangedFromPrevious: false, matchesBaseline: true, durationMs: 5000)
            vm.latestReport = full
            let saved = try await vm.historyStore.recordReport(full)
            #expect(saved.report.egressObservedAt == early)
            vm.passiveStatus = status(ip: second, time: recent)
            #expect(vm.egress.reading?.at == recent && vm.egress.reading?.colo == "NRT")
            #expect(vm.currentIPv4 == second && vm.liveMatchesBaseline == false)
            #expect(vm.latestReport?.matchesBaseline == true)
            // Even a replayed ready report with matching revision and a recent
            // completion time must not authorize a launch on a newer exit IP.
            vm.verifiedReportID = full.id
            vm.verifiedRevision = vm.passiveMonitor.revision.current
            #expect(!vm.canSafelyLaunchProtectedApps)
            let label = menu.buildAccessibilitySummary(menu.menuAlerts)
            #expect(label.contains(second) && !label.contains("LHR"))
            #expect(menu.currentButtonVisualState() == .verdict(.caution))
            vm.passiveStatus = status(ip: second, time: early.addingTimeInterval(-1))
            #expect(vm.currentIPv4 == first && vm.liveMatchesBaseline == true)
            #expect(menu.currentButtonVisualState() == .monitorOnlyClear)
            vm.passiveStatus = status(ip: first, time: recent, changed: now, checking: true)
            #expect(vm.currentIPv4 == nil && menu.currentButtonVisualState() == .checking)
            vm.passiveStatus = status(ip: first, time: recent, changed: now)
            #expect(vm.egress == .waiting && menu.currentButtonVisualState() == .idle)
            for bad in [nil, "not an address", "2001:db8::1"] as [String?] {
                vm.passiveStatus = status(ip: bad, time: recent)
                #expect(vm.egress == .failed && vm.currentIPv4 == nil && vm.liveMatchesBaseline == nil)
                #expect(menu.currentButtonVisualState() == .idle)
            }
            vm.passiveStatus = status(ip: first, time: now.addingTimeInterval(3_600))
            #expect(vm.egress == .expired)
            vm.passiveStatus = status(ip: first, time: now, online: false)
            #expect(vm.currentIPv4 == nil && menu.currentButtonVisualState() == .verdict(.caution))
            vm.passiveStatus = status(ip: first, time: recent)
            #expect(vm.egressStatus(at: recent.addingTimeInterval(vm.egressLifetime)) == .expired)
            vm.latestReport = StabilityReport(timestamp: now, egressObservedAt: now, trigger: .manualClick,
                snapshot: .init(ipv4: first, cloudflareColo: "LHR", mainSiteRetestIPv4: second),
                checks: [], overallVerdict: .ready, summary: "", ipChangedFromPrevious: false,
                matchesBaseline: true, durationMs: 100)
            #expect(vm.currentIPv4 == second && vm.egress.reading?.colo == nil)
            #expect(menu.currentButtonVisualState() == .verdict(.caution))
            vm.latestReport = full
            vm.settings.autoKillOnAnomalyEnabled = true
            #expect(menu.currentButtonVisualState() == .verdict(.ready))
            vm.markGuardTripped(reason: "synthetic risk", baselineOnly: false)
            vm.isChecking = true
            #expect(menu.currentButtonVisualState() == .guardTripped)
            await vm.shutdown()
        }
    }

    @Test("Passive success, timeout and recovery publish transitions without adding full checks or UI ticks")
    func events() async throws {
        try await withTempDirectory { dir in
            let sample = QuickIPResult(ipv4: first, colo: "SJC", source: "fixture")
            let quick = MockQuickIPProbe(results: [sample, sample, nil, sample])
            let full = MockStabilityProbe(nextIPv4: second)
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false),
                quick: quick, full: full, backend: FakeProcesses(), recordedIP: first,
                timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.handleTimerTick()
            #expect(await eventually { vm.currentIPv4 == first })
            let time = try #require(vm.passiveStatus.lastSuccessfulQuickAt)
            await monitor.handleTimerTick()
            #expect(vm.passiveStatus.lastSuccessfulQuickAt == time)
            await monitor.handleTimerTick()
            #expect(await eventually { vm.egress == .failed })
            #expect(vm.passiveStatus.lastSuccessfulQuickAt != nil)
            #expect(vm.passiveStatus.lastQuickColo == nil && vm.passiveStatus.lastQuickSource == nil)
            await monitor.handleTimerTick()
            #expect(await eventually { vm.currentIPv4 == first })
            #expect(await quick.callCount == 4)
            #expect(await full.calls.isEmpty)
            #expect(vm.historyEntries.count == 1)
            await vm.shutdown()
        }
    }

    @Test("An unchanged failed quick result still retires the intervening successful full check")
    func nextQuickAfterFull() async throws {
        try await withTempDirectory { dir in
            let quick = MockQuickIPProbe(results: [nil, nil])
            let vm = try await testViewModel(dir: dir, settings: .init(notifyOnIPChange: false),
                quick: quick, full: MockStabilityProbe(nextIPv4: first), backend: FakeProcesses(),
                timerIntervalOverrideSeconds: 3600)
            await vm.passiveMonitor.handleTimerTick()
            #expect(await eventually { vm.egress == .failed })
            vm.triggerActiveCheck(.manualClick)
            await vm.activeCheckTask?.value
            #expect(vm.currentIPv4 == first && vm.passiveStatus.lastSuccessfulQuickAt == nil)
            await vm.passiveMonitor.handleTimerTick()
            #expect(await eventually { vm.egress == .failed && !vm.canSafelyLaunchProtectedApps })
            await vm.shutdown()
        }
    }

    @Test("Clearing a newer success or failure never exposes an older quick IP for pinning",
          arguments: [true, false])
    func clearHistory(_ success: Bool) async throws {
        try await withTempDirectory { dir in
            let sample = QuickIPResult(ipv4: first, source: "fixture")
            let vm = try await testViewModel(dir: dir, settings: .init(notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: [sample]), full: MockStabilityProbe(nextIPv4: success ? second : ""),
                backend: FakeProcesses(), recordedIP: first, timerIntervalOverrideSeconds: 3600)
            await vm.passiveMonitor.handleTimerTick()
            #expect(await eventually { vm.currentIPv4 == first })
            vm.triggerActiveCheck(.manualClick)
            await vm.activeCheckTask?.value
            #expect(vm.currentIPv4 == (success ? second : nil))
            await vm.clearAllHistory()
            await vm.refreshPassiveStatus()
            #expect(vm.latestReport == nil && vm.currentIPv4 == nil && vm.egress == .waiting)
            #expect(await !vm.pinCurrentIPAsBaseline(displayed: first))
            #expect(vm.settings.baselineIP == nil)
            await vm.shutdown()
        }
    }

    @Test("Starting observers cannot extend a manual sample or suppress the first same-IP result after restart")
    func restart() async throws {
        try await withTempDirectory { dir in
            let sample = QuickIPResult(ipv4: first, source: "fixture")
            let full = MockStabilityProbe(nextIPv4: first)
            let vm = try await testViewModel(dir: dir,
                settings: .init(passiveMonitoringEnabled: false, notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: [sample, sample]), full: full, backend: FakeProcesses(),
                recordedIP: first, timerIntervalOverrideSeconds: 3600)
            vm.latestReport = StabilityReport(timestamp: Date().addingTimeInterval(-61), trigger: .manualClick,
                snapshot: .init(ipv4: first), checks: [], overallVerdict: .ready,
                summary: "", ipChangedFromPrevious: false, matchesBaseline: nil, durationMs: 8)
            #expect(vm.egress == .expired)
            for _ in 0..<2 {
                vm.setPassiveMonitoringEnabled(true)
                await vm.monitorUpdateTask?.value
                #expect(vm.passiveStatus.isRunning && vm.egress == .waiting)
                #expect(await !vm.pinCurrentIPAsBaseline(displayed: first))
                await vm.passiveMonitor.handleTimerTick()
                #expect(await eventually { vm.currentIPv4 == first })
                vm.setPassiveMonitoringEnabled(false)
                await vm.monitorUpdateTask?.value
                #expect(!vm.passiveStatus.isRunning && vm.currentIPv4 == nil)
            }
            #expect(await full.calls.isEmpty)
            await vm.shutdown()
        }
    }

    @Test("Increasing the interval cannot revive expired observations")
    func extendInterval() async throws {
        try await withTempDirectory { dir in
            let vm = try await testViewModel(dir: dir, settings: .init(notifyOnIPChange: false),
                quick: MockQuickIPProbe(results: []), full: MockStabilityProbe(nextIPv4: first),
                backend: FakeProcesses(), timerIntervalOverrideSeconds: 3600)
            let earlier = Date().addingTimeInterval(-90)
            vm.passiveStatus = status(ip: first, time: earlier)
            #expect(vm.egress == .expired)
            vm.passiveStatus = .init(isRunning: true, intervalMinutes: 10, lastQuickCheckAt: earlier,
                lastQuickIP: first, lastQuickSource: "fixture", lastQuickColo: nil,
                lastEscalationAt: nil, networkSatisfied: true)
            #expect(vm.egress == .expired && vm.currentIPv4 == nil)
            vm.passiveStatus = status(ip: first, time: Date())
            #expect(vm.currentIPv4 == first)
            await vm.shutdown()
        }
    }

    @Test("Preflight is read-only even with running targets, unsaved preferences or an active lock")
    func preflight() async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(5001)])
            let quick = MockQuickIPProbe(results: [])
            let full = MockStabilityProbe(nextIPv4: first)
            let vm = try await testViewModel(dir: dir, settings: AppSettings(notifyOnIPChange: false),
                quick: quick, full: full, backend: backend, timerIntervalOverrideSeconds: 3600)
            let original = try Data(contentsOf: vm.historyStore.settingsFileURL)
            vm.settings.autoKillOnAnomalyEnabled = true
            vm.markGuardTripped(reason: "fixture", baselineOnly: false)
            vm.settingsSaveFailed = true
            let before = vm.passiveMonitor.revision.current
            await vm.prepareDownload()
            #expect(vm.showsGuardLock && vm.hasUnsavedSettings && vm.runningTargetCount == 1)
            #expect(vm.launchAtLoginStatus == .missing)
            #expect(vm.effectiveRuleNames.count == 1)
            #expect(vm.passiveMonitor.revision.current == before)
            #expect(backend.attempts.isEmpty)
            #expect(await full.calls.isEmpty)
            #expect(await quick.callCount == 0)
            #expect(try Data(contentsOf: vm.historyStore.settingsFileURL) == original)
            await vm.shutdown()
        }
    }
}
