import Foundation
import Testing
@testable import ShadowStable

@Suite("Recovery evidence and independent alerts")
@MainActor
struct RecoveryPolicyTests {
    private let ip = "192.0.2.10"
    private let udpID = "dns.udp_stun_leak"
    private let depsID = "claude.dependencies"

    private func dependencies(coreDown: Bool = false, daily: Bool = false, paymentDown: Bool = true) -> CheckItemResult {
        let results = ProbeConstants.claudeDependencyTargets.enumerated().map { index, target in
            let failed = target.isPayment ? paymentDown : (coreDown && target.host == "api.segment.io")
            return StabilityProbeService.DependencyProbeOutcome(index: index, target: target, isHealthy: !failed,
                statusCode: failed ? nil : 200, latencyMs: 50, errorDescription: failed ? "fixture" : nil)
        }
        return DependencyCheckEvaluator.evaluate(results: results, ignoreStripeDependencyWarning: daily)
    }

    private func sample(_ replacements: [CheckItemResult], age: TimeInterval = 0, changed: Bool = false,
                        verified: Bool = true, retest: String? = "192.0.2.10", omit: String? = nil,
                        egressAge: TimeInterval? = nil) -> StabilityReport {
        let checks = L10n.checkIDs.sorted().filter { $0 != omit }.map { id in
            replacements.first { $0.id == id } ?? CheckItemResult(id: id, category: .ipIdentity,
                title: L10n.text("probe.\(id).title"), status: .pass, value: "ok")
        }
        let snapshot = IPSnapshot(ipv4: ip, countryCode: "US", mainSiteIPv4Verified: verified,
                                  mainSiteRetestIPv4: retest, mainSiteRetestCountryCode: "US")
        let result = VerdictEvaluator.evaluate(checks: checks, snapshot: snapshot, matchesBaseline: true,
                                               ipChangedFromPrevious: changed)
        return StabilityReport(timestamp: Date().addingTimeInterval(-age),
            egressObservedAt: egressAge.map { Date().addingTimeInterval(-$0) }, trigger: .manualClick,
            snapshot: snapshot, checks: checks, overallVerdict: result.verdict, summary: result.summary,
            baselineIP: ip, previousIP: changed ? "203.0.113.91" : ip,
            ipChangedFromPrevious: changed, matchesBaseline: true, durationMs: 40)
    }

    private func item(_ id: String, _ status: CheckStatus) -> CheckItemResult {
        CheckItemResult(id: id, category: .claudeReachability, title: L10n.text("probe.\(id).title"),
                        status: status, value: "fixture")
    }

    private var timeout: CheckItemResult {
        StabilityProbeService().buildUDPSTUNCheck(stunResult: .failed([.timeout]), claudeIP: ip,
                                                 traceHost: "example.invalid", geoMap: [:])
    }

    private var profile: AppSettings {
        var settings = AppSettings(baselineIP: ip, allowedCountryCodes: ["US"], notifyOnIPChange: false,
                                   autoKillOnAnomalyEnabled: true)
        settings.checkAlerts = [depsID: .init(warn: .mute), udpID: .init(warn: .mute)]
        return settings
    }

    @Test("A payment mute cannot hide a concurrent 5/6 core failure")
    func independentCoreAlert() {
        let partial = dependencies(coreDown: true)
        let menu = StatusBarController.MenuAlerts(report: sample([timeout, partial]), rules: profile.checkAlerts)
        #expect(partial.value.contains("5/6") && partial.value.contains("0/2"))
        #expect(menu.verdict == .caution)
        #expect(menu.mutedCount == 1)
        #expect(menu.summaryLine != nil)
    }

    private var tailored: AppSettings {
        var settings = profile
        settings.expectPublicUDPBlocked = true
        settings.ignoreStripeDependencyWarning = true
        return settings
    }

    private var expectedAdvisories: [CheckItemResult] {
        [timeout, dependencies(daily: true), item("local.timezone_locale", .info), item("ip.cn_direct_ref", .info)]
    }

    private func review(_ report: StabilityReport, using settings: AppSettings? = nil,
                        failures: Set<String> = []) -> RecoveryReview {
        RecoveryReview.evaluate(report, settings: settings ?? tailored, failedChecks: failures)
    }

    @Test("The original split and core failure closes immediately, blocks relaunch, then releases without reopening")
    func restoredRiskLock() async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(401)])
            let vm = try await testViewModel(dir: dir, settings: nil, quick: MockQuickIPProbe(results: []),
                full: MockStabilityProbe(nextIPv4: ip), backend: backend, bootstrap: false)
            vm.settings = profile
            let revision = vm.passiveMonitor.revision
            let stamp = revision.current
            let failed = ["ip.split_consistency", "claude.core_latency"]
            let alarm = sample(failed.map { item($0, .fail) } + [timeout, dependencies()])
            _ = await vm.acceptReport(alarm, priorAction: nil, stamp: stamp)
            #expect(vm.isGuardTripped && vm.tripReasons.failedChecks == Set(failed))
            #expect(backend.attempts == [401])

            let previous = revision.tripSequence
            let muted = sample([timeout, dependencies()])
            _ = await vm.acceptReport(muted, priorAction: nil, stamp: stamp, tripAtStart: previous)
            #expect(vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            #expect(vm.lastRecoveryReview == .payment)
            let restart = desktopProcess(402)
            backend.processes = [restart]
            let stopped = await vm.handleLaunchedApplication(pid: restart.pid, bundleIdentifier: restart.bundleIdentifier,
                executablePath: restart.executablePath, bundlePath: restart.appBundlePath)
            #expect(stopped && backend.attempts == [401, 402])

            vm.setIgnoreStripeDependencyWarning(true)
            _ = await vm.acceptReport(sample(expectedAdvisories), priorAction: nil, stamp: stamp,
                                      tripAtStart: revision.tripSequence)
            #expect(vm.isGuardTripped && vm.lastRecoveryReview == .udp)
            let beforeOptIn = revision.tripSequence
            vm.setExpectPublicUDPBlocked(true)
            let current = sample(expectedAdvisories)
            _ = await vm.acceptReport(current, priorAction: nil, stamp: stamp, tripAtStart: beforeOptIn)
            #expect(vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            _ = await vm.acceptReport(current, priorAction: nil, stamp: stamp, tripAtStart: revision.tripSequence)
            #expect(!vm.isGuardTripped && vm.canSafelyLaunchProtectedApps)
            #expect(vm.latestReport?.overallVerdict == .caution && vm.lastRecoveryReview == .verifiedWithAdvisories)
            #expect(!vm.needsCLIGate && backend.attempts == [401, 402])
            vm.setExpectPublicUDPBlocked(false)
            #expect(!vm.canSafelyLaunchProtectedApps)
            await vm.shutdown()
        }
    }

    @Test("A timeout is never proof of blocking, and never clears a confirmed UDP leak")
    func narrowUDPException() throws {
        for language in L10n.Language.allCases {
            let table = L10n.table(for: language)
            let titles = Set(table.keys.filter { $0.hasPrefix("probe.") && $0.hasSuffix(".title") })
            #expect(titles == Set(RecoveryReview.requiredChecks.map { "probe.\($0).title" }))
        }
        #expect(timeout.status == .warn && timeout.evidence == .stunTimeoutWithReference)
        #expect(review(sample([timeout])) == .verifiedWithAdvisories)
        #expect(review(sample([timeout]), using: profile) == .udp)
        #expect(review(sample([timeout]), failures: [udpID]) == .unresolved(udpID))
        let probe = StabilityProbeService()
        let missing = probe.buildUDPSTUNCheck(stunResult: .failed([.timeout]), claudeIP: nil, geoMap: [:])
        let denied = probe.buildUDPSTUNCheck(stunResult: .failed([.sendDenied]), claudeIP: ip, geoMap: [:])
        let mixed = probe.buildUDPSTUNCheck(stunResult: .failed([.timeout, .sendDenied]), claudeIP: ip, geoMap: [:])
        let other = probe.buildUDPSTUNCheck(stunResult: .init(mappedIP: "203.0.113.82", mappedPort: 1234,
            serverUsed: nil, latencyMs: 1, failures: []), claudeIP: ip, geoMap: [:])
        #expect(other.evidence == .udpMismatch && other.status == .warn)
        let alerts = StatusBarController.MenuAlerts(report: sample([other]), rules: profile.checkAlerts)
        #expect(alerts.mutedCount == 0 && alerts.verdict == .caution)
        for unresolved in [missing, denied, mixed, other, item(udpID, .warn)] {
            #expect(review(sample([unresolved])) == .unresolved(udpID))
        }
        let restored = try JSONDecoder().decode(StabilityReport.self, from: JSONEncoder().encode(sample(expectedAdvisories)))
        #expect(review(restored) == .verifiedWithAdvisories)
    }

    @Test("Require current complete evidence, matching recheck, known region, authorized baseline and no other warnings")
    func rejectUnverified() {
        let checks = expectedAdvisories
        for report in [sample(checks, age: 61), sample(checks, age: -2), sample(checks, verified: false),
                       sample(checks, egressAge: 70), sample(checks, egressAge: -5),
                       sample(checks, retest: nil), sample(checks, retest: "203.0.113.91"),
                       sample(checks, omit: "ip.geo_asn"), sample(checks, changed: true),
                       sample(checks + [item("rep.security_flags", .warn)]),
                       sample(checks + [item("ip.split_consistency", .fail)]),
                       sample([dependencies(coreDown: true, daily: true), timeout])] {
            #expect(!review(report).allowsLaunch)
        }
        #expect(!review(sample([], verified: false), failures: ["claude.core_latency"]).allowsLaunch)
        #expect(!review(sample([], omit: "ip.split_consistency"), failures: ["ip.split_consistency"]).allowsLaunch)
        var settings = tailored
        settings.allowedCountryCodes = ["JP"]
        #expect(review(sample(checks), using: settings) == .unauthorized)
        settings.allowedCountryCodes = ["US"]
        settings.baselineIP = nil
        #expect(!review(sample(checks), using: settings).allowsLaunch)
        settings.baselineIP = "192.0.2.12"
        #expect(review(sample(checks), using: settings) == .unauthorized)
        #expect(review(sample([dependencies()])) == .payment)
        #expect(review(sample([dependencies(daily: true)]), using: profile) == .payment)
        #expect(review(sample([dependencies(daily: true)]), failures: [depsID]).allowsLaunch)
    }

    @Test("A measured return to an approved IP can recover, without suppressing the IP change")
    func approvedReturn() {
        let retest = StabilityProbeService.TraceProbeOutcome(index: 0, target: ProbeConstants.claudeTraceTargets[0],
            trace: CloudflareTrace.parse("ip=\(ip)\nloc=US"), statusCode: 200, latencyMs: 30, errorDescription: nil)
        let stable = StabilityProbeService().buildStabilityBaselineCheck(primaryIP: ip, secondProbe: retest, baselineIP: ip,
            additionalBaselineIPs: [], allowedCountryCodes: ["US"], countryCode: "US", previousIP: "203.0.113.91",
            matchesBaseline: true, matchesAllowedCountry: true, ipChangedFromPrevious: true)
        let report = sample([stable], changed: true)
        #expect(report.overallVerdict == .caution && stable.evidence == .changedBetweenChecks)
        #expect(review(report, using: profile) == .verifiedWithAdvisories)
        #expect(!review(sample([item("ip.stability_baseline", .warn)], changed: true)).allowsLaunch)
    }

    @Test("Neither an older check nor one started under different settings can release a newer lock")
    func supersededRecovery() async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(410)])
            let vm = try await testViewModel(dir: dir, settings: nil, quick: MockQuickIPProbe(results: []),
                full: MockStabilityProbe(nextIPv4: ip), backend: backend, bootstrap: false)
            vm.settings = tailored
            let revision = vm.passiveMonitor.revision
            let stamp = revision.current
            let old = revision.tripSequence
            vm.setRecoveryMode(.strict)
            _ = await vm.acceptReport(sample([item("dns.udp_stun_leak", .fail)]), priorAction: nil,
                                      stamp: stamp, tripAtStart: old)
            #expect(backend.attempts == [410] && vm.isGuardTripped)
            let firstTrip = revision.tripSequence
            vm.setRecoveryMode(.byCause)
            _ = await vm.acceptReport(sample([item("ip.split_consistency", .fail)]), priorAction: nil,
                                      stamp: stamp, tripAtStart: firstTrip)
            #expect(vm.tripReasons.failedChecks == [udpID, "ip.split_consistency"])
            _ = await vm.acceptReport(sample([]), priorAction: nil, stamp: stamp, tripAtStart: firstTrip)
            #expect(vm.isGuardTripped)
            _ = await vm.acceptReport(sample(expectedAdvisories), priorAction: nil, stamp: stamp,
                                      tripAtStart: revision.tripSequence)
            #expect(vm.isGuardTripped && vm.lastRecoveryReview == .unresolved(udpID))
            vm.pendingRiskDecisions = 1
            _ = await vm.acceptReport(sample([]), priorAction: nil, stamp: stamp, tripAtStart: revision.tripSequence)
            #expect(vm.isGuardTripped)
            vm.pendingRiskDecisions = 0
            revision.advance()
            _ = await vm.acceptReport(sample([]), priorAction: nil, stamp: stamp, tripAtStart: revision.tripSequence)
            #expect(vm.isGuardTripped)
            _ = await vm.acceptReport(sample([]), priorAction: nil, stamp: revision.current, tripAtStart: revision.tripSequence)
            #expect(!vm.isGuardTripped)
            await vm.shutdown()
        }
    }

    @Test("Strict and manual recovery prevent the baseline-only quick shortcut", arguments: [GuardRecoveryMode.strict, .manual])
    func strictOrManual(_ mode: GuardRecoveryMode) async throws {
        try await withTempDirectory { dir in
            let proc = desktopProcess(411)
            let backend = FakeProcesses([proc])
            let quick = MockQuickIPProbe(results: [.init(ipv4: ip, loc: "US", source: "mock")])
            let vm = try await testViewModel(dir: dir, settings: nil, quick: quick,
                full: MockStabilityProbe(nextIPv4: ip), backend: backend, bootstrap: false)
            vm.settings = tailored
            vm.setRecoveryMode(mode)
            vm.markGuardTripped(reason: "baseline", baselineOnly: true)
            let stamp = vm.passiveMonitor.revision.current
            #expect(vm.needsCLIGate)
            let stopped = await vm.handleLaunchedApplication(pid: proc.pid, bundleIdentifier: proc.bundleIdentifier,
                executablePath: proc.executablePath, bundlePath: proc.appBundlePath)
            #expect(stopped && backend.attempts == [411])
            #expect(await quick.claudeConfirmCallCount == 0)
            _ = await vm.acceptReport(sample(expectedAdvisories), priorAction: nil, stamp: stamp)
            #expect(vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            _ = await vm.acceptReport(sample([]), priorAction: nil, stamp: stamp)
            #expect(vm.isGuardTripped == (mode == .manual))
            if mode == .manual {
                vm.releaseGuardTripManually()
                #expect(!vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            }
            await vm.shutdown()
        }
    }

    @Test("No extra full probe on each guard tick or after recovery, even if the IP stays unchanged")
    func scheduledRecovery() async throws {
        try await withTempDirectory { dir in
            var settings = tailored
            settings.passiveCheckIntervalMinutes = 1
            actor ReviewProbe: StabilityProbing {
                let report: StabilityReport
                private(set) var calls = 0
                init(_ value: StabilityReport) { report = value }
                func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
                    calls += 1
                    return report
                }
            }
            let full = ReviewProbe(sample(expectedAdvisories))
            let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: ip, loc: "US", source: "mock"))
            let backend = FakeProcesses()
            let vm = try await testViewModel(dir: dir, settings: settings, quick: quick, full: full, backend: backend,
                                             recordedIP: ip, timerIntervalOverrideSeconds: 3600)
            let monitor = vm.passiveMonitor
            await monitor.waitForRequestedCheck()
            let initial = await full.calls
            _ = await vm.acceptReport(sample([item("ip.split_consistency", .fail)]),
                                      priorAction: nil, stamp: monitor.revision.current)
            for _ in 1...59 { await monitor.handleTimerTick() }
            #expect(await full.calls == initial)
            #expect(vm.isGuardTripped)
            await monitor.handleTimerTick()
            #expect(await full.calls == initial + 1)
            #expect(!vm.isGuardTripped)
            for _ in 1...60 { await monitor.handleTimerTick() }
            #expect(await full.calls == initial + 1)
            vm.setRecoveryMode(.manual)
            vm.markGuardTripped(reason: "manual", baselineOnly: false)
            for _ in 1...60 { await monitor.handleTimerTick() }
            #expect(await full.calls == initial + 1)
            #expect(vm.isGuardTripped && backend.attempts.isEmpty)
            await vm.shutdown()
        }
    }

    @Test("Old settings do not opt into special network conditions and invalid modes never relax protection")
    func migrateSettings() throws {
        let current = try JSONEncoder().encode(tailored)
        let decoder = JSONDecoder()
        #expect(try decoder.decode(AppSettings.self, from: current) == tailored)
        var object = try #require(try JSONSerialization.jsonObject(with: current) as? [String: Any])
        object["recoveryMode"] = nil
        object["expectPublicUDPBlocked"] = nil
        let migrated = try decoder.decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(migrated.recoveryMode == .byCause && !migrated.expectPublicUDPBlocked)
        #expect(migrated.ignoreStripeDependencyWarning && migrated.checkAlerts == profile.checkAlerts)
        object["recoveryMode"] = "unknown"
        object["expectPublicUDPBlocked"] = "true"
        let broken = try decoder.decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(broken.recoveryMode == .manual && !broken.expectPublicUDPBlocked)
        #expect(broken.autoKillOnAnomalyEnabled == profile.autoKillOnAnomalyEnabled)
    }

    @Test("Ignored warnings stay marked at the time of the check, without hiding a later core failure")
    func historyPreservesEvidence() async throws {
        try await withTempDirectory { dir in
            let store = HistoryStore(baseDirectory: dir)
            _ = try await store.saveSettings(profile)
            let muted = sample([timeout, dependencies()])
            let (_, first) = try await store.recordReport(muted)
            #expect(first.verdict == .caution && first.ignoredWarningCount == 2)
            let failedCore = sample([timeout, dependencies(coreDown: true)])
            let (_, second) = try await store.recordReport(failedCore)
            #expect(second.ignoredWarningCount == nil && second.verdict == .caution)
            #expect(second.note?.contains(L10n.text("dependency.coreAlert")) == true)
            var restored = profile
            restored.checkAlerts = [:]
            _ = try await store.saveSettings(restored)
            let (_, third) = try await store.recordReport(sample([timeout, dependencies()]))
            #expect(third.ignoredWarningCount == nil && third.verdict == .caution)
            let rows = await HistoryStore(baseDirectory: dir).getHistory()
            #expect(rows.first(where: { $0.id == first.id })?.ignoredWarningCount == 2)
            #expect(RecordTrigger.passiveIPChange.label(ipChanged: false) == L10n.text("trigger.background"))
            #expect(RecordTrigger.passiveIPChange.label(ipChanged: true) == L10n.text("trigger.ip"))
        }
    }

    @Test("Lock status identifies the outstanding condition rather than repeating a recovered risk")
    func lockPresentation() async throws {
        try await withTempDirectory { dir in
            let vm = try await testViewModel(dir: dir, settings: nil, quick: MockQuickIPProbe(results: []),
                full: MockStabilityProbe(nextIPv4: ip), backend: FakeProcesses(), bootstrap: false)
            vm.settings = profile
            let bar = StatusBarController(viewModel: vm, onOpenMainWindow: {}, onQuitApp: {})
            let stamp = vm.passiveMonitor.revision.current
            _ = await vm.acceptReport(sample([timeout, dependencies()]), priorAction: nil, stamp: stamp)
            #expect(!vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            #expect(vm.safeLaunchHint == L10n.text("recovery.both"))
            _ = await vm.acceptReport(sample([item("claude.core_latency", .fail)]), priorAction: nil, stamp: stamp)
            _ = await vm.acceptReport(sample([timeout, dependencies()]), priorAction: nil, stamp: stamp)
            #expect(vm.priorChecksCleared && vm.recoveryHint == L10n.text("recovery.both"))
            let label = bar.buildAccessibilitySummary(bar.menuAlerts)
            #expect(label.contains(L10n.text("recovery.both")))
            #expect(bar.currentButtonVisualState() == .guardTripped)
            _ = await vm.acceptReport(sample([timeout, dependencies(coreDown: true)]), priorAction: nil, stamp: stamp)
            #expect(vm.recoveryHint.contains(L10n.text("dependency.coreAlert")))
            #expect(bar.menuAlerts.verdict == .caution)
            vm.setRecoveryMode(.manual)
            #expect(vm.recoveryHint == L10n.text("recovery.manualLock"))
            await vm.shutdown()
        }
    }
}
