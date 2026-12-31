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
                        egressAge: TimeInterval? = nil, trigger: RecordTrigger = .manualClick) -> StabilityReport {
        let checks = L10n.checkIDs.sorted().filter { $0 != omit }.map { id in
            replacements.first { $0.id == id } ?? CheckItemResult(id: id, category: .ipIdentity,
                title: L10n.text("probe.\(id).title"), status: .pass, value: "ok")
        }
        let snapshot = IPSnapshot(ipv4: ip, countryCode: "US", mainSiteIPv4Verified: verified,
                                  mainSiteRetestIPv4: retest, mainSiteRetestCountryCode: "US")
        let result = VerdictEvaluator.evaluate(checks: checks, snapshot: snapshot, matchesBaseline: true,
                                               ipChangedFromPrevious: changed)
        return StabilityReport(timestamp: Date().addingTimeInterval(-age),
            egressObservedAt: egressAge.map { Date().addingTimeInterval(-$0) }, trigger: trigger,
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

    private actor OutageProbe: StabilityProbing {
        let gate = ProbeGate()
        private let reports: [StabilityReport]
        private let holdAt: Int?
        private(set) var calls: [RecordTrigger] = []

        init(_ reports: [StabilityReport], holdAt: Int? = nil) {
            self.reports = reports
            self.holdAt = holdAt
        }

        func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
            let index = calls.count
            calls.append(trigger)
            if index + 1 == holdAt { await gate.wait() }
            return reports[min(index, reports.count - 1)]
        }
    }

    private func outage(_ trigger: RecordTrigger, extra: [CheckItemResult] = []) -> StabilityReport {
        let service = StabilityProbeService()
        let traces = ProbeConstants.claudeTraceTargets.enumerated().map { index, target in
            StabilityProbeService.TraceProbeOutcome(index: index, target: target, trace: nil,
                statusCode: nil, latencyMs: nil, errorDescription: "fixture")
        }
        return sample([
            service.buildClaudeExitCheck(mainProbe: traces.first, isRestrictedRegion: false),
            service.buildSplitConsistencyCheck(traceResults: traces, ipInfoData: nil, primaryIP: ip),
            service.buildClaudeCoreLatencyCheck(traceResults: traces),
            dependencies(coreDown: true, daily: true)
        ] + extra, verified: false, retest: nil, trigger: trigger)
    }

    private func monitoring(_ dir: URL, _ probe: OutageProbe, _ backend: FakeProcesses,
                            settings: AppSettings? = nil) async throws -> AppViewModel {
        let quick = MockQuickIPProbe(results: [], fallback: .init(ipv4: ip, loc: "US", source: "fixture"))
        let vm = try await testViewModel(dir: dir, settings: settings ?? tailored, quick: quick,
            full: probe, backend: backend, timerIntervalOverrideSeconds: 3600)
        await vm.passiveMonitor.waitForRequestedCheck()
        await vm.guardStatusScanTask?.value
        return vm
    }

    @Test("A launch-triggered outage observes exits and rechecks even after all targets have stopped")
    func launchRecoveryAfterOutage() async throws {
        try await withTempDirectory { dir in
            let initial = sample([], trigger: .passiveNetworkChange)
            let failure = outage(.launchGate)
            #expect(failure.overallVerdict == .blocked && failure.matchesBaseline == true)
            #expect(failure.summary == L10n.text("ui.menu.exitUnverified"))
            #expect(GuardPolicyEvaluator.triggerReason(for: failure, settings: tailored) == L10n.text("reason.coreUnavailable"))
            let restored = sample(expectedAdvisories, trigger: .passiveIPChange)
            let probe = OutageProbe([initial, failure, restored])
            let backend = FakeProcesses()
            let vm = try await monitoring(dir, probe, backend)
            let monitor = vm.passiveMonitor
            let app = desktopProcess(7132)
            backend.processes = [app]
            _ = await vm.handleLaunchedApplication(pid: app.pid, bundleIdentifier: app.bundleIdentifier,
                executablePath: app.executablePath, bundlePath: app.appBundlePath)
            await monitor.waitForRequestedCheck()
            await vm.guardObservationTask?.value
            await vm.receiptSaveTask?.value
            let receipt = try #require(vm.guardReceipts.first)
            #expect(receipt.reason == .risk && receipt.trigger == .launchGate)
            #expect(receipt.sent == 1 && receipt.confirmed == 1 && receipt.exitMS != nil)
            #expect(vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            let start = ContinuousClock.now
            await monitor.handleTimerTick(now: start + .seconds(10))
            #expect(await probe.calls == [.passiveNetworkChange, .launchGate])
            for _ in 0..<5 { await monitor.handleTimerTick(now: start + .seconds(16)) }
            #expect(!vm.isGuardTripped && vm.canSafelyLaunchProtectedApps)
            #expect(vm.latestReport?.id == restored.id && vm.lastRecoveryReview == .verifiedWithAdvisories)
            for _ in 0..<6 { await monitor.handleTimerTick(now: start + .seconds(61)) }
            #expect(await probe.calls == [.passiveNetworkChange, .launchGate, .passiveIPChange])
            #expect(backend.attempts == [app.pid])
            await vm.shutdown()
        }
    }

    @Test("A scheduled check coinciding with the second outage retry does not create an extra check")
    func ordinaryAndRetryCoalesce() async throws {
        try await withTempDirectory { dir in
            var settings = tailored
            settings.passiveCheckIntervalMinutes = 1
            let probe = OutageProbe([outage(.passiveNetworkChange), outage(.passiveIPChange), outage(.passiveIPChange)])
            let vm = try await monitoring(dir, probe, FakeProcesses(), settings: settings)
            let start = ContinuousClock.now
            for second in 1...70 {
                await vm.passiveMonitor.handleTimerTick(now: start + .seconds(second))
            }
            #expect(await probe.calls == [.passiveNetworkChange, .passiveIPChange, .passiveIPChange])
            #expect(vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            await vm.shutdown()
        }
    }

    @Test("A shortcut expires without a network request, a fresh lock or loss of the longer-lived IP reading")
    func expiryOnlyAffectsShortcut() async throws {
        try await withTempDirectory { dir in
            let probe = OutageProbe([sample([], trigger: .passiveNetworkChange)])
            let vm = try await monitoring(dir, probe, FakeProcesses())
            await vm.refreshPassiveStatus()
            let report = sample(expectedAdvisories, egressAge: 59.5)
            _ = await vm.acceptReport(report, priorAction: nil, stamp: vm.passiveMonitor.revision.current)
            #expect(vm.canSafelyLaunchProtectedApps)
            #expect(await eventually { vm.launchReviewExpired })
            #expect(vm.currentIPv4 == ip && !vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            #expect(vm.unavailableLaunchTitle == L10n.text("ui.menu.launchExpired"))
            #expect(await probe.calls == [.passiveNetworkChange])
            await vm.shutdown()
        }
    }

    @Test("An outage has just two early slots. No shortcut for a real leak, manual mode or missing proof",
          arguments: ["persistent", "leak", "manual", "oneReading", "newLeak", "sleep"])
    func boundedOutageChecks(_ mode: String) async throws {
        try await withTempDirectory { dir in
            var settings = tailored
            if mode == "manual" { settings.recoveryMode = .manual }
            let leak = item(udpID, .fail)
            let locked = outage(.passiveNetworkChange, extra: mode == "leak" ? [leak] : [])
            let next: StabilityReport
            switch mode {
            case "oneReading": next = sample([], retest: nil, trigger: .passiveIPChange)
            case "newLeak": next = sample([leak], trigger: .passiveIPChange)
            default: next = outage(.passiveIPChange)
            }
            let probe = OutageProbe([locked, next, outage(.passiveIPChange)])
            let backend = FakeProcesses([desktopProcess(7133)])
            let vm = try await monitoring(dir, probe, backend, settings: settings)
            let start = ContinuousClock.now
            let times = mode == "sleep" ? [100, 101, 150] : [16, 22, 61, 78, 145]
            for offset in times {
                for _ in 0..<5 { await vm.passiveMonitor.handleTimerTick(now: start + .seconds(offset)) }
                #expect(vm.isGuardTripped && !vm.canSafelyLaunchProtectedApps)
            }
            let count = mode == "newLeak" ? 2 : (["persistent", "oneReading"].contains(mode) ? 3 : 1)
            #expect(await probe.calls.count == count)
            #expect(backend.attempts == [7133])
            await vm.shutdown()
        }
    }

    @Test("An explicit recheck waits for an older launch or timer decision and then samples the cleared route",
          arguments: [false, true])
    func recheckDuringBlockedDecision(_ timer: Bool) async throws {
        try await withTempDirectory { dir in
            let first = timer ? outage(.passiveNetworkChange) : sample([], trigger: .passiveNetworkChange)
            let older = outage(timer ? .passiveIPChange : .launchGate)
            let restored = sample(expectedAdvisories)
            let probe = OutageProbe([first, older, restored], holdAt: 2)
            let backend = FakeProcesses()
            let vm = try await monitoring(dir, probe, backend)
            let monitor = vm.passiveMonitor
            let inFlight = Task {
                if timer {
                    await monitor.handleTimerTick(now: ContinuousClock.now + .seconds(16))
                } else {
                    await monitor.requestCheck(trigger: .launchGate)
                    await monitor.waitForRequestedCheck()
                }
            }
            #expect(await eventually { await probe.gate.count == 1 })
            vm.triggerActiveCheck(.manualClick)
            try? await Task.sleep(for: .milliseconds(25))
            #expect(vm.isChecking)
            #expect(await probe.calls.count == 2)
            await probe.gate.open()
            await inFlight.value
            await vm.activeCheckTask?.value
            #expect(await probe.calls.last == .manualClick)
            #expect(!vm.isGuardTripped && vm.latestReport?.id == restored.id)
            #expect(await vm.historyStore.getLatestReport()?.id == restored.id)
            let ids = vm.historyEntries.prefix(2).map(\.id)
            #expect(ids == [restored.id, older.id])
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

private actor ReviewProbe: StabilityProbing, WarningRechecking {
    let responses: [CheckItemResult]
    let held: ProbeGate?
    let initialWarning: CheckItemResult?
    private(set) var requests: [String] = []
    private(set) var deadlines: [ContinuousClock.Instant] = []
    private(set) var fullCalls = 0

    init(_ responses: [CheckItemResult], held: ProbeGate? = nil, initialWarning: CheckItemResult? = nil) {
        self.responses = responses
        self.held = held
        self.initialWarning = initialWarning
    }

    func note(_ deadline: ContinuousClock.Instant) { deadlines.append(deadline) }

    func recheckWarning(_ item: CheckItemResult, ipv4: String, ignoreStripe: Bool) async -> CheckItemResult? {
        requests.append(item.id)
        await held?.wait()
        return responses.first { $0.id == item.id }
    }

    func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
        fullCalls += 1
        if let initialWarning, fullCalls == 1 {
            return StabilityReport(trigger: trigger, snapshot: IPSnapshot(ipv4: "192.0.2.10", countryCode: "US"),
                checks: [initialWarning], overallVerdict: .caution, summary: "fixture", baselineIP: baselineIP,
                ipChangedFromPrevious: false, matchesBaseline: true, durationMs: 1)
        }
        return makeReport(ipv4: "192.0.2.10", trigger: trigger)
    }
}

extension RecoveryPolicyTests {
    private func reviewing(_ dir: URL, probe: ReviewProbe, backend: FakeProcesses = FakeProcesses()) async throws -> AppViewModel {
        let vm = try await testViewModel(dir: dir, settings: tailored, quick: MockQuickIPProbe(results: []),
            full: probe, backend: backend, timerIntervalOverrideSeconds: 3600, bootstrap: false)
        vm.settings = tailored
        await vm.passiveMonitor.start()
        await vm.refreshPassiveStatus()
        vm.waitForReview = { await probe.note($0) }
        return vm
    }

    private var incomplete: CheckItemResult {
        RiskConsensusEvaluator.evaluateSecurityFlags(consensus: RiskConsensusResult())
    }

    private func flag(_ outcome: SecurityFlagResult, _ status: CheckStatus) -> CheckItemResult {
        CheckItemResult(id: "rep.security_flags", category: .reputation, title: "Flags", status: status,
                        value: "fixture", securityFlags: outcome)
    }

    @Test("Two deadlines recover the menu independently of launch authority and preserve the full report, note and export")
    func reviewAndHistory() async throws {
        try await withTempDirectory { dir in
            let probe = ReviewProbe([dependencies(daily: true), flag(.clear, .pass)])
            let vm = try await reviewing(dir, probe: probe)
            let bar = StatusBarController(viewModel: vm, onOpenMainWindow: {}, onQuitApp: {})
            let report = sample([timeout, dependencies(coreDown: true), incomplete])
            let first = try await vm.historyStore.recordReport(report, note: "user note")
            let start = ContinuousClock.now
            _ = await vm.acceptReport(first.report, priorAction: nil, stamp: vm.passiveMonitor.revision.current)
            let end = ContinuousClock.now
            #expect(bar.currentButtonVisualState() == .verdict(.caution))
            #expect(bar.menuAlerts.summaryLine?.text.contains("api.segment.io") == true)
            await vm.warningReviewTask?.value
            let deadlines = await probe.deadlines
            #expect(deadlines.count == 2)
            if let a = deadlines.first, let b = deadlines.last {
                #expect(a >= start + .seconds(15) && a <= end + .seconds(15))
                #expect(b - a == .seconds(15))
            }
            #expect(await probe.requests == [depsID, "rep.security_flags"])
            #expect(await probe.fullCalls == 0)
            #expect(vm.warningReviewTask == nil)
            #expect(bar.currentButtonVisualState() == .verdict(.ready))
            #expect(vm.latestReport == first.report && vm.displayReport?.timestamp == first.report.timestamp)
            #expect(vm.warningNotes.count == 2 && !vm.canSafelyLaunchProtectedApps)
            #expect(vm.safeLaunchHint == L10n.text("review.launchHint"))
            #expect(vm.lastRecoveryReview.allowsLaunch == false)
            #expect(vm.historyEntries.count == 1)
            let store = HistoryStore(baseDirectory: dir)
            let row = try #require(await store.getHistory().first)
            #expect(row.note == "user note" && row.verdict == .caution && row.securityFlags == .incomplete)
            #expect(row.matches(searchQuery: "api.segment.io") && row.failedCoreHosts == ["api.segment.io"])
            #expect(row.warningReviews?.map(\.check) == [.core, .flags])
            #expect(row.warningReviews?.last?.flags == .clear)
            #expect(await store.getLatestReport()?.checks == report.checks)
            let csv = await store.exportCSVString()
            #expect(csv.contains(",user note,api.segment.io,"))
            #expect(csv.contains(L10n.text("review.coreOK")) && csv.contains(SecurityFlagResult.clear.summary))
            let exported = try await store.exportJSON()
            let rows = try #require(JSONSerialization.jsonObject(with: exported) as? [[String: Any]])
            let reviews = try #require(rows.first?["warningReviews"] as? [[String: Any]])
            #expect(rows.first?["failedCoreHosts"] as? [String] == ["api.segment.io"])
            #expect(reviews.compactMap { $0["check"] as? String } == [depsID, "rep.security_flags"])
            #expect(await store.guardReceipts().isEmpty)
            await vm.shutdown()
        }
    }

    @Test("An unresolved item, independent warning or payment requirement stays visible without retries",
          arguments: ["core", "flags", "other", "payment"])
    func unresolvedReview(_ scenario: String) async throws {
        try await withTempDirectory { dir in
            let probe = ReviewProbe([dependencies(coreDown: scenario == "core", daily: scenario != "payment"),
                                     scenario == "flags" ? incomplete : flag(.clear, .pass)])
            let vm = try await reviewing(dir, probe: probe)
            if scenario == "payment" {
                vm.settings.ignoreStripeDependencyWarning = false
                vm.settings.checkAlerts[depsID] = nil
            }
            let bar = StatusBarController(viewModel: vm, onOpenMainWindow: {}, onQuitApp: {})
            var rows = [timeout, incomplete, dependencies(coreDown: true)]
            if scenario == "other" { rows.append(item("dns.ipv6_leak", .warn)) }
            let report = sample(rows)
            _ = try await vm.historyStore.recordReport(report)
            _ = await vm.acceptReport(report, priorAction: nil, stamp: vm.passiveMonitor.revision.current)
            await vm.warningReviewTask?.value
            #expect(await probe.requests.count == 2)
            #expect(bar.currentButtonVisualState() == .verdict(.caution))
            #expect(vm.warningReviewTask == nil && !vm.isGuardTripped)
            #expect(vm.warningNotes.first?.failedCoreHosts == (scenario == "core" ? ["api.segment.io"] : nil))
            if scenario == "payment" { #expect(bar.menuAlerts.summaryLine?.text.contains("Stripe") == true) }
            await vm.shutdown()
        }
    }

    @Test("A new high risk found by rechecking is enforced immediately under the existing rule only",
          arguments: [true, false])
    func reviewedRisk(_ enabled: Bool) async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(501)])
            let probe = ReviewProbe([flag(.matched([.tor]), .fail)])
            let vm = try await reviewing(dir, probe: probe, backend: backend)
            vm.settings.killOnBlockedVerdict = enabled
            let report = sample([incomplete])
            _ = try await vm.historyStore.recordReport(report)
            _ = await vm.acceptReport(report, priorAction: nil, stamp: vm.passiveMonitor.revision.current)
            await vm.warningReviewTask?.value
            #expect(vm.displayReport?.overallVerdict == .blocked)
            #expect(vm.isGuardTripped == enabled)
            #expect(backend.attempts == (enabled ? [501] : []))
            #expect(vm.tripReasons.failedChecks == (enabled ? ["rep.security_flags"] : []))
            #expect(vm.latestReport?.overallVerdict == .caution && !vm.canSafelyLaunchProtectedApps)
            await vm.shutdown()
            let entries = await vm.historyStore.getHistory()
            #expect(entries.first { $0.id == report.id }?.warningReviews?.last?.flags == .matched([.tor]))
            #expect(await vm.historyStore.guardReceipts().count == (enabled ? 1 : 0))
        }
    }
}

extension RecoveryPolicyTests {
    @Test("Late replies cannot clear a lock, change a replacement report or act on an obsolete route",
          arguments: ["route", "pause", "stop", "shutdown", "trip", "newReport", "clear", "mute", "policy"])
    func retireReview(_ transition: String) async throws {
        try await withTempDirectory { dir in
            let gate = ProbeGate()
            let backend = FakeProcesses([desktopProcess(751)])
            let result = transition == "trip" ? flag(.clear, .pass) : flag(.matched([.abuser]), .fail)
            let probe = ReviewProbe([result], held: gate)
            let vm = try await reviewing(dir, probe: probe, backend: backend)
            let report = sample([incomplete])
            _ = try await vm.historyStore.recordReport(report)
            let stamp = vm.passiveMonitor.revision.current
            _ = await vm.acceptReport(report, priorAction: nil, stamp: stamp)
            let task = vm.warningReviewTask
            #expect(await eventually { await gate.count == 1 })
            switch transition {
            case "route": await vm.passiveMonitor.handlePathUpdate(satisfied: false)
            case "pause": vm.pauseGuard(minutes: 15)
            case "stop": vm.setPassiveMonitoringEnabled(false)
            case "shutdown": vm.beginShutdown()
            case "trip": vm.markGuardTripped(reason: "fixture", baselineOnly: false)
            case "newReport": _ = await vm.acceptReport(sample([]), priorAction: nil, stamp: stamp)
            case "clear": await vm.clearAllHistory()
            case "mute": vm.settings.checkAlerts[WarningCheck.flags.rawValue] = .init(warn: .mute)
            case "policy": vm.setIgnoreStripeDependencyWarning(false)
            default: Issue.record("Missing transition")
            }
            await gate.open()
            await task?.value
            #expect(vm.isGuardTripped == (transition == "trip"))
            #expect(vm.warningNotes.isEmpty && vm.reviewedReport == nil)
            #expect(backend.attempts.isEmpty)
            if transition == "newReport" { #expect(vm.latestReport?.overallVerdict == .ready) }
            let history = await vm.historyStore.getHistory()
            #expect(history.allSatisfy { $0.warningReviews == nil })
            if transition == "clear" { #expect(history.isEmpty) }
            await vm.shutdown()
        }
    }

    @Test("A window reusing a recent passive report keeps its review, and a live exit change bypasses a held review",
          arguments: [false, true])
    func passiveReview(_ change: Bool) async throws {
        try await withTempDirectory { dir in
            let hold = ProbeGate()
            let backend = FakeProcesses([desktopProcess(887)])
            let probe = ReviewProbe([flag(.clear, .pass)], held: hold, initialWarning: incomplete)
            let quick = MockQuickIPProbe(results: [.init(ipv4: ip, loc: "US", source: "fixture"),
                                                   .init(ipv4: "192.0.2.11", loc: "US", source: "fixture")])
            let vm = try await testViewModel(dir: dir, settings: tailored, quick: quick, full: probe, backend: backend,
                                             timerIntervalOverrideSeconds: 3600, bootstrap: false)
            let deadline = ProbeGate()
            vm.waitForReview = { _ in await deadline.wait() }
            await vm.bootstrap()
            await vm.passiveMonitor.waitForRequestedCheck()
            let task = vm.warningReviewTask
            #expect(task != nil)
            vm.triggerActiveCheck(.appOpen)
            await vm.activeCheckTask?.value
            #expect(await probe.fullCalls == 1)
            await deadline.open()
            #expect(await eventually { await hold.count == 1 })
            if change {
                await vm.passiveMonitor.handleTimerTick()
                #expect(backend.attempts == [887])
                #expect(vm.isGuardTripped)
            }
            await hold.open()
            await task?.value
            #expect(vm.warningNotes.count == (change ? 0 : 1))
            #expect(await quick.callCount == (change ? 2 : 1))
            await vm.shutdown()
        }
    }

    @Test("A new full check cannot cancel an authorized risk decision already in progress")
    func retryDecisionInProgress() async throws {
        try await withTempDirectory { dir in
            let backend = FakeProcesses([desktopProcess(888)])
            let resume = DispatchSemaphore(value: 0)
            backend.holdNextScan(until: resume)
            let probe = ReviewProbe([flag(.matched([.tor]), .fail)])
            let vm = try await reviewing(dir, probe: probe, backend: backend)
            vm.hasBootstrapped = true
            let report = sample([incomplete])
            _ = try await vm.historyStore.recordReport(report)
            _ = await vm.acceptReport(report, priorAction: nil, stamp: vm.passiveMonitor.revision.current)
            let task = vm.warningReviewTask
            #expect(await eventually { backend.enumerations > 0 && vm.pendingRiskDecisions > 0 })
            vm.triggerActiveCheck(.manualClick)
            await vm.activeCheckTask?.value
            resume.signal()
            await task?.value
            #expect(backend.attempts == [888] && vm.isGuardTripped)
            #expect(vm.latestReport?.id != report.id && vm.reviewedReport == nil)
            await vm.shutdown()
        }
    }

    @Test("Payment-only issues, changed egress and muted items never enqueue targeted probes")
    func noReviewForUnrelatedReports() async throws {
        try await withTempDirectory { dir in
            let probe = ReviewProbe([])
            let vm = try await reviewing(dir, probe: probe)
            let stamp = vm.passiveMonitor.revision.current
            let hit = flag(.matched([.vpn]), .warn)
            for report in [sample([]), sample([timeout]), sample([hit]), sample([dependencies()]),
                           sample([incomplete], changed: true), sample([incomplete], retest: "192.0.2.11"),
                           sample([item("claude.dependencies", .warn)])] {
                _ = await vm.acceptReport(report, priorAction: nil, stamp: stamp)
                #expect(vm.warningReviewTask == nil)
            }
            vm.settings.checkAlerts[WarningCheck.flags.rawValue] = .init(warn: .mute)
            _ = await vm.acceptReport(sample([incomplete]), priorAction: nil, stamp: stamp)
            #expect(vm.warningReviewTask == nil)
            vm.settings.passiveMonitoringEnabled = false
            _ = await vm.acceptReport(sample([dependencies(coreDown: true)]), priorAction: nil, stamp: stamp)
            #expect(vm.warningReviewTask == nil)
            #expect(await probe.requests.isEmpty)
            await vm.shutdown()
        }
    }

    @Test("Test scratch data is removed on return or error while a sibling directory stays intact",
          arguments: [false, true])
    func cleansScratch(_ fail: Bool) async throws {
        struct FixtureError: Error {}
        try await withTempDirectory { sibling in
            let marker = sibling.appending(path: "saved")
            try Data("keep".utf8).write(to: marker)
            var created: URL?
            do {
                try await withTempDirectory { dir in
                    created = dir
                    let store = HistoryStore(baseDirectory: dir)
                    try await store.saveSettings(.default)
                    try await store.recordReport(sample([incomplete]))
                    try FileManager.default.createDirectory(at: dir.appending(path: "nested/fixture"),
                                                            withIntermediateDirectories: true)
                    try FileManager.default.createSymbolicLink(at: dir.appending(path: "other"), withDestinationURL: sibling)
                    if fail { throw FixtureError() }
                }
            } catch is FixtureError { #expect(fail) }
            let original = try #require(created)
            #expect(!FileManager.default.fileExists(atPath: original.path))
            #expect(try Data(contentsOf: marker) == Data("keep".utf8))
        }
    }
}
