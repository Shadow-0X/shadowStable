import Foundation
import Testing
@testable import ShadowStable

@Suite("Protection presentation")
@MainActor
struct ProtectionPresentationTests {
    private struct OfflineProbe: QuickIPProbing, StabilityProbing {
        func fetchQuickIP() async -> QuickIPResult? { fatalError("Unexpected network check") }
        func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
            fatalError("Unexpected network check")
        }
    }

    @Test("An expired launch shortcut and an ignored advisory do not imply an active gate")
    func shortcutExpiry() async throws {
        try await withTempDirectory { dir in
            let probe = OfflineProbe()
            let model = AppViewModel(quickProbe: probe, stabilityProbe: probe,
                                     historyStore: HistoryStore(baseDirectory: dir), enableLaunchGateObserver: false)
            let menu = StatusBarController(viewModel: model, onOpenMainWindow: {}, onQuitApp: {})
            @MainActor func label() -> String { menu.buildAccessibilitySummary(menu.menuAlerts) }
            let path = dir.appendingPathComponent("Example.app")
            try Data().write(to: path)
            let ip = "192.0.2.10"
            model.settings = AppSettings(baselineIP: ip, passiveMonitoringEnabled: true, autoKillOnAnomalyEnabled: true)
            model.settings.guardTargetApps = [GuardTargetApp(displayName: "Example", appBundlePath: path.path)]
            model.settings.blockRelaunchWhileTripped = true
            model.settings.killOnBlockedVerdict = true
            model.settings.expectPublicUDPBlocked = true
            model.settings.ignoreStripeDependencyWarning = true
            model.settings.checkAlerts = ["dns.udp_stun_leak": .init(warn: .mute)]
            model.passiveStatus = PassiveMonitorStatus(
                isRunning: true, intervalMinutes: 5, lastQuickCheckAt: nil, lastQuickIP: nil,
                lastQuickSource: nil, lastQuickColo: nil, lastEscalationAt: nil, networkSatisfied: true
            )
            let checks = CheckItemResult.builtInIDs.map { id in
                let udp = id == "dns.udp_stun_leak", payment = id == "claude.dependencies"
                return CheckItemResult(id: id, category: .ipIdentity, title: id,
                    status: udp ? .warn : (payment ? .info : .pass), value: "fixture",
                    evidence: udp ? .stunTimeoutWithReference : (payment ? .paymentOnly : nil))
            }
            let time = Date().addingTimeInterval(-65)
            let report = StabilityReport(timestamp: time, trigger: .manualClick,
                snapshot: IPSnapshot(ipv4: ip, countryCode: "US", mainSiteIPv4Verified: true,
                                     mainSiteRetestIPv4: ip, mainSiteRetestCountryCode: "US"),
                checks: checks, overallVerdict: .caution, summary: "", baselineIP: ip,
                ipChangedFromPrevious: false, matchesBaseline: true, durationMs: 1)
            model.latestReport = report
            model.lastRecoveryReview = RecoveryReview.evaluate(report, settings: model.settings, failedChecks: [], now: time)
            model.verifiedRevision = model.passiveMonitor.revision.current
            model.verifiedReportID = report.id
            #expect(model.lastRecoveryReview == .verifiedWithAdvisories)
            #expect(model.currentIPv4 == ip && !model.canSafelyLaunchProtectedApps)
            #expect(model.showsUnlockedGate && model.lastReportTitle == L10n.text("ui.pastWarn"))
            #expect(label().contains(L10n.text("ui.gateClear")))
            #expect(label().contains(L10n.text("ui.menu.launchExpired")))
            #expect(label().contains(L10n.text("menu.checkHint")))
            #expect(label().contains(L10n.text("ui.menu.mutedCount", 1)))
            #expect(!label().contains(L10n.text("ui.menu.unavailable")))

            model.passiveMonitor.revision.advance()
            #expect(label().contains(L10n.text("ui.menu.launchReview")))
            #expect(!label().contains(L10n.text("ui.menu.launchExpired")))
            model.markGuardTripped(reason: "fixture", baselineOnly: false)
            #expect(model.gateLocked && !model.showsUnlockedGate)
            #expect(label().contains(L10n.text("recovery.recheck")))
            #expect(!label().contains(L10n.text("ui.gateClear")))
            model.settings.recoveryMode = .manual
            #expect(label().contains(L10n.text("recovery.manualLock")))
            await model.shutdown()
        }
    }

    @Test("A failed Claude connection leaves the exit unverified, distinct from a restricted region")
    func failedConnection() {
        func summary(_ reason: CheckItemResult.FailureReason) -> String? {
            let item = CheckItemResult(id: "ip.claude_exit", category: .ipIdentity, title: "Claude",
                                       status: .fail, value: "", failureReason: reason)
            let report = StabilityReport(trigger: .launchGate, snapshot: IPSnapshot(ipv4: "192.0.2.10"),
                checks: [item], overallVerdict: .blocked, summary: "", ipChangedFromPrevious: false,
                matchesBaseline: true, durationMs: 1)
            return StatusBarController.MenuAlerts(report: report, rules: [:]).summaryLine?.text
        }
        let unverified = L10n.text("ui.menu.exitUnverified")
        #expect(summary(.unreachable)?.contains(unverified) == true)
        #expect(summary(.restrictedRegion)?.contains(unverified) == false)
    }

    @Test("Relaunch coverage reflects enabled targets, live monitoring and the actual trip reasons")
    func relaunchCoverage() {
        let probe = OfflineProbe()
        let model = AppViewModel(quickProbe: probe, stabilityProbe: probe, enableLaunchGateObserver: false)
        let app = GuardTargetApp(displayName: "Example", bundleIdentifier: "test.example")
        let cli = GuardTargetApp(displayName: "Tool", processName: "example-tool")
        model.settings.autoKillOnAnomalyEnabled = true
        model.settings.blockRelaunchWhileTripped = true
        model.settings.killOnBlockedVerdict = true
        model.settings.killOnNetworkUnreachable = true
        model.settings.killOnBaselineMismatch = true
        model.settings.allowedCountryCodes = ["JP"]
        model.settings.guardTargetApps = [cli]
        model.settings.passiveMonitoringEnabled = true
        model.tripReasons.risk = "risk"

        func expectPresentation(_ title: String, _ hint: String, locked: Bool) {
            #expect(model.showsGuardLock)
            #expect(model.gateLocked == locked)
            #expect(model.protectionTitle == L10n.text(title))
            #expect(model.guardTripHint == L10n.text(hint))
        }

        // Enabling the setting alone does not mean the monitor is running.
        expectPresentation("ui.noCLIGate", "ui.noCLIGateHint", locked: false)
        model.passiveStatus = PassiveMonitorStatus(
            isRunning: true, intervalMinutes: 1, lastQuickCheckAt: nil, lastQuickIP: nil,
            lastQuickSource: nil, lastQuickColo: nil, lastEscalationAt: nil, networkSatisfied: true
        )
        expectPresentation("ui.lockCLI", "ui.lockCLIHint", locked: true)
        model.settings.passiveMonitoringEnabled = false
        expectPresentation("ui.noCLIGate", "ui.noCLIGateHint", locked: false)
        model.settings.guardTargetApps = [app, cli]
        expectPresentation("ui.lockAppsOnly", "ui.lockAppsOnlyHint", locked: true)
        model.settings.passiveMonitoringEnabled = true
        expectPresentation("ui.lockBoth", "ui.lockBothHint", locked: true)
        model.tripReasons = .init(baseline: "mismatch")
        expectPresentation("ui.lockAppsOnly", "ui.lockAppsOnlyHint", locked: true)
        model.settings.guardTargetApps[0].isEnabled = false
        expectPresentation("ui.noCLIGate", "ui.noCLIGateHint", locked: false)
        model.tripReasons.disconnect = "offline"
        expectPresentation("ui.lockCLI", "ui.lockCLIHint", locked: true)
        model.settings.guardTargetApps = [app]
        expectPresentation("ui.locked", "ui.lockHint", locked: true)
        model.settings.blockRelaunchWhileTripped = false
        expectPresentation("ui.tripped", "ui.tripHint", locked: false)
        #expect(model.tripReasons.baseline == "mismatch")
        #expect(model.tripReasons.disconnect == "offline")
    }
}
