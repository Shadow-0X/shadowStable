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
