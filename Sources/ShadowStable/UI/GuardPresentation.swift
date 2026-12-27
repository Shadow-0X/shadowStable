import Foundation

/// Continuous monitoring and the ability to act on an individual check are separate.
enum GuardPresentation: Equatable {
    case off, paused(Date), noTargets, noRules, onDemand, monitoring

    init(_ settings: AppSettings, monitorRunning: Bool, now: Date = Date()) {
        if !settings.autoKillOnAnomalyEnabled {
            self = .off
        } else if let until = settings.activeGuardPausedUntil(at: now) {
            self = .paused(until)
        } else if !settings.guardTargetApps.contains(where: \.isEnabled) {
            self = .noTargets
        } else if !settings.hasEffectiveGuardRule {
            self = .noRules
        } else if !settings.passiveMonitoringEnabled || !monitorRunning {
            self = .onDemand
        } else {
            self = .monitoring
        }
    }

    var warning: String? {
        switch self {
        case .noTargets: L10n.text("overview.noTargets")
        case .noRules: L10n.text("guard.noRules")
        case .onDemand: L10n.text("guard.onDemand")
        case .off, .paused, .monitoring: nil
        }
    }

    var trippedMenuWarning: String? {
        self == .onDemand ? L10n.text("menu.onDemand") : warning
    }

    static func enableMessage(for settings: AppSettings) -> String {
        let names = settings.enabledGuardTargets.map(\.displayName).joined(separator: L10n.text("list.separator"))
        let risk = L10n.text("guard.confirmWarning", names.isEmpty ? L10n.text("common.none") : names)
        return settings.passiveMonitoringEnabled ? risk : risk + "\n\n" + L10n.text("guard.monitorOffHint")
    }
}

extension AppViewModel {
    var guardPresentation: GuardPresentation {
        GuardPresentation(settings, monitorRunning: passiveStatus.isRunning)
    }

    // A ready report can be older than a confirmed trip. All surfaces use the
    // live gate for priority, even while refreshing the separate network report.
    var showsGuardLock: Bool {
        isGuardTripped && settings.autoKillOnAnomalyEnabled && !isGuardPaused
    }
}
