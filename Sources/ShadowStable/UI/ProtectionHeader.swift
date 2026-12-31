import SwiftUI

// Use the existing policy presentation for all surfaces. A report describes a past check only.
extension AppViewModel {
    // App launches are observed independently of the monitor. Only the running
    // sampler can enforce a CLI gate. In by-cause mode a baseline-only trip uses a fresh trace.
    private var relaunchPresentation: (locked: Bool, title: String, hint: String) {
        guard showsGuardLock, settings.blockRelaunchWhileTripped, settings.hasEffectiveGuardRule else {
            return (false, "ui.tripped", "ui.tripHint")
        }
        let targets = settings.enabledGuardTargets
        let apps = targets.contains { !$0.isCommandLine }
        if targets.contains(where: \.isCommandLine) {
            if passiveStatus.isRunning && needsCLIGate {
                return apps ? (true, "ui.lockBoth", "ui.lockBothHint") : (true, "ui.lockCLI", "ui.lockCLIHint")
            }
            return apps ? (true, "ui.lockAppsOnly", "ui.lockAppsOnlyHint") : (false, "ui.noCLIGate", "ui.noCLIGateHint")
        }
        return apps ? (true, "ui.locked", "ui.lockHint") : (false, "ui.tripped", "ui.tripHint")
    }

    var gateLocked: Bool { relaunchPresentation.locked }
    var guardTripHint: String { L10n.text(relaunchPresentation.hint) }

    var showsUnlockedGate: Bool {
        !isGuardTripped && pendingRiskDecisions == 0 && settings.guardEnabled &&
        settings.hasEffectiveGuardRule && settings.blockRelaunchWhileTripped &&
        settings.guardTargetApps.contains { $0.isEnabled && !$0.isCommandLine }
    }

    var protectionTitle: String {
        if showsGuardLock { return L10n.text(relaunchPresentation.title) }
        switch guardPresentation {
        case .off: return L10n.text("ui.off")
        case .paused: return L10n.text("ui.paused")
        case .noTargets: return L10n.text("ui.noTargets")
        case .noRules: return L10n.text("ui.noRules")
        case .onDemand: return L10n.text("ui.demand")
        case .monitoring: return L10n.text("ui.on")
        }
    }

    var protectionIcon: String {
        if showsGuardLock { return gateLocked ? "lock.shield" : "exclamationmark.shield" }
        switch guardPresentation {
        case .off: return "shield.slash"
        case .paused: return "pause.circle"
        case .monitoring:
            if recheckingEgress { return "arrow.triangle.2.circlepath" }
            return currentIPv4 == nil ? "shield" : "checkmark.shield"
        default: return "exclamationmark.shield"
        }
    }

    var protectionColor: Color {
        if showsGuardLock { return .ssRisk }
        switch guardPresentation {
        case .off: return .ssSecondary
        case .monitoring:
            if recheckingEgress { return .ssAccent }
            return currentIPv4 == nil ? .ssSecondary : .ssOK
        default: return .ssWarning
        }
    }

    // Only an in-session approval on this route can have expired. A restored
    // report, a revoked approval and a partial review require a new full check.
    private var reviewedLaunchReport: StabilityReport? {
        guard let report = latestReport, report.id == verifiedReportID,
              verifiedRevision == passiveMonitor.revision.current else { return nil }
        return report
    }

    var unavailableLaunchTitle: String {
        if isGuardTripped { return L10n.text("ui.menu.unavailable") }
        if !recheckingEgress && !passiveMonitor.revision.isChecking,
           lastRecoveryReview.allowsLaunch, let report = reviewedLaunchReport,
           launchReviewExpired || Date() > RecoveryReview.deadline(report) {
            return L10n.text("ui.menu.launchExpired")
        }
        return L10n.text("ui.menu.launchReview")
    }

    var safeLaunchHint: String {
        if isGuardTripped { return recoveryHint }
        if recheckingEgress || passiveMonitor.revision.isChecking { return L10n.text("check.busy") }
        if !warningNotes.isEmpty { return L10n.text("review.launchHint") }
        guard !lastRecoveryReview.allowsLaunch, let report = reviewedLaunchReport,
              RecoveryReview.isFresh(report) else { return L10n.text("menu.checkHint") }
        return recoveryHint
    }

    var recoveryHint: String {
        if isChecking || passiveStatus.isRechecking { return L10n.text("check.busy") }
        if isGuardTripped && settings.recoveryMode == .manual { return L10n.text("recovery.manualLock") }
        guard let report = reviewedLaunchReport else { return L10n.text("recovery.recheck") }
        switch lastRecoveryReview {
        case .payment:
            if !settings.expectPublicUDPBlocked && report.checks.contains(where: { $0.evidence == .stunTimeoutWithReference }) {
                return L10n.text("recovery.both")
            }
            return L10n.text("recovery.payment")
        case .udp: return L10n.text("recovery.udp")
        case .unauthorized: return L10n.text("recovery.unauthorized")
        case .strict: return L10n.text("recovery.strictLock")
        case .missingProof: return L10n.text("recovery.proof")
        case .unresolved(let id):
            let name = report.checks.first { $0.id == id }?.alertTitle ?? id
            return L10n.text("recovery.unresolved", name)
        default: return L10n.text("recovery.recheck")
        }
    }

    var priorChecksCleared: Bool {
        guard !tripReasons.failedChecks.isEmpty, let report = reviewedLaunchReport else { return false }
        return tripReasons.failedChecks.allSatisfy { id in
            report.checks.contains { $0.id == id && RecoveryReview.cleared($0, settings: settings) }
        }
    }

    var lastReportTitle: String {
        switch latestReport?.overallVerdict {
        case .ready: L10n.text("ui.pastPass")
        case .caution: L10n.text("ui.pastWarn")
        case .blocked: L10n.text("ui.pastFail")
        case nil: L10n.text("ui.menu.noReport")
        }
    }
}

struct ProtectionHeader: View {
    let viewModel: AppViewModel
    @Environment(\.workbenchInset) private var inset
    private var choosingPause = State(initialValue: false)
    private var compact: Bool { inset < 30 }
    private var state: GuardPresentation { viewModel.guardPresentation }

    init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    private var symbol: String {
        if viewModel.showsGuardLock { return viewModel.gateLocked ? "lock" : "exclamationmark" }
        switch state {
        case .off: return "power"
        case .paused: return "pause.fill"
        case .monitoring: return viewModel.currentIPv4 == nil ? "questionmark" : "checkmark"
        case .onDemand: return "waveform.path.ecg"
        default: return "exclamationmark"
        }
    }

    private var explanation: String {
        if viewModel.showsGuardLock {
            return viewModel.guardTripHint
        }
        switch state {
        case .off: return L10n.text("ui.offHint")
        case .paused(let until): return L10n.text("ui.until", UIFormatters.fullTimestamp(until))
        case .noTargets: return L10n.text("ui.targetHint")
        case .noRules: return L10n.text("ui.ruleHint")
        case .onDemand: return L10n.text("ui.demandHint")
        case .monitoring: return L10n.text("ui.onHint", viewModel.settings.enabledGuardTargets.count)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: compact ? 9 : 10) {
            HStack(spacing: 6) {
                Image(systemName: viewModel.protectionIcon).foregroundStyle(viewModel.protectionColor)
                Text(viewModel.showsGuardLock
                     ? state.trippedMenuWarning ?? L10n.text("ui.tripMode")
                     : L10n.text("ui.current"))
                if viewModel.showsUnlockedGate {
                    Text("·")
                    Text(L10n.text("ui.gateClear"))
                }
                if viewModel.recheckingEgress {
                    Text("·")
                    Text(L10n.text("check.busy")).foregroundStyle(Color.ssAccent)
                }
            }
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Color.ssSecondary)
            Text(viewModel.protectionTitle)
                .font(.system(size: compact ? 26 : 31, weight: .bold))
                .foregroundStyle(Color.ssPrimary)
                .accessibilityAddTraits(.isHeader)
            Text(explanation).font(.body).foregroundStyle(Color.ssSecondary).lineSpacing(2)
            if viewModel.showsUnlockedGate, !viewModel.canSafelyLaunchProtectedApps,
               !viewModel.recheckingEgress, !viewModel.launchableGuardTargets.isEmpty {
                Text(viewModel.unavailableLaunchTitle + " · " + viewModel.safeLaunchHint)
                    .font(.callout).foregroundStyle(Color.ssSecondary)
            }
            FlowLayout(horizontalSpacing: 10, verticalSpacing: 7) {
                CheckButton(viewModel: viewModel)
                if viewModel.showsGuardLock {
                    ManageLockButton(viewModel: viewModel)
                } else {
                    secondaryAction
                }
            }
            .padding(.top, compact ? 5 : 7)
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(.vertical, compact ? 17 : 21)
        .padding(.leading, inset)
        .padding(.trailing, compact ? 204 : 255)
        .frame(maxWidth: .infinity, minHeight: compact ? 172 : 196, alignment: .leading)
        .background(alignment: .trailing) {
            ShieldArtwork(symbol: symbol, alarm: viewModel.showsGuardLock,
                          subdued: state != .monitoring || viewModel.currentIPv4 == nil, checking: viewModel.recheckingEgress)
                .frame(width: compact ? 298 : 384)
        }
        .clipped()
    }

    @ViewBuilder private var secondaryAction: some View {
        switch state {
        case .paused:
            Button { viewModel.resumeGuardImmediately() } label: {
                Label(L10n.text("guard.resume"), systemImage: "play")
            }
            .buttonStyle(WorkbenchButton())
        case .off, .noTargets, .noRules:
            let destination: AppTab = state == .noTargets ? .targets : .rules
            Button { viewModel.selectedTab = destination } label: {
                Label(destination.title, systemImage: destination.symbolName)
            }
            .buttonStyle(WorkbenchButton())
        case .onDemand, .monitoring:
            Button { choosingPause.wrappedValue = true } label: {
                Label(L10n.text("ui.pause"), systemImage: "pause")
            }
            .buttonStyle(WorkbenchButton())
            .popover(isPresented: choosingPause.projectedValue) {
                VStack(alignment: .leading, spacing: 10) {
                    Text(L10n.text("overview.pauseHint")).fixedSize(horizontal: false, vertical: true)
                    Divider()
                    ForEach(AppSettings.validPauseDurationsMinutes, id: \.self) { minutes in
                        Button {
                            choosingPause.wrappedValue = false
                            viewModel.pauseGuard(minutes: minutes)
                        } label: {
                            Text(L10n.text("menu.pauseFor", minutes)).frame(maxWidth: .infinity, minHeight: 28)
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding(16).frame(width: 310)
            }
        }
    }
}

struct CheckButton: View {
    let viewModel: AppViewModel
    var prominent = true

    var body: some View {
        Button {
            viewModel.triggerActiveCheck(.manualClick)
        } label: {
            Label(L10n.text(viewModel.isChecking ? "check.busy" : (viewModel.showsGuardLock ? "ui.recheck" : "ui.check")),
                  systemImage: "arrow.clockwise")
        }
        .buttonStyle(WorkbenchButton(prominent: prominent))
        .disabled(viewModel.isChecking)
        .help(L10n.text("check.record"))
    }
}

private struct WorkbenchButton: ButtonStyle {
    let prominent: Bool
    @Environment(\.isEnabled) private var enabled
    private var hovering = State(initialValue: false)

    init(prominent: Bool = false) {
        self.prominent = prominent
    }

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(prominent ? Color.ssOnAction : .ssPrimary)
            .padding(.horizontal, 15).frame(minHeight: 35)
            .background(prominent ? Color.ssAction : Color.ssButton, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.ssSecondary.opacity(prominent ? 0 : 0.24)))
            .contentShape(Rectangle())
            .brightness(hovering.wrappedValue && enabled ? 0.04 : 0)
            .opacity(!enabled ? 0.65 : (configuration.isPressed ? 0.78 : 1))
            .onHover { hovering.wrappedValue = $0 }
    }
}

struct GuardReasonsView: View {
    let viewModel: AppViewModel
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let risk = viewModel.tripReasons.risk {
                if viewModel.priorChecksCleared {
                    let names = viewModel.latestReport?.checks.compactMap { check in
                        viewModel.tripReasons.failedChecks.contains(check.id) ? check.displayTitle : nil
                    }.joined(separator: L10n.text("list.separator")) ?? risk
                    reason(L10n.text("recovery.cleared", names), icon: "checkmark.circle", tint: .ssSecondary)
                } else {
                    reason(risk, icon: "exclamationmark.triangle")
                }
            }
            if let offline = viewModel.tripReasons.disconnect { reason(offline, icon: "wifi.slash") }
            if let mismatch = viewModel.tripReasons.baseline { reason(mismatch, icon: "arrow.left.arrow.right") }
            reason(viewModel.recoveryHint, icon: "lock", tint: .ssWarning)
        }
    }

    private func reason(_ text: String, icon: String, tint: Color = .ssRisk) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: icon).foregroundStyle(tint).frame(width: 18)
            Text(text).foregroundStyle(Color.ssPrimary).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct ManageLockButton: View {
    let viewModel: AppViewModel
    private var managing = State(initialValue: false)
    private var presentedTrip = State(initialValue: UInt64(0))

    init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    var body: some View {
        Button(L10n.text("ui.menu.manage")) {
            presentedTrip.wrappedValue = viewModel.passiveMonitor.revision.tripSequence
            managing.wrappedValue = true
        }
        .buttonStyle(WorkbenchButton())
        .sheet(isPresented: managing.projectedValue) {
            VStack(alignment: .leading, spacing: 16) {
                Label(L10n.text("ui.menu.unlockTitle"), systemImage: "lock.open")
                    .font(.title2.bold())
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        GuardReasonsView(viewModel: viewModel)
                        Text(L10n.text("ui.menu.unlockBody")).fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                HStack {
                    Button(L10n.text("action.cancel")) { managing.wrappedValue = false }
                        .keyboardShortcut(.cancelAction)
                        .controlSize(.large)
                    Spacer()
                    Button(L10n.text("overview.unlock"), role: .destructive) {
                        managing.wrappedValue = false
                        guard viewModel.showsGuardLock,
                              presentedTrip.wrappedValue == viewModel.passiveMonitor.revision.tripSequence else { return }
                        viewModel.releaseGuardTripManually()
                    }
                    .controlSize(.large)
                    .disabled(!viewModel.showsGuardLock)
                }
            }
            .padding(24).frame(width: 460, height: 335)
        }
        .onChange(of: viewModel.passiveMonitor.revision.tripSequence) { managing.wrappedValue = false }
        .onChange(of: viewModel.showsGuardLock) { managing.wrappedValue = false }
    }
}
