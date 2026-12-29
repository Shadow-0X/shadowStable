import SwiftUI

struct SettingsKillSwitchCard: View {
    @Bindable var viewModel: AppViewModel
    private var confirmEnable = State(initialValue: false)

    init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    var body: some View {
        if viewModel.showsGuardLock {
            lock
            recovery
        } else if viewModel.lastGuardAction != nil {
            viewReceipt
        }
        scope
        SettingsBaselineCard(viewModel: viewModel)
        conditions
        SettingsSection(title: L10n.text("guard.relaunchSection")) {
            SettingsPanel {
                SettingsSwitch(
                    title: L10n.text("ui.settings.gate"),
                    detail: L10n.text("guard.gate"),
                    value: viewModel.settings.blockRelaunchWhileTripped,
                    set: viewModel.setBlockRelaunchWhileTripped
                )
            }
        }
        if !viewModel.showsGuardLock { recovery }
        if viewModel.settings.autoKillOnAnomalyEnabled {
            pauseControls
        }
        DisclosureGroup(L10n.text("ui.settings.frequency")) {
            Text(L10n.text("guard.quick"))
                .font(.system(size: 12))
                .foregroundStyle(Color.ssSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 6)
        }
    }

    private var recovery: some View {
        let mode = viewModel.settings.recoveryMode
        return SettingsSection(title: L10n.text("recovery.title")) {
            SettingsPanel {
                SettingsRow(title: L10n.text("recovery.mode"),
                            detail: L10n.text("recovery.\(mode.rawValue)Hint")) {
                    Picker(L10n.text("recovery.mode"), selection: Binding(
                        get: { viewModel.settings.recoveryMode }, set: viewModel.setRecoveryMode
                    )) {
                        ForEach(GuardRecoveryMode.allCases, id: \.self) { value in
                            Text(L10n.text("recovery.\(value.rawValue)")).tag(value)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                }
                Divider()
                SettingsSwitch(
                    title: L10n.text("recovery.expectedUDP"),
                    detail: L10n.text("recovery.expectedUDPHint"),
                    value: viewModel.settings.expectPublicUDPBlocked,
                    set: viewModel.setExpectPublicUDPBlocked
                )
                .disabled(mode != .byCause)
                Divider()
                SettingsSwitch(
                    title: L10n.text("ui.settings.stripe"),
                    detail: L10n.text("runtime.stripeHint"),
                    value: viewModel.settings.ignoreStripeDependencyWarning,
                    set: viewModel.setIgnoreStripeDependencyWarning
                )
            }
        }
    }

    private var viewReceipt: some View {
        Button {
            viewModel.selectedTab = .overview
        } label: {
            Label(L10n.text("ui.settings.receipt"), systemImage: "chevron.forward")
                .frame(minHeight: 28)
        }
        .buttonStyle(.link)
    }

    private var lock: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Label(viewModel.protectionTitle,
                      systemImage: viewModel.settings.blockRelaunchWhileTripped ? "lock" : "exclamationmark.triangle")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Color.ssRisk)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                if viewModel.lastGuardAction != nil { viewReceipt.fixedSize() }
            }
            GuardReasonsView(viewModel: viewModel)
            ManageLockButton(viewModel: viewModel)
        }
        .padding(14)
        .background(Color.ssRisk.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
    }

    private var scope: some View {
        let targets = viewModel.settings.enabledGuardTargets
        let names = targets.map(\.displayName).joined(separator: L10n.text("list.separator"))
        let protection = viewModel.guardPresentation
        return SettingsPanel {
            SettingsSwitch(
                title: L10n.text("ui.settings.auto"),
                detail: targets.isEmpty ? L10n.text("ui.settings.noneEnabled") : L10n.text("ui.settings.scope"),
                value: viewModel.settings.autoKillOnAnomalyEnabled
            ) { enabled in
                if enabled {
                    confirmEnable.wrappedValue = true
                } else {
                    viewModel.setAutoKillOnAnomalyEnabled(false)
                }
            }
            .alert(L10n.text("ui.settings.confirm"), isPresented: confirmEnable.projectedValue) {
                Button(L10n.text("action.cancel"), role: .cancel) {}.keyboardShortcut(.defaultAction)
                Button(L10n.text("guard.confirmEnable"), role: .destructive) {
                    viewModel.setAutoKillOnAnomalyEnabled(true)
                }
            } message: {
                Text(GuardPresentation.enableMessage(for: viewModel.settings))
            }
            Divider()
            SettingsRow(title: L10n.text("ui.settings.targets"),
                        detail: names.isEmpty ? L10n.text("common.none") : names) {
                Button(L10n.text("ui.settings.manageTargets")) { viewModel.selectedTab = .targets }
                    .buttonStyle(.link)
            }
            if case .paused(let until) = protection {
                Divider()
                SettingsRow(
                    title: L10n.text("guard.paused", UIFormatters.shortHourMinute(until)),
                    detail: L10n.text("overview.pauseHint")
                ) {
                    Button(L10n.text("guard.resume")) { viewModel.resumeGuardImmediately() }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                }
            } else if let warning = protection.warning, !targets.isEmpty {
                SettingsIssue(
                    message: protection == .onDemand ? L10n.text("guard.monitorOffHint") : warning,
                    tint: .ssWarning
                )
                .padding(.bottom, 12)
            }
        }
    }

    private var conditions: some View {
        let settings = viewModel.settings
        return SettingsSection(title: L10n.text("ui.settings.conditions")) {
            if !settings.autoKillOnAnomalyEnabled {
                Text(L10n.text("guard.preset"))
                    .font(.system(size: 12))
                    .foregroundStyle(Color.ssSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            SettingsPanel {
                condition(
                    L10n.text("ui.settings.mismatch"), detail: L10n.text("ui.settings.mismatchHint"),
                    value: settings.killOnBaselineMismatch, set: viewModel.setKillOnBaselineMismatch
                )
                if settings.killOnBaselineMismatch && !settings.hasBaselineIPs && !settings.hasAllowedCountries {
                    SettingsIssue(message: L10n.text("guard.needBaseline"), tint: .ssWarning)
                        .padding(.bottom, 12)
                }
                Divider()
                condition(
                    L10n.text("ui.settings.retest"), detail: L10n.text("guard.confirm"),
                    value: settings.confirmBaselineMismatchBeforeKill, set: viewModel.setConfirmBaselineMismatchBeforeKill
                )
                .disabled(!settings.killOnBaselineMismatch)
                Divider()
                condition(
                    L10n.text("ui.settings.risk"), detail: L10n.text("guard.security"),
                    value: settings.killOnBlockedVerdict, set: viewModel.setKillOnBlockedVerdict
                )
                Divider()
                condition(
                    L10n.text("ui.settings.offline"), detail: L10n.text("guard.offline"),
                    value: settings.killOnNetworkUnreachable, set: viewModel.setKillOnNetworkUnreachable
                )
            }
        }
    }

    private func condition(_ title: String, detail: String, value: Bool, set: @escaping @MainActor @Sendable (Bool) -> Void) -> some View {
        SettingsRow(title: title, detail: detail) {
            Toggle(title, isOn: Binding(get: { value }, set: set))
                .toggleStyle(.checkbox)
                .labelsHidden()
                .accessibilityHint(detail)
                .frame(width: 28, height: 28)
        }
    }

    @ViewBuilder
    private var pauseControls: some View {
        if !viewModel.isGuardPaused {
            SettingsRow(title: L10n.text("guard.maintenance"), detail: L10n.text("overview.pauseHint")) {
                Menu(L10n.text("ui.settings.pause")) {
                    ForEach(AppSettings.validPauseDurationsMinutes, id: \.self) { minutes in
                        Button(L10n.text("guard.pause", minutes)) {
                            viewModel.pauseGuard(minutes: minutes)
                        }
                    }
                }
                .menuStyle(.borderedButton)
                .controlSize(.large)
            }
        }
    }
}
