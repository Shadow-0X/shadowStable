import SwiftUI

struct SettingsView: View {
    @Bindable var viewModel: AppViewModel
    @Environment(\.workbenchInset) private var workbenchInset
    @Environment(\.workbenchPreview) private var workbenchPreview
    private var aiPreview = State(initialValue: "")
    private var managingAlerts = State(initialValue: false)

    init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                switch viewModel.selectedTab {
                case .targets:
                    SettingsTargetsView(viewModel: viewModel)
                case .rules:
                    SettingsKillSwitchCard(viewModel: viewModel)
                case .settings:
                    monitoring
                    alerts
                    runtime
                    UpdateSettings(viewModel: viewModel)
                    privacy
                default:
                    EmptyView()
                }
            }
            .padding(.horizontal, workbenchInset)
            .padding(.top, workbenchInset < 25 ? 12 : 16)
            .padding(.bottom, 24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .id(viewModel.selectedTab)
        .task(id: viewModel.selectedTab) {
            guard !workbenchPreview else { return }
            switch viewModel.selectedTab {
            case .targets:
                viewModel.refreshGuardTargetsStatus()
            case .settings:
                await viewModel.refreshPassiveStatus()
            default:
                break
            }
        }
    }

    private var monitoring: some View {
        SettingsSection(title: L10n.text("ui.settings.monitor")) {
            SettingsPanel {
                SettingsSwitch(
                    title: L10n.text("ui.settings.continuous"),
                    detail: L10n.text("monitor.description") + " " + L10n.text("ui.settings.onDemand"),
                    value: viewModel.settings.passiveMonitoringEnabled,
                    set: viewModel.setPassiveMonitoringEnabled
                )
                Divider()
                SettingsRow(title: L10n.text("monitor.interval"), detail: L10n.text("monitor.intervalHint")) {
                    Picker(L10n.text("monitor.picker"), selection: Binding(
                        get: { viewModel.settings.passiveCheckIntervalMinutes },
                        set: viewModel.setPassiveCheckIntervalMinutes
                    )) {
                        ForEach(AppSettings.validCheckIntervals, id: \.self) { minutes in
                            Text(L10n.text("time.minutes", minutes)).tag(minutes)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                    .frame(width: 130)
                    .disabled(!viewModel.settings.passiveMonitoringEnabled)
                }
                Divider()
                SettingsSwitch(
                    title: L10n.text("monitor.notify"),
                    detail: NotificationService.isRunningInAppBundle
                        ? L10n.text("monitor.notifyHint") : L10n.text("monitor.commandLine"),
                    value: viewModel.settings.notifyOnIPChange,
                    set: viewModel.setNotifyOnIPChange
                )
                Divider()
                monitorReadout
            }
        }
    }

    private var monitorReadout: some View {
        let status = viewModel.passiveStatus
        return FlowLayout(horizontalSpacing: 14, verticalSpacing: 5) {
            Label(
                status.isRunning ? L10n.text("monitor.running", status.intervalMinutes) : L10n.text("monitor.stopped"),
                systemImage: status.isRunning ? "waveform.path.ecg" : "pause.circle"
            )
            Text(status.networkSatisfied ? L10n.text("network.available") : L10n.text("network.unavailable"))
                .foregroundStyle(status.networkSatisfied ? Color.ssSecondary : .ssWarning)
            if let date = status.lastQuickCheckAt {
                Text(L10n.text("monitor.last", UIFormatters.shortTime(date)))
            }
            if let ip = status.lastQuickIP {
                Text(L10n.text("monitor.result", ip, status.lastQuickColo.map { " (\($0))" } ?? ""))
                    .textSelection(.enabled)
            }
        }
        .font(.system(size: 12).monospacedDigit())
        .foregroundStyle(Color.ssSecondary)
        .padding(.vertical, 11)
    }

    private var alerts: some View {
        SettingsPanel {
            SettingsRow(title: L10n.text("alerts.title"),
                        detail: L10n.text("alerts.summary", viewModel.settings.checkAlerts.count, L10n.checkIDs.count)) {
                Button {
                    managingAlerts.wrappedValue = true
                } label: {
                    Label(L10n.text("alerts.manage"), systemImage: "bell.badge")
                }
                .disabled(!viewModel.canEditCheckAlerts)
                .sheet(isPresented: managingAlerts.projectedValue) {
                    CheckAlertManager(viewModel: viewModel)
                }
            }
        }
    }

    private var runtime: some View {
        SettingsSection(title: L10n.text("ui.settings.runtime")) {
            SettingsPanel {
                SettingsSwitch(
                    title: L10n.text("ui.settings.keep"),
                    detail: L10n.text("runtime.keepRunningHint"),
                    value: viewModel.settings.keepRunningInMenuBar,
                    set: viewModel.setKeepRunningInMenuBar
                )
                Divider()
                SettingsSwitch(
                    title: L10n.text("runtime.login"),
                    detail: L10n.text("runtime.loginHint", LaunchAtLoginManager.plistFileName),
                    value: viewModel.launchAtLoginInstalled,
                    set: viewModel.setLaunchAtLogin
                )
                if viewModel.launchAtLoginStatus == .conflict {
                    SettingsIssue(message: L10n.text("login.conflict"), tint: .ssWarning)
                        .padding(.bottom, 12)
                }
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

    private var privacy: some View {
        SettingsSection(title: L10n.text("ui.settings.privacy")) {
            SettingsPanel {
                SettingsRow(
                    title: L10n.text("ui.settings.readOnly"),
                    detail: [L10n.text("privacy.readOnly"), L10n.text("privacy.description"),
                             L10n.text("monitor.requests"), L10n.text("privacy.guard")].joined(separator: "\n")
                ) { EmptyView() }
                Divider()
                SettingsRow(title: L10n.text("privacy.path"), detail: viewModel.dataDirectoryURL.path) {
                    Button {
                        viewModel.openDataDirectory()
                    } label: {
                        Label(L10n.text("action.finder"), systemImage: "folder")
                    }
                }
                Divider()
                SettingsRow(title: L10n.text("diagnostics.label"), detail: L10n.text("privacy.local")) {
                    Button {
                        viewModel.copySanitizedDiagnosticSummary()
                    } label: {
                        Label(L10n.text("diagnostics.copy"), systemImage: "doc.on.doc")
                    }
                }
                Divider()
                SettingsRow(title: L10n.text("ai.title"), detail: L10n.text("ai.scope")) {
                    Button {
                        aiPreview.wrappedValue = AppViewModel.localAIReport(viewModel.latestReport, history: viewModel.historyEntries)
                    } label: {
                        Label(L10n.text("ai.preview"), systemImage: "doc.text.magnifyingglass")
                    }
                    .disabled(viewModel.latestReport == nil && viewModel.historyEntries.isEmpty)
                    .sheet(isPresented: Binding(
                        get: { !aiPreview.wrappedValue.isEmpty },
                        set: { if !$0 { aiPreview.wrappedValue = "" } }
                    )) {
                        LocalAIPreview(text: aiPreview.wrappedValue, save: viewModel.saveLocalAIReport)
                    }
                }
            }
        }
    }
}

struct LocalAIPreview: View {
    @Environment(\.dismiss) private var dismiss
    let text: String
    let save: @MainActor (String) async throws -> Bool
    private var saving = State(initialValue: false)
    private var failed = State(initialValue: false)

    init(text: String, save: @escaping @MainActor (String) async throws -> Bool) {
        self.text = text
        self.save = save
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label(L10n.text("ai.title"), systemImage: "lock.doc")
                .font(.system(size: 17, weight: .semibold))
            Text(L10n.text("ai.scope")).fixedSize(horizontal: false, vertical: true)
            ScrollView {
                Text(verbatim: text)
                    .font(.system(size: 12, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(12)
            }
            .frame(minHeight: 120, idealHeight: 194, maxHeight: 194)
            .background(Color.ssSurface, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.ssLine))
            Text(L10n.text("ai.boundary")).font(.callout).foregroundStyle(Color.ssSecondary)
                .fixedSize(horizontal: false, vertical: true)
            if failed.wrappedValue { SettingsIssue(message: L10n.text("ai.failed")) }
            HStack {
                Spacer()
                if saving.wrappedValue { ProgressView().controlSize(.small) }
                Button(L10n.text("action.cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(L10n.text("ai.save")) {
                    guard !saving.wrappedValue else { return }
                    saving.wrappedValue = true
                    failed.wrappedValue = false
                    Task {
                        defer { saving.wrappedValue = false }
                        do {
                            if try await save(text) { dismiss() }
                        } catch {
                            failed.wrappedValue = true
                        }
                    }
                }.keyboardShortcut(.defaultAction)
            }
            .disabled(saving.wrappedValue)
        }
        .padding(22).frame(width: 560)
        .interactiveDismissDisabled(saving.wrappedValue)
    }
}

struct SettingsSection<Content: View>: View {
    let title: String
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(Color.ssPrimary)
                .accessibilityAddTraits(.isHeader)
            content()
        }
    }
}

struct SettingsPanel<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        SurfaceCard(padding: 0) {
            VStack(alignment: .leading, spacing: 0, content: content)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16)
                .padding(.vertical, 2)
        }
    }
}

struct SettingsRow<Control: View>: View {
    let title: String
    let detail: String
    @ViewBuilder let control: () -> Control

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Color.ssPrimary)
                if !detail.isEmpty {
                    Text(detail)
                        .font(.system(size: 12))
                        .foregroundStyle(Color.ssSecondary)
                        .textSelection(.enabled)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .combine)
            control()
                .fixedSize(horizontal: true, vertical: false)
                .frame(minHeight: 28)
        }
        .padding(.vertical, 12)
    }
}

struct SettingsSwitch: View {
    let title: String
    let detail: String
    let value: Bool
    let set: @MainActor @Sendable (Bool) -> Void

    var body: some View {
        SettingsRow(title: title, detail: detail) {
            Toggle(title, isOn: Binding(get: { value }, set: set))
                .labelsHidden()
                .toggleStyle(.switch)
                .accessibilityHint(detail)
        }
    }
}

struct SettingsIssue: View {
    let message: String
    var tint: Color = .ssRisk

    var body: some View {
        Label(message, systemImage: "exclamationmark.triangle")
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(tint)
            .fixedSize(horizontal: false, vertical: true)
    }
}

private struct TargetAppIcon: View {
    let target: GuardTargetApp
    @Environment(\.workbenchPreview) private var preview
    private var icon = State<NSImage?>(initialValue: nil)

    init(target: GuardTargetApp) {
        self.target = target
    }

    var body: some View {
        Group {
            if let icon = icon.wrappedValue {
                Image(nsImage: icon).resizable().scaledToFit()
            } else {
                Image(systemName: target.isCommandLine ? "terminal" : "app.dashed")
                    .font(.system(size: 18, weight: .medium))
                    .foregroundStyle(target.isCommandLine ? Color.ssSecondary : .ssAccent)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(target.isCommandLine ? Color.ssBackground : .ssSelection,
                                in: RoundedRectangle(cornerRadius: 10))
            }
        }
        // Resolve once per visible row, independently of the live process count.
        .task(id: target) {
            icon.wrappedValue = nil
            guard !preview, !target.isCommandLine else { return }
            let workspace = NSWorkspace.shared
            let url = target.appBundlePath.map { URL(fileURLWithPath: $0, isDirectory: true) }
                ?? target.bundleIdentifier.flatMap { workspace.urlForApplication(withBundleIdentifier: $0) }
            guard let url, url.isFileURL,
                  let info = try? url.resourceValues(forKeys: [.isApplicationKey, .volumeIsLocalKey]),
                  info.isApplication == true, info.volumeIsLocal == true else { return }
            icon.wrappedValue = workspace.icon(forFile: url.path)
        }
    }
}

private struct SettingsTargetsView: View {
    @Bindable var viewModel: AppViewModel
    private var addingTarget = State(initialValue: false)
    private var confirmingReset = State(initialValue: false)
    private var removal = State<GuardTargetApp?>(initialValue: nil)
    private var manualQuit = State<AppViewModel.ManualQuitRequest?>(initialValue: nil)

    init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    var body: some View {
        let targets = viewModel.settings.guardTargetApps
        let enabled = viewModel.settings.enabledGuardTargets
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Text(L10n.text("ui.settings.count", enabled.count, targets.count, scope))
                    .font(.system(size: 13).monospacedDigit())
                    .foregroundStyle(Color.ssSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button {
                    viewModel.guardInputError = nil
                    addingTarget.wrappedValue = true
                } label: {
                    Label(L10n.text("ui.settings.addTarget"), systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .fixedSize()
                .sheet(isPresented: addingTarget.projectedValue) { addSheet }
            }
            SettingsPanel {
                if targets.isEmpty {
                    Text(L10n.text("ui.settings.empty"))
                        .font(.system(size: 13))
                        .foregroundStyle(Color.ssSecondary)
                        .padding(.vertical, 18)
                } else {
                    ForEach(targets) { target in
                        if target.id != targets.first?.id { Divider() }
                        targetRow(target)
                    }
                }
            }
            .alert(L10n.text("guard.remove"), isPresented: Binding(
                get: { removal.wrappedValue != nil },
                set: { if !$0 { removal.wrappedValue = nil } }
            ), presenting: removal.wrappedValue) { chosen in
                Button(L10n.text("action.cancel"), role: .cancel) {}.keyboardShortcut(.defaultAction)
                Button(L10n.text("guard.remove"), role: .destructive) {
                    guard viewModel.settings.guardTargetApps.contains(chosen) else { return }
                    viewModel.removeGuardTarget(id: chosen.id)
                }
            } message: { chosen in
                Text("\(chosen.displayName) · \(chosen.identifierSummary)\n\n" + L10n.text("guard.removeImpact"))
            }
            HStack(spacing: 12) {
                Text(L10n.text("ui.settings.snapshot"))
                    .foregroundStyle(Color.ssSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button {
                    viewModel.refreshGuardTargetsStatus()
                } label: {
                    Label(L10n.text("guard.refresh"), systemImage: "arrow.clockwise")
                        .frame(minHeight: 28)
                }
                Button {
                    confirmingReset.wrappedValue = true
                } label: {
                    Text(L10n.text("guard.reset")).frame(minHeight: 28)
                }
                .disabled(targets == GuardTargetApp.defaultTargets)
                .alert(L10n.text("guard.resetTitle"), isPresented: confirmingReset.projectedValue) {
                    Button(L10n.text("action.cancel"), role: .cancel) {}.keyboardShortcut(.defaultAction)
                    Button(L10n.text("guard.reset"), role: .destructive) {
                        viewModel.resetDefaultGuardTargets()
                    }
                } message: {
                    let names = GuardTargetApp.defaultTargets.filter(\.isEnabled)
                        .map(\.displayName).joined(separator: L10n.text("list.separator"))
                    Text(L10n.text("guard.resetImpact", names) + "\n\n" + L10n.text("guard.removeImpact"))
                }
            }
            .buttonStyle(.borderless)
            .font(.system(size: 12))

            if !viewModel.settings.autoKillOnAnomalyEnabled && !enabled.isEmpty {
                SettingsRow(title: L10n.text("ui.settings.next"), detail: "") {
                    Button(L10n.text("ui.settings.rules")) { viewModel.selectedTab = .rules }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                }
            }
        }

        Divider()
        SettingsSection(title: L10n.text("ui.settings.manual")) {
            SettingsRow(title: L10n.text("ui.settings.test"), detail: L10n.text("ui.settings.testHint")) {
                Button(L10n.text("ui.settings.force"), role: .destructive) {
                    manualQuit.wrappedValue = viewModel.manualQuitRequest
                    viewModel.showManualKillConfirmation = manualQuit.wrappedValue != nil
                }
                .controlSize(.large)
                .disabled(!viewModel.canExecuteManualEmergencyKill)
                .alert(L10n.text("force.confirm"), isPresented: $viewModel.showManualKillConfirmation,
                       presenting: manualQuit.wrappedValue) { request in
                    Button(L10n.text("action.cancel"), role: .cancel) {}.keyboardShortcut(.defaultAction)
                    Button(L10n.text("force.now"), role: .destructive) {
                        viewModel.executeManualEmergencyKill(request)
                    }
                } message: { request in
                    Text(request.warning)
                }
            }
            Text(L10n.text("ui.settings.matchHint"))
                .font(.system(size: 12))
                .foregroundStyle(Color.ssSecondary)
                .fixedSize(horizontal: false, vertical: true)
            if viewModel.lastGuardAction != nil {
                Button(L10n.text("ui.settings.receipt")) { viewModel.selectedTab = .overview }
                    .buttonStyle(.link)
            }
        }
    }

    private var scope: String {
        switch viewModel.guardPresentation {
        case .off: L10n.text("ui.settings.off")
        case .paused(let until): L10n.text("guard.paused", UIFormatters.shortHourMinute(until))
        case .noTargets: L10n.text("ui.settings.noneEnabled")
        case .noRules: L10n.text("guard.noRules")
        case .onDemand: L10n.text("guard.onDemand")
        case .monitoring: L10n.text("ui.settings.byRule")
        }
    }

    private func targetRow(_ target: GuardTargetApp) -> some View {
        let identity = "\(target.displayName) · \(target.identifierSummary)"
        let pids = viewModel.guardTargetRunningPIDs[target.id]
        let status = pids.map { $0.isEmpty ? L10n.text("guard.stopped") : L10n.text("guard.running", $0.count) }
        let remove = L10n.text("ui.settings.removeTarget", identity)
        return HStack(spacing: 12) {
            TargetAppIcon(target: target)
                .frame(width: 36, height: 36)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 3) {
                Text(target.displayName)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Color.ssPrimary)
                Text(target.identifierSummary)
                    .font(.system(size: 12, design: .monospaced))
                    .textSelection(.enabled)
                if let path = target.appBundlePath, path != target.identifierSummary {
                    DisclosureGroup(L10n.text("ui.settings.path")) {
                        Text(path)
                            .font(.system(size: 12, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .font(.system(size: 12))
                    .frame(minHeight: 28)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 5) {
                if let pids, !pids.isEmpty {
                    Circle().fill(Color.ssAccent).frame(width: 6, height: 6).accessibilityHidden(true)
                }
                Text(status ?? L10n.text("common.unknown"))
                    .font(.system(size: 12).monospacedDigit())
            }
            .fixedSize()
            Toggle(L10n.text("ui.settings.authorize", identity), isOn: Binding(
                get: { target.isEnabled },
                set: { viewModel.toggleGuardTarget(id: target.id, enabled: $0) }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            Button {
                removal.wrappedValue = target
            } label: {
                Image(systemName: "trash")
                    .frame(width: 28, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(remove)
            .help(remove)
        }
        .foregroundStyle(Color.ssSecondary)
        .padding(.vertical, 12)
    }

    private var addSheet: some View {
        let available = viewModel.runningUserApps.filter { candidate in
            !viewModel.settings.guardTargetApps.contains { $0.matchesSameIdentity(as: candidate) }
        }
        return VStack(alignment: .leading, spacing: 16) {
            Text(L10n.text("ui.settings.addTitle"))
                .font(.system(size: 17, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
            SettingsIssue(message: L10n.text("ui.settings.addScope"),
                          tint: viewModel.settings.autoKillOnAnomalyEnabled ? .ssWarning : .ssSecondary)
            FlowLayout(horizontalSpacing: 10, verticalSpacing: 8) {
                Button {
                    viewModel.addGuardTargetFromAppPicker()
                } label: {
                    Label(L10n.text("guard.pick"), systemImage: "folder")
                }
                Menu {
                    if available.isEmpty {
                        Text(L10n.text("guard.noRunning"))
                    } else {
                        ForEach(available) { app in
                            Button("\(app.displayName) (\(app.identifierSummary))") {
                                viewModel.addGuardTarget(app)
                            }
                        }
                    }
                } label: {
                    Label(L10n.text("guard.runningMenu"), systemImage: "macwindow.badge.plus")
                }
                .menuStyle(.borderedButton)
            }
            Divider()
            Text(L10n.text("ui.settings.process"))
                .font(.system(size: 13, weight: .semibold))
            TextField(L10n.text("guard.processHint"), text: $viewModel.customGuardProcessInput)
                .font(.system(size: 13, design: .monospaced))
                .onSubmit { viewModel.addCustomProcessTarget() }
            TextField(L10n.text("guard.nameHint"), text: $viewModel.customGuardDisplayNameInput)
                .onSubmit { viewModel.addCustomProcessTarget() }
            if let error = viewModel.guardInputError { SettingsIssue(message: error) }
            HStack {
                Spacer()
                Button(L10n.text("action.cancel"), role: .cancel) { addingTarget.wrappedValue = false }
                    .keyboardShortcut(.cancelAction)
                Button(L10n.text("guard.add")) { viewModel.addCustomProcessTarget() }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.customGuardProcessInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .textFieldStyle(.roundedBorder)
        .controlSize(.large)
        .padding(24)
        .frame(width: 530)
        .onChange(of: viewModel.settings.guardTargetApps.count) { old, new in
            if new > old { addingTarget.wrappedValue = false }
        }
    }
}
