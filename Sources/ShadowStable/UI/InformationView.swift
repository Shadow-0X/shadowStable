import AppKit
import SwiftUI

enum InformationSheet: String, Identifiable {
    case about, updates, available
    var id: Self { self }
}

extension AppViewModel {
    func presentInformation(_ sheet: InformationSheet) {
        guard !isShuttingDown else { return }
        informationSheet = sheet
        if sheet == .updates || (sheet == .available && updates.available == nil) { updates.check() }
    }

    var runningTargetCount: Int {
        settings.enabledGuardTargets.filter { guardTargetRunningPIDs[$0.id]?.isEmpty == false }.count
    }

    var hasUnsavedSettings: Bool {
        settingsSavePending || settingsSaveFailed || settingsLoadFailed || updates.saveFailed || updates.savePending
    }

    func prepareDownload() async {
        await refreshHealth()
        guard !isShuttingDown, !Task.isCancelled else { return }
        refreshGuardTargetsStatus()
        await guardStatusScanTask?.value
    }
}

struct UpdateSettings: View {
    let viewModel: AppViewModel
    private var updates: SoftwareUpdates { viewModel.updates }

    var body: some View {
        SettingsSection(title: L10n.text("updates.title")) {
            SettingsPanel {
                SettingsRow(title: "shadowStable " + ProbeConstants.diagnosticVersion, detail: updates.status) {
                    Button(L10n.text("about.title")) { viewModel.presentInformation(.about) }
                }
                Divider()
                SettingsSwitch(title: L10n.text("updates.daily"), detail: L10n.text("updates.privacy"),
                               value: updates.preferences.automatic, set: updates.setAutomatic)
                    .disabled(!updates.ready)
                Divider()
                VStack(alignment: .leading, spacing: 10) {
                    LastUpdateCheck(updates: updates)
                    FlowLayout(horizontalSpacing: 10) {
                        if updates.reminder != nil || updates.available != nil {
                            Button(L10n.text("updates.view")) { viewModel.presentInformation(.available) }
                                .buttonStyle(.borderedProminent)
                        }
                        Button(L10n.text("updates.check")) { viewModel.presentInformation(.updates) }
                            .disabled(!updates.ready || updates.checking)
                        Link(L10n.text("updates.log"), destination: AppRelease.log)
                    }
                    if updates.saveFailed {
                        SettingsIssue(message: L10n.text("updates.unsaved"))
                        Button(L10n.text("settings.retry")) { updates.persist() }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 12)
            }
        }
    }
}

private struct LastUpdateCheck: View {
    let updates: SoftwareUpdates
    var body: some View {
        Text(L10n.text("updates.last", updates.preferences.checkedAt.map(UIFormatters.fullTimestamp) ?? "—"))
            .font(.callout.monospacedDigit()).foregroundStyle(Color.ssSecondary)
    }
}

struct InformationView: View {
    let viewModel: AppViewModel
    let destination: InformationSheet
    private var updates: SoftwareUpdates { viewModel.updates }
    private var showingUpdates = State(initialValue: false)
    private var package = State<AppRelease?>(initialValue: nil)
    private var openingFailed = State(initialValue: false)

    init(viewModel: AppViewModel, destination: InformationSheet) {
        self.viewModel = viewModel
        self.destination = destination
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                ApplicationMark(size: 56)
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: "shadowStable").font(.title2.bold())
                    Text(ProbeConstants.diagnosticVersion).monospacedDigit().foregroundStyle(Color.ssSecondary)
                }
                Spacer()
                Button(L10n.text("ui.receipt.close")) { viewModel.informationSheet = nil }
                    .keyboardShortcut(.cancelAction)
            }
            Divider()
            if let release = package.wrappedValue {
                UpgradeReview(viewModel: viewModel, release: release, failed: openingFailed.wrappedValue,
                              back: { package.wrappedValue = nil },
                              download: { openPackage(release) })
            } else if destination == .about && !showingUpdates.wrappedValue {
                about
            } else {
                versionDetails
            }
        }
        .padding(22).frame(width: 536)
    }

    private var about: some View {
        VStack(alignment: .leading, spacing: 15) {
            Text(L10n.text("about.detail")).fixedSize(horizontal: false, vertical: true)
            FlowLayout(horizontalSpacing: 16) {
                Link(L10n.text("about.home"), destination: AppRelease.home)
                Link(L10n.text("updates.log"), destination: AppRelease.log)
                Link(L10n.text("about.issues"), destination: AppRelease.issues)
                    .help(L10n.text("about.private"))
                    .accessibilityHint(L10n.text("about.private"))
                Link("MITNC-1.0", destination: AppRelease.license)
            }
            Button(L10n.text("updates.check")) {
                showingUpdates.wrappedValue = true
                updates.check()
            }
            .disabled(!updates.ready)
        }
    }

    private var versionDetails: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                if updates.checking { ProgressView().controlSize(.small) }
                Text(updates.status).font(.headline).fixedSize(horizontal: false, vertical: true)
            }
            LastUpdateCheck(updates: updates)
            if let release = updates.release, !updates.checking {
                if !release.notes.isEmpty {
                    let text = Text(verbatim: release.notes)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                    ViewThatFits(in: .vertical) {
                        text
                        ScrollView { text }.frame(height: 165)
                    }
                    .frame(maxHeight: 165)
                }
                if let new = updates.available {
                    if !new.hasPackage { SettingsIssue(message: L10n.text("updates.noAsset"), tint: .ssWarning) }
                    FlowLayout(horizontalSpacing: 8) {
                        if new.hasPackage {
                            Button(L10n.text("updates.download")) {
                                openingFailed.wrappedValue = false
                                package.wrappedValue = new
                            }.buttonStyle(.borderedProminent)
                        }
                        Button(L10n.text("updates.later")) {
                            updates.remindLater()
                            viewModel.informationSheet = nil
                        }
                        if updates.preferences.skipped == new.version.description {
                            Button(L10n.text("updates.undoSkip")) { updates.skip(nil) }
                        } else {
                            Button(L10n.text("updates.skip")) { updates.skip(new.version) }
                        }
                    }
                }
            }
            if updates.saveFailed { SettingsIssue(message: L10n.text("updates.unsaved")) }
            FlowLayout(horizontalSpacing: 14) {
                Link(L10n.text("updates.log"), destination: updates.release?.page ?? AppRelease.log)
                Button(L10n.text("updates.check")) { updates.check() }
                    .disabled(updates.checking || !updates.ready)
            }
        }
    }

    private func openPackage(_ release: AppRelease) {
        if updates.confirmDownload(release, open: { NSWorkspace.shared.open($0) }) {
            viewModel.informationSheet = nil
        } else { openingFailed.wrappedValue = true }
    }
}

struct UpgradeReview: View {
    let viewModel: AppViewModel
    let release: AppRelease
    let failed: Bool
    let back: () -> Void
    let download: () -> Void
    @Environment(\.workbenchPreview) private var preview
    private var prepared = State(initialValue: false)

    init(viewModel: AppViewModel, release: AppRelease, failed: Bool,
         back: @escaping () -> Void, download: @escaping () -> Void) {
        self.viewModel = viewModel
        self.release = release
        self.failed = failed
        self.back = back
        self.download = download
    }

    var body: some View {
        let ready = prepared.wrappedValue || preview
        VStack(alignment: .leading, spacing: 12) {
            Text(L10n.text("upgrade.title", release.version)).font(.headline)
            ScrollView {
                VStack(alignment: .leading, spacing: 9) {
                    StatusValueRow(title: L10n.text("health.auto"), value: viewModel.protectionTitle)
                    StatusValueRow(title: L10n.text("upgrade.running"), value: ready
                                   ? L10n.text("upgrade.detected", viewModel.runningTargetCount) : "—")
                    StatusValueRow(title: L10n.text("upgrade.lock"), value: L10n.text(viewModel.isGuardTripped ? "upgrade.locked" : "upgrade.clear"))
                    StatusValueRow(title: L10n.text("upgrade.settings"), value: L10n.text(viewModel.hasUnsavedSettings ? "upgrade.unsaved" : "upgrade.saved"))
                    StatusValueRow(title: L10n.text("health.login"), value: viewModel.loginSummary)
                    if viewModel.isGuardTripped || viewModel.hasUnsavedSettings || viewModel.runningTargetCount > 0 {
                        SettingsIssue(message: L10n.text("upgrade.delay"), tint: .ssWarning)
                    }
                    Divider()
                    Text(L10n.text("upgrade.continuity")).fixedSize(horizontal: false, vertical: true)
                    Text(L10n.text("upgrade.install"))
                        .foregroundStyle(Color.ssSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(verbatim: release.filename).font(.callout.monospaced())
                    if let digest = release.digest {
                        Text(verbatim: "SHA-256  " + digest).font(.caption.monospaced()).textSelection(.enabled)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 265)
            if failed { SettingsIssue(message: L10n.text("upgrade.failed")) }
            HStack {
                Button(L10n.text("action.cancel"), action: back)
                Spacer()
                if !ready { ProgressView().controlSize(.small) }
                Button(L10n.text("upgrade.browser"), action: download)
                    .buttonStyle(.borderedProminent)
                    .disabled(!ready || viewModel.updates.checking || viewModel.updates.available != release)
            }
        }
        .task(id: release.version.description) {
            guard !preview else { return }
            await viewModel.prepareDownload()
            if !Task.isCancelled { prepared.wrappedValue = true }
        }
    }
}
