import SwiftUI

struct OverviewView: View {
    let viewModel: AppViewModel
    let focusChecks: Bool
    private var showingSetup: Bool { setup.wrappedValue && viewModel.guardPresentation == .off }
    @Environment(\.workbenchInset) private var inset
    @Environment(\.accessibilityReduceMotion) private var reduced
    private var setup = State(initialValue: false)
    private var showIdentity = State(initialValue: false)

    init(viewModel: AppViewModel, focusChecks: Bool) {
        self.viewModel = viewModel
        self.focusChecks = focusChecks
    }

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(spacing: 0) {
                    ProtectionHeader(viewModel: viewModel)
                    VStack(alignment: .leading, spacing: 0) {
                        ProtectionHealth(viewModel: viewModel)
                        if showingSetup {
                            section { setupSteps }
                        }
                        if viewModel.showsGuardLock {
                            section {
                                sectionTitle(L10n.text(viewModel.gateLocked ? "ui.causes" : "ui.triggers")) {
                                    if let time = viewModel.guardTrippedAt {
                                        Text(L10n.text("ui.timeOfTrip", UIFormatters.fullTimestamp(time)))
                                            .font(.callout.monospacedDigit()).foregroundStyle(Color.ssSecondary)
                                    }
                                    Spacer(minLength: 0)
                                    Button { viewModel.selectedTab = .rules } label: {
                                        Label(L10n.text("ui.viewRules"), systemImage: "arrow.up.right").frame(minHeight: 28)
                                    }
                                }
                                GuardReasonsView(viewModel: viewModel)
                            }
                        }
                        if let record = viewModel.lastGuardAction {
                            section { ActionReceipt(viewModel: viewModel, record: record) }
                        }
                        if let report = viewModel.displayReport {
                            section {
                                reportHeader(report) {
                                    withAnimation(reduced ? nil : .easeInOut(duration: 0.22)) {
                                        proxy.scrollTo("checks", anchor: .top)
                                    }
                                }
                                reportMetrics(report)
                                ForEach(viewModel.warningNotes, id: \.check) { review in
                                    Label(review.displayLine, systemImage: "arrow.clockwise")
                                        .foregroundStyle(Color.ssSecondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                if viewModel.isPureOfflineWithoutKill {
                                    Label(L10n.text("overview.offline"), systemImage: "wifi.slash")
                                        .foregroundStyle(Color.ssWarning)
                                }
                                if showIdentity.wrappedValue { identity(report) }
                            }
                            .id("checks")
                            section { CheckGroups(viewModel: viewModel, report: report) }
                        } else if !showingSetup {
                            section {
                                Label(L10n.text(viewModel.isChecking ? "overview.loading" : "ui.menu.noReport"),
                                      systemImage: "waveform.path.ecg")
                                    .font(.headline).foregroundStyle(Color.ssPrimary)
                                Text(L10n.text(viewModel.isChecking ? "overview.loadingHint" : "ui.firstHint"))
                                    .foregroundStyle(Color.ssSecondary)
                            }
                        }
                        if !showingSetup {
                            section { configuration }
                        }
                    }
                    .padding(.horizontal, inset).padding(.bottom, 16)
                }
                .frame(maxWidth: .infinity, alignment: .topLeading)
            }
            .task {
                setup.wrappedValue = viewModel.guardPresentation == .off && viewModel.latestReport == nil
                    && viewModel.historyEntries.isEmpty && viewModel.lastGuardAction == nil
                if focusChecks {
                    await Task.yield()
                    proxy.scrollTo("checks", anchor: .top)
                }
            }
        }
    }

    private var setupSteps: some View {
        VStack(alignment: .leading, spacing: 9) {
            sectionTitle(L10n.text("ui.setup")) {
                Spacer()
                Button { setup.wrappedValue = false } label: {
                    Text(L10n.text("ui.skip")).frame(minHeight: 28)
                }
            }
            setupStep(1, "ui.stepCheck", done: viewModel.latestReport != nil) {
                viewModel.triggerActiveCheck(.manualClick)
            }
            .disabled(viewModel.isChecking || viewModel.latestReport != nil)
            Divider()
            // Enabled defaults do not tell us whether the user reviewed them.
            setupStep(2, "ui.stepApps", done: false) {
                viewModel.selectedTab = .targets
            }
            Divider()
            setupStep(3, "ui.stepRules", done: false) { viewModel.selectedTab = .rules }
        }
    }

    private func setupStep(_ index: Int, _ key: String, done: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: done ? "checkmark.circle.fill" : "\(index).circle")
                    .font(.title2).foregroundStyle(done ? Color.ssOK : .ssAccent)
                Text(L10n.text(key)).fontWeight(.medium).foregroundStyle(Color.ssPrimary)
                Spacer()
                if index != 1 || !done {
                    Image(systemName: "chevron.right").foregroundStyle(Color.ssSecondary)
                }
            }
            .frame(minHeight: 40).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func section<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(spacing: 0) {
            Color.ssLine.frame(height: 1)
            VStack(alignment: .leading, spacing: inset < 30 ? 9 : 12) { content() }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, inset < 30 ? 12 : 16)
        }
    }

    private func sectionTitle<Action: View>(_ title: String, @ViewBuilder action: () -> Action) -> some View {
        HStack(spacing: 10) {
            Text(title).font(.system(size: 15, weight: .semibold))
                .foregroundStyle(Color.ssPrimary).accessibilityAddTraits(.isHeader)
            HStack(spacing: 10) { action() }
                .buttonStyle(.plain).foregroundStyle(Color.ssAccent)
                .font(.system(size: 12, weight: .semibold))
        }
        .frame(minHeight: 28)
    }

    private func reportHeader(_ report: StabilityReport, reveal: @escaping () -> Void) -> some View {
        sectionTitle(L10n.text("ui.report")) {
            HStack(spacing: 12) {
                Text(UIFormatters.fullTimestamp(report.timestamp) + " · " + report.trigger.label(ipChanged: report.ipChangedFromPrevious))
                    .foregroundStyle(Color.ssSecondary).font(.system(size: 12)).monospacedDigit()
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                Button(action: reveal) {
                    Label(L10n.text("ui.details"), systemImage: "chevron.down").frame(minHeight: 28)
                }
                .fixedSize()
            }
        }
    }

    private func reportMetrics(_ report: StabilityReport) -> some View {
        let matched = report.matchesBaseline
        let attention = ReportAttention(report, rules: viewModel.settings.checkAlerts)
        return HStack(alignment: .top, spacing: 12) {
            metric("ui.result") {
                if attention.noPendingAlerts {
                    Label(L10n.text(viewModel.showsGuardLock ? "recovery.muted" : "ui.menu.noAlerts"),
                          systemImage: "bell.slash")
                        .foregroundStyle(Color.ssPrimary)
                    Text(L10n.text("ui.menu.mutedCount", attention.mutedCount))
                        .font(.caption).foregroundStyle(Color.ssSecondary)
                } else {
                    Label(viewModel.warningNotes.isEmpty ? viewModel.lastReportTitle :
                            (attention.verdict == .ready ? L10n.text("ui.menu.noAlerts") : attention.verdict.shortLabel),
                          systemImage: "clock")
                        .foregroundStyle(attention.verdict == .ready ? Color.ssPrimary : attention.verdict.accentColor)
                }
            }
            Spacer(minLength: 0)
            metric("ui.ipv4") {
                Button {
                    withAnimation(reduced ? nil : .easeOut(duration: 0.15)) { showIdentity.wrappedValue.toggle() }
                } label: {
                    HStack(spacing: 5) {
                        Text(report.snapshot.ipv4 ?? "—")
                            .font(.system(size: 14, weight: .semibold, design: .monospaced))
                        Image(systemName: showIdentity.wrappedValue ? "chevron.up" : "chevron.down").font(.caption)
                    }
                    .foregroundStyle(Color.ssAccent)
                    .frame(minHeight: 28).contentShape(Rectangle())
                }
                .buttonStyle(.plain).help(L10n.text("ui.identity"))
                .accessibilityLabel(L10n.text("ui.identity"))
                .accessibilityValue(report.snapshot.ipv4 ?? "—")
                .contextMenu {
                    if let ip = report.snapshot.ipv4 { copyIP(ip) }
                }
            }
            .fixedSize(horizontal: true, vertical: false)
            Spacer(minLength: 0)
            metric("ui.comparison") {
                Text(L10n.text(matched == nil ? "ui.noComparison" : (matched == true ? "ui.match" : "ui.mismatch")))
                    .foregroundStyle(matched == false ? Color.ssWarning : Color.ssPrimary)
            }
            Spacer(minLength: 0)
            metric("ui.duration") { Text(UIFormatters.durationText(report.durationMs)).monospacedDigit() }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func metric<Content: View>(_ key: String, @ViewBuilder value: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(L10n.text(key)).font(.system(size: 12)).foregroundStyle(Color.ssSecondary)
            value().font(.system(size: 13, weight: .semibold)).foregroundStyle(Color.ssPrimary)
                .frame(minHeight: 28, alignment: .center)
        }
    }

    private func copyIP(_ ip: String) -> some View {
        Button(L10n.text("overview.copyValue")) {
            viewModel.copyToClipboard(ip, label: L10n.text("common.egress"))
        }
    }

    private func identity(_ report: StabilityReport) -> some View {
        let snapshot = report.snapshot
        let settings = viewModel.settings
        let identity = [snapshot.formattedLocation, snapshot.cloudflareColo, snapshot.asn, snapshot.org, snapshot.ipType,
                        UIFormatters.trustScoreDisplayText(score: snapshot.riskScore, label: snapshot.riskLabel)]
            .compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: "   ·   ")
        return SurfaceCard(padding: 14) {
            VStack(alignment: .leading, spacing: 10) {
                Text(identity).textSelection(.enabled)
                if let ipv6 = snapshot.ipv6 { Text("IPv6   \(ipv6)").textSelection(.enabled) }
                if report.ipChangedFromPrevious {
                    Text(L10n.text("overview.change", report.previousIP ?? "—", snapshot.ipv4 ?? "—"))
                }
                if let ip = snapshot.ipv4 { copyIP(ip) }
                Divider()
                Text(settings.hasBaselineIPs ? L10n.text("overview.list", settings.baselineSummaryText)
                     : L10n.text("overview.noBaseline"))
                if settings.hasAllowedCountries {
                    Text(L10n.text("overview.regions", settings.allowedCountryCodes.joined(separator: "/")))
                }
                if let ip = viewModel.currentIPv4, UIFormatters.isValidIPv4(ip) {
                    Text(L10n.text("ui.savedIP", ip)).textSelection(.enabled)
                    FlowLayout {
                        if settings.baselineIP != ip {
                            Button(L10n.text("ui.pin", ip)) {
                                Task { await viewModel.pinCurrentIPAsBaseline(displayed: ip) }
                            }.disabled(viewModel.recheckingEgress)
                        }
                        if settings.baselineIP != nil {
                            Button(L10n.text("baseline.clear")) { viewModel.clearBaselineIP() }
                        }
                        Button(AppTab.rules.title) { viewModel.selectedTab = .rules }
                    }
                } else if settings.baselineIP != nil {
                    Button(L10n.text("baseline.clear")) { viewModel.clearBaselineIP() }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .foregroundStyle(Color.ssSecondary)
        }
    }

    private var configuration: some View {
        let settings = viewModel.settings
        let targets = settings.enabledGuardTargets.map(\.displayName).joined(separator: L10n.text("list.separator"))
        let rules = viewModel.effectiveRuleNames.joined(separator: L10n.text("list.separator"))
        return VStack(alignment: .leading, spacing: 10) {
            Text(L10n.text("ui.configuration")).font(.system(size: 15, weight: .semibold))
                .foregroundStyle(Color.ssPrimary).accessibilityAddTraits(.isHeader)
            link(.targets, summary: targets.isEmpty ? L10n.text("ui.settings.noneEnabled") : targets)
            Divider()
            link(.rules, summary: rules.isEmpty ? L10n.text("ui.noRules") : rules)
        }
    }

    private func link(_ tab: AppTab, summary: String) -> some View {
        Button { viewModel.selectedTab = tab } label: {
            HStack(spacing: 12) {
                Image(systemName: tab.symbolName)
                    .font(.system(size: 16)).foregroundStyle(Color.ssAccent)
                    .frame(width: 36, height: 36)
                    .background(Color.ssSelection, in: RoundedRectangle(cornerRadius: 9))
                VStack(alignment: .leading, spacing: 4) {
                    Text(tab.title).fontWeight(.semibold).foregroundStyle(Color.ssPrimary)
                    Text(summary).font(.callout).foregroundStyle(Color.ssSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(Color.ssMuted)
            }
            .padding(.vertical, 4).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
