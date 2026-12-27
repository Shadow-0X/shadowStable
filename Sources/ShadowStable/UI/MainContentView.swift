import SwiftUI

public struct MainContentView: View {
    @Bindable var viewModel: AppViewModel
    @FocusState private var focusedTab: AppTab?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private var retrying = State(initialValue: false)
    private let focusChecks: Bool

    public init(viewModel: AppViewModel) {
        self.init(viewModel: viewModel, focusChecks: false)
    }

    init(viewModel: AppViewModel, focusChecks: Bool) {
        self.viewModel = viewModel
        self.focusChecks = focusChecks
    }

    public var body: some View {
        GeometryReader { geometry in
            let compact = geometry.size.width < 850 || geometry.size.height < 600
            let inset: CGFloat = compact ? 20 : 30
            HStack(spacing: 0) {
                sidebar(compact: compact)
                    .frame(width: compact ? 160 : 180)
                    .background(Color.ssNavigation)
                Color.ssLine.frame(width: 1)
                VStack(spacing: 0) {
                    if viewModel.settingsSaveFailed {
                        HStack(spacing: 14) {
                            SettingsIssue(message: L10n.text("settings.unsaved"))
                            Spacer(minLength: 0)
                            Button(L10n.text("settings.retry")) {
                                retrying.wrappedValue = true
                                Task {
                                    await viewModel.retrySavingSettings()
                                    retrying.wrappedValue = false
                                }
                            }
                            .disabled(retrying.wrappedValue)
                        }
                        .padding(.horizontal, inset).padding(.vertical, 10)
                        .background(Color.ssRisk.opacity(0.08))
                    }
                    if viewModel.selectedTab != .overview {
                        heading.padding(.horizontal, inset).padding(.vertical, compact ? 13 : 18)
                        Divider()
                    }
                    Group {
                        switch viewModel.selectedTab {
                        case .overview: OverviewView(viewModel: viewModel, focusChecks: focusChecks)
                        case .history: HistoryView(viewModel: viewModel)
                        case .targets, .rules, .settings:
                            SettingsView(viewModel: viewModel).id(viewModel.selectedTab)
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                }
            }
            .environment(\.workbenchInset, inset)
            .background(Color.ssBackground)
            .overlay(alignment: .bottom) {
                if let toast = viewModel.toastMessage {
                    Label(toast.text, systemImage: toast.style.symbolName)
                        .font(.body.weight(.medium))
                        .foregroundStyle(Color.ssPrimary, toast.style.color)
                        .padding(.horizontal, 16).padding(.vertical, 10)
                        .background(Color.ssSurface, in: RoundedRectangle(cornerRadius: 11))
                        .overlay(RoundedRectangle(cornerRadius: 11).stroke(toast.style.color.opacity(0.5)))
                        .shadow(color: .black.opacity(0.15), radius: 8, y: 3)
                        .padding(20).allowsHitTesting(false)
                        .transition(.opacity)
                }
            }
            .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: viewModel.toastMessage)
        }
        .frame(minWidth: 780, minHeight: 540)
        .sheet(item: $viewModel.informationSheet) { destination in
            InformationView(viewModel: viewModel, destination: destination)
        }
    }

    private var heading: some View {
        HStack(spacing: 16) {
            Text(viewModel.selectedTab.title)
                .font(.system(size: 22, weight: .bold))
                .foregroundStyle(Color.ssPrimary)
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 0)
            Button { viewModel.selectedTab = .overview } label: {
                Label(viewModel.protectionTitle, systemImage: viewModel.protectionIcon)
                    .foregroundStyle(viewModel.protectionColor)
                    .font(.system(size: 12, weight: .medium))
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(minHeight: 28)
            }
            .buttonStyle(.plain)
            .help(AppTab.overview.title)
            CheckButton(viewModel: viewModel, prominent: false)
        }
    }

    private func sidebar(compact: Bool) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: compact ? 6 : 8) {
                BrandMark().frame(width: compact ? 23 : 27, height: compact ? 25 : 29)
                Text(verbatim: "shadowStable")
                    .font(.system(size: compact ? 14 : 16, weight: .bold))
                    .tracking(-0.45)
                    .foregroundStyle(Color.ssPrimary)
            }
            .padding(.leading, 6)
            .padding(.top, compact ? 24 : 36)
            .padding(.bottom, compact ? 14 : 22)
            navigation(.overview)
            navigation(.history)
            Text(L10n.text("ui.manage"))
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(Color.ssMuted)
                .padding(.leading, 11).padding(.top, 18).padding(.bottom, 5)
            navigation(.targets)
            navigation(.rules)
            Spacer(minLength: 10)
            if let version = viewModel.updates.reminder {
                Button {
                    viewModel.presentInformation(.available)
                } label: {
                    Label(L10n.text("updates.available", version), systemImage: "arrow.down.circle")
                        .font(.system(size: 12, weight: .medium)).foregroundStyle(Color.ssAccent)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.horizontal, 8).padding(.vertical, 6)
                }.buttonStyle(.plain)
            }
            navigation(.settings)
            Divider().padding(.vertical, 7)
            Button { viewModel.selectedTab = .settings } label: {
                let status = viewModel.passiveStatus
                let running = viewModel.settings.passiveMonitoringEnabled && status.isRunning
                HStack(alignment: .top, spacing: 7) {
                    Image(systemName: running ? "waveform.path.ecg" : "waveform.slash")
                        .foregroundStyle(Color.ssAccent)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(L10n.text(running ? "ui.monitor" : "ui.stopped"))
                            .fontWeight(.medium).foregroundStyle(Color.ssPrimary)
                        if let date = status.lastQuickCheckAt {
                            Text(L10n.text("ui.quick", UIFormatters.shortTime(date)))
                                .monospacedDigit().foregroundStyle(Color.ssSecondary)
                                .help(UIFormatters.fullTimestamp(date))
                        }
                    }
                }
                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 6).frame(minHeight: 32)
            }
            .buttonStyle(.plain).help(L10n.text("monitor.help"))
            .padding(.bottom, compact ? 14 : 23)
        }
        .padding(.horizontal, compact ? 9 : 12)
        .onChange(of: viewModel.selectedTab) { _, tab in
            if focusedTab != nil { focusedTab = tab }
        }
    }

    private func navigation(_ tab: AppTab) -> some View {
        let active = viewModel.selectedTab == tab
        return Button {
            focusedTab = tab
            viewModel.selectedTab = tab
        } label: {
            HStack(spacing: 8) {
                Image(systemName: tab.symbolName).font(.system(size: 15)).frame(width: 18)
                ViewThatFits(in: .horizontal) {
                    if tab == .targets {
                        HStack(spacing: 4) {
                            Text(tab.title).fixedSize()
                            Spacer(minLength: 0)
                            Text("\(viewModel.settings.enabledGuardTargets.count)").font(.caption.monospacedDigit())
                        }
                    }
                    Text(tab.title)
                        .fixedSize(horizontal: false, vertical: true)
                        .multilineTextAlignment(.leading)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .font(.system(size: 13, weight: active ? .semibold : .medium))
            .padding(.horizontal, 9).padding(.vertical, 5).frame(minHeight: 37)
            .contentShape(Rectangle())
        }
        .buttonStyle(SidebarStyle(active: active))
        .focused($focusedTab, equals: tab)
        .focusEffectDisabled()
        // Tab can move keyboard focus independently of the current page.
        .overlay(alignment: .leading) {
            if focusedTab == tab && !active {
                Capsule().fill(Color.ssAccent).frame(width: 3, height: 16)
                    .allowsHitTesting(false)
            }
        }
        .accessibilityAddTraits(active ? .isSelected : [])
    }
}

private struct SidebarStyle: ButtonStyle {
    let active: Bool
    private var hovered = State(initialValue: false)

    init(active: Bool) {
        self.active = active
    }

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .foregroundStyle(active ? Color.ssAccent : Color.ssSecondary)
            .background(active ? Color.ssSelection : Color.ssMuted.opacity(hovered.wrappedValue ? 0.1 : 0),
                        in: RoundedRectangle(cornerRadius: 8))
            .opacity(configuration.isPressed ? 0.68 : 1)
            .onHover { hovered.wrappedValue = $0 }
    }
}

private struct BrandMark: View {
    var body: some View {
        Canvas { ctx, size in
            ctx.scaleBy(x: size.width / 32, y: size.height / 34)
            var path = Path()
            path.addLines([CGPoint(x: 16, y: 1), CGPoint(x: 30, y: 7), CGPoint(x: 26, y: 12),
                           CGPoint(x: 16, y: 8), CGPoint(x: 9, y: 11), CGPoint(x: 29, y: 18),
                           CGPoint(x: 26, y: 25), CGPoint(x: 16, y: 33), CGPoint(x: 3, y: 24),
                           CGPoint(x: 7, y: 19), CGPoint(x: 16, y: 25), CGPoint(x: 21, y: 21),
                           CGPoint(x: 2, y: 14), CGPoint(x: 2, y: 7)])
            path.closeSubpath()
            ctx.fill(path, with: .linearGradient(.init(colors: [.cyan, .mint, .blue, .indigo]),
                                                  startPoint: .zero, endPoint: CGPoint(x: 25, y: 34)))
        }
        .accessibilityHidden(true)
    }
}
