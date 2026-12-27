import SwiftUI

extension CheckCategory {
    // The same built-in IDs are available before the first check and after clearing history.
    var alertIDs: [String] {
        let prefix = switch self {
        case .ipIdentity: "ip."
        case .reputation: "rep."
        case .dnsAndLeak: "dns."
        case .claudeReachability: "claude."
        case .localEnv: "local."
        }
        return L10n.checkIDs.filter { $0.hasPrefix(prefix) }.sorted()
    }
}

struct CheckAlertManager: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: AppViewModel
    private var selection = State<String?>(initialValue: nil)
    private var customizedOnly = State(initialValue: false)

    init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    var body: some View {
        if let id = selection.wrappedValue {
            CheckAlertEditor(viewModel: viewModel, id: id) {
                selection.wrappedValue = nil
                if viewModel.settings.checkAlerts.isEmpty { customizedOnly.wrappedValue = false }
            }
        } else {
            list
        }
    }

    private var list: some View {
        let rules = viewModel.settings.checkAlerts
        return VStack(alignment: .leading, spacing: 12) {
            Label(L10n.text("alerts.title"), systemImage: "bell.badge")
                .font(.system(size: 17, weight: .semibold))
            Picker(L10n.text("alerts.title"), selection: customizedOnly.projectedValue) {
                Text(L10n.text("alerts.all", L10n.checkIDs.count)).tag(false)
                Text(L10n.text("alerts.custom", rules.count)).tag(true).disabled(rules.isEmpty)
            }
            .labelsHidden().pickerStyle(.segmented)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(CheckCategory.allCases) { category in
                        let ids = category.alertIDs.filter { !customizedOnly.wrappedValue || rules[$0] != nil }
                        if !ids.isEmpty {
                            Label(category.displayName, systemImage: category.symbolName)
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(Color.ssSecondary)
                                .padding(.top, 12).padding(.bottom, 5)
                                .accessibilityAddTraits(.isHeader)
                            ForEach(ids, id: \.self) { id in
                                Divider()
                                Button { selection.wrappedValue = id } label: {
                                    HStack(spacing: 10) {
                                        Image(systemName: rules[id] == nil ? "bell" : "bell.fill")
                                            .foregroundStyle(rules[id] == nil ? Color.ssMuted : Color.ssAccent)
                                            .accessibilityHidden(true)
                                        VStack(alignment: .leading, spacing: 3) {
                                            Text(L10n.text("probe.\(id).title"))
                                                .foregroundStyle(Color.ssPrimary)
                                            if let rule = rules[id] {
                                                Text(summary(rule)).foregroundStyle(Color.ssSecondary).font(.callout)
                                            }
                                        }.fixedSize(horizontal: false, vertical: true)
                                        Spacer(minLength: 4)
                                        Image(systemName: "chevron.right").foregroundStyle(Color.ssMuted)
                                            .accessibilityHidden(true)
                                    }
                                    .frame(minHeight: 34).padding(.vertical, 2)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .help(L10n.text("alerts.edit"))
                                .disabled(!viewModel.canEditCheckAlerts)
                            }
                        }
                    }
                }
                .padding(.horizontal, 12).padding(.bottom, 4)
            }
            .frame(height: 305)
            .background(Color.ssSurface, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).stroke(Color.ssLine))
            HStack {
                Spacer()
                Button(L10n.text("alerts.done")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(22).frame(width: 540)
    }

    private func summary(_ rule: CheckAlertRule) -> String {
        var parts: [String] = []
        for (status, action) in [(CheckStatus.warn, rule.warn), (.info, rule.info), (.fail, rule.fail)] {
            if action != .normal {
                parts.append(status.displayName + " · " + L10n.text(action == .pin ? "alerts.pin" : "alerts.mute"))
            }
        }
        if let limit = rule.overMS { parts.append("> \(limit) ms · " + L10n.text("alerts.pin")) }
        return parts.joined(separator: "     ")
    }
}
