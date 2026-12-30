import SwiftUI

struct CheckGroups: View {
    @Bindable var viewModel: AppViewModel
    let report: StabilityReport
    private var editing = State<CheckItemResult?>(initialValue: nil)

    init(viewModel: AppViewModel, report: StabilityReport) {
        self.viewModel = viewModel
        self.report = report
    }

    var body: some View {
        // A new report reopens failed categories. Individual check disclosures
        // keep their existing selection in the view model across reports.
        CheckGroupList(viewModel: viewModel, checks: report.checks) { editing.wrappedValue = $0 }
            .id(report.id)
            .sheet(item: editing.projectedValue) { item in
                CheckAlertEditor(viewModel: viewModel, id: item.id)
            }
    }
}

private struct CheckGroup: Identifiable {
    let category: CheckCategory
    let items: [CheckItemResult]

    var id: CheckCategory { category }
    var severity: Int { items.first?.status.severityRank ?? -1 }

    init(category: CheckCategory, items: [CheckItemResult]) {
        self.category = category
        self.items = items.sorted { $0.status.severityRank > $1.status.severityRank }
    }
}

private struct CheckGroupList: View {
    @Bindable var viewModel: AppViewModel
    let checks: [CheckItemResult]
    let edit: (CheckItemResult) -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private var overrides = State(initialValue: [CheckCategory: Bool]())
    private var revealed = State(initialValue: Set<CheckCategory>())

    init(viewModel: AppViewModel, checks: [CheckItemResult],
         edit: @escaping (CheckItemResult) -> Void) {
        self.viewModel = viewModel
        self.checks = checks
        self.edit = edit
    }

    private func action(_ item: CheckItemResult) -> CheckAlertRule.Action {
        viewModel.settings.checkAlerts[item.id]?.action(for: item) ?? .normal
    }

    private var groups: [CheckGroup] {
        let items = Dictionary(grouping: checks, by: \.category)
        return CheckCategory.allCases.map {
            CheckGroup(category: $0, items: items[$0] ?? [])
        }.sorted { $0.severity > $1.severity }
    }

    private func isOpen(_ group: CheckGroup) -> Bool {
        if revealed.wrappedValue.contains(group.category) { return true }
        return overrides.wrappedValue[group.category] ?? group.items.contains { $0.status == .fail && action($0) != .mute }
    }

    var body: some View {
        let sections = groups
        let populated = sections.filter { !$0.items.isEmpty }
        let mutedCount = checks.filter { action($0) == .mute }.count
        let mutedGroups = Set(sections.filter { $0.items.contains { action($0) == .mute } }.map(\.category))
        let showingAll = mutedGroups.isSubset(of: revealed.wrappedValue)
        let pinned = checks.filter { action($0) == .pin }
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Text(L10n.text("overview.details", checks.count))
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Color.ssPrimary)
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                if populated.contains(where: { !isOpen($0) }) {
                    toggleAll(populated, expand: true)
                }
                if populated.contains(where: { isOpen($0) }) {
                    toggleAll(populated, expand: false)
                }
            }

            if !pinned.isEmpty {
                FlowLayout(horizontalSpacing: 12, verticalSpacing: 6) {
                    ForEach(pinned) { item in
                        Button { edit(item) } label: {
                            Label(pinnedTitle(item), systemImage: "bell.fill")
                                .font(.system(size: 12, weight: .medium))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .buttonStyle(.bordered)
                        .tint(.ssWarning)
                        .disabled(!viewModel.canEditCheckAlerts)
                        .help(L10n.text("alerts.edit"))
                    }
                }
            }
            if mutedCount > 0 {
                Button {
                    // Temporarily reveal matching rows without overwriting manual disclosures.
                    revealed.wrappedValue = showingAll ? [] : mutedGroups
                } label: {
                    Label(L10n.text(showingAll ? "alerts.hide" : "alerts.show", mutedCount),
                          systemImage: "bell.slash")
                        .fixedSize(horizontal: false, vertical: true)
                }
                .buttonStyle(.link)
            }

            SurfaceCard(padding: 0) {
                VStack(alignment: .leading, spacing: 0) {
                    if !checks.isEmpty {
                        summary(sections)
                            .padding(.vertical, 10)
                        Divider()
                    }
                    ForEach(sections) { group in
                        if group.id != sections.first?.id { Divider() }
                        categoryRow(group)
                    }
                }
                .padding(.horizontal, 14)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func pinnedTitle(_ item: CheckItemResult) -> String {
        let title = item.displayTitle + " · " + item.status.displayName
        if let time = item.latencyMs, let limit = viewModel.settings.checkAlerts[item.id]?.overMS, time > limit {
            return title + " · \(time) ms > \(limit) ms"
        }
        return title
    }

    private func toggleAll(_ groups: [CheckGroup], expand: Bool) -> some View {
        Button {
            withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.15)) {
                overrides.wrappedValue = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, expand) })
                if !expand { revealed.wrappedValue.removeAll() }
            }
        } label: {
            Text(expand ? L10n.text("ui.checks.expandAll") : L10n.text("ui.checks.collapseAll"))
                .frame(minHeight: 28)
        }
        .buttonStyle(.link)
        .fixedSize()
    }

    private func summary(_ sections: [CheckGroup]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            FlowLayout(horizontalSpacing: 16, verticalSpacing: 6) {
                ForEach(CheckStatus.allCases, id: \.self) { status in
                    let count = checks.lazy.filter { $0.status == status }.count
                    Label("\(status.displayName) \(count)", systemImage: status.symbolName)
                        .font(.system(size: 12, weight: .medium).monospacedDigit())
                        .foregroundStyle(count == 0 ? Color.ssMuted : status.color)
                        .fixedSize()
                }
            }
            // Draw one segment per actual check, in the same order as the rows.
            // Empty groups add neither placeholders nor implicit successes.
            HStack(spacing: 4) {
                ForEach(sections.flatMap(\.items)) { item in
                    let muted = action(item) == .mute
                    VStack(spacing: 4) {
                        Image(systemName: muted ? "bell.slash.fill" : item.status.symbolName)
                            .font(.system(size: 11, weight: .semibold))
                        Capsule().frame(height: 4)
                    }
                    .foregroundStyle(muted ? Color.ssMuted : item.status.color)
                    .frame(maxWidth: .infinity)
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(item.displayTitle)
                    .accessibilityValue(item.status.displayName)
                    .help("\(item.displayTitle) · \(item.status.displayName) · \(item.displayValue)")
                }
            }
        }
    }

    private func categoryRow(_ group: CheckGroup) -> some View {
        let expanded = isOpen(group)
        return VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.15)) {
                    revealed.wrappedValue.remove(group.id)
                    overrides.wrappedValue[group.id] = !expanded
                }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: group.category.symbolName)
                        .frame(width: 18)
                        .foregroundStyle(Color.ssAccent)
                        .accessibilityHidden(true)
                    Text(group.category.displayName)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(Color.ssPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 4)
                    if group.items.isEmpty {
                        Text(L10n.text("ui.checks.missing"))
                            .foregroundStyle(Color.ssSecondary)
                    } else {
                        ForEach([CheckStatus.fail, .warn, .pass, .info], id: \.self) { status in
                            let count = group.items.lazy.filter { $0.status == status }.count
                            if count > 0 {
                                HStack(spacing: 4) {
                                    Image(systemName: status.symbolName)
                                    Text("\(count)").monospacedDigit()
                                }
                                .foregroundStyle(status.color)
                                .accessibilityElement(children: .ignore)
                                .accessibilityLabel("\(status.displayName) \(count)")
                                .fixedSize()
                            }
                        }
                        Image(systemName: expanded ? "chevron.down" : "chevron.right")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(Color.ssMuted)
                            .frame(width: 14)
                            .accessibilityHidden(true)
                    }
                }
                .font(.system(size: 12, weight: .medium))
                .frame(minHeight: 35)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(group.items.isEmpty)
            .accessibilityValue(group.items.isEmpty ? "" : disclosureState(expanded))
            if expanded {
                ForEach(group.items.filter { revealed.wrappedValue.contains(group.id) || action($0) != .mute }) { item in
                    Divider().padding(.leading, 28)
                    checkRow(item)
                }
                if !revealed.wrappedValue.contains(group.id) && group.items.contains(where: { action($0) == .mute }) {
                    Button(L10n.text("alerts.reveal")) { revealed.wrappedValue.insert(group.id) }
                        .buttonStyle(.link).padding(.leading, 28).padding(.vertical, 6)
                }
            }
        }
    }

    private func disclosureState(_ expanded: Bool) -> String {
        expanded ? L10n.text("ui.checks.expanded") : L10n.text("ui.checks.collapsed")
    }

    private func checkRow(_ item: CheckItemResult) -> some View {
        let expanded = viewModel.expandedCheckIDs.contains(item.id)
        return HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Label(item.status.displayName, systemImage: item.status.symbolName)
                        .foregroundStyle(item.status.color)
                        .fixedSize()
                    Text(item.displayTitle)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(Color.ssPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 2)
                    if let latency = item.latencyMs {
                        Text("\(latency) ms")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(Color.ssSecondary)
                            .fixedSize()
                    }
                }
                .frame(minHeight: 28)
                Text(item.displayValue)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .foregroundStyle(Color.ssPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                if expanded && !item.displayDetail.isEmpty {
                    if item.id == WarningCheck.core.rawValue,
                       viewModel.warningNotes.contains(where: { $0.check == .core }) {
                        Text(L10n.text("review.coreDetail"))
                            .foregroundStyle(Color.ssSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Text(item.displayDetail)
                        .foregroundStyle(Color.ssSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
            }
            if L10n.checkIDs.contains(item.id) {
                Button { edit(item) } label: {
                    Image(systemName: action(item) == .mute ? "bell.slash" :
                          (viewModel.settings.checkAlerts[item.id] == nil ? "bell" : "bell.fill"))
                        .frame(width: 28, height: 28).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(Color.ssAccent)
                .disabled(!viewModel.canEditCheckAlerts)
                .help(L10n.text("alerts.edit"))
                .accessibilityLabel(item.displayTitle + " · " + L10n.text("alerts.edit"))
            }
            if !item.displayDetail.isEmpty {
                Button {
                    withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.15)) {
                        if expanded {
                            viewModel.expandedCheckIDs.remove(item.id)
                        } else {
                            viewModel.expandedCheckIDs.insert(item.id)
                        }
                    }
                } label: {
                    Image(systemName: expanded ? "chevron.up" : "chevron.down")
                        .frame(width: 28, height: 28)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(Color.ssAccent)
                .help(L10n.text("overview.detail"))
                .accessibilityLabel(item.displayTitle + " · " + L10n.text("overview.detail"))
                .accessibilityValue(disclosureState(expanded))
            }
            Menu { copyActions(item) } label: {
                Image(systemName: "ellipsis.circle")
                    .frame(width: 28, height: 28)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .frame(width: 28, height: 28)
            .accessibilityLabel(L10n.text("ui.checks.copy", item.displayTitle))
        }
        .font(.system(size: 12))
        .padding(.leading, 28)
        .padding(.vertical, 9)
        .contextMenu { copyActions(item) }
    }

    @ViewBuilder
    private func copyActions(_ item: CheckItemResult) -> some View {
        Button(L10n.text("overview.copyValue")) {
            viewModel.copyToClipboard(item.displayValue, label: item.displayTitle)
        }
        if !item.displayDetail.isEmpty {
            Button(L10n.text("overview.copyDetails")) {
                viewModel.copyToClipboard("\(item.displayTitle): \(item.displayValue) — \(item.displayDetail)", label: L10n.text("overview.detail"))
            }
        }
    }
}

struct CheckAlertEditor: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable private var viewModel: AppViewModel
    let id: String
    private let onClose: (() -> Void)?
    private var draft: State<CheckAlertRule>
    private var limit: State<String>
    private var saving = State(initialValue: false)
    private var failed = State(initialValue: false)

    init(viewModel: AppViewModel, id: String, onClose: (() -> Void)? = nil) {
        self.viewModel = viewModel
        self.id = id
        self.onClose = onClose
        let rule = viewModel.settings.checkAlerts[id] ?? .init()
        draft = State(initialValue: rule)
        limit = State(initialValue: CheckAlertRule.supportsDuration(id) ? (rule.overMS.map(String.init) ?? "") : "")
    }

    private func close() {
        if let onClose { onClose() } else { dismiss() }
    }

    private func save() {
        guard !saving.wrappedValue, let edited else { return }
        failed.wrappedValue = false
        saving.wrappedValue = true
        let task = viewModel.setCheckAlert(edited, for: id)
        Task {
            let success = await task?.value == true
            saving.wrappedValue = false
            if success { close() } else { failed.wrappedValue = true }
        }
    }

    private var edited: CheckAlertRule? {
        var result = draft.wrappedValue
        let text = limit.wrappedValue.trimmingCharacters(in: .whitespaces)
        result.overMS = Int(text)
        guard text.isEmpty || result.overMS != nil, result.valid else { return nil }
        return result
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(L10n.text("probe.\(id).title"), systemImage: "bell")
                .font(.system(size: 17, weight: .semibold))
                .fixedSize(horizontal: false, vertical: true)
            Text(L10n.text("alerts.boundary")).foregroundStyle(Color.ssSecondary)
                .fixedSize(horizontal: false, vertical: true)
            if id == "claude.dependencies" || id == "dns.udp_stun_leak" {
                Text(L10n.text(id == "claude.dependencies" ? "alerts.core" : "alerts.udp"))
                    .foregroundStyle(Color.ssSecondary).fixedSize(horizontal: false, vertical: true)
            }
            Grid(horizontalSpacing: 16, verticalSpacing: 10) {
                row(.warn, draft.projectedValue.warn)
                row(.info, draft.projectedValue.info)
                row(.fail, draft.projectedValue.fail)
            }
            if CheckAlertRule.supportsDuration(id) {
                Divider()
                HStack {
                    Text(L10n.text("alerts.limit"))
                    Spacer()
                    TextField("1–60000", text: limit.projectedValue)
                        .frame(width: 105).monospacedDigit()
                        .accessibilityLabel(L10n.text("alerts.limit"))
                    Text("ms")
                }
                Text(L10n.text("alerts.limitHint")).font(.callout)
                    .foregroundStyle(edited == nil ? Color.ssWarning : Color.ssSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else if viewModel.settings.checkAlerts[id]?.overMS != nil {
                SettingsIssue(message: L10n.text("alerts.noDuration"), tint: .ssWarning)
            }
            if failed.wrappedValue { SettingsIssue(message: L10n.text("alerts.failed")) }
            HStack {
                Button(L10n.text("guard.reset")) {
                    draft.wrappedValue = CheckAlertRule()
                    limit.wrappedValue = ""
                }
                Spacer()
                if saving.wrappedValue { ProgressView().controlSize(.small) }
                Button(L10n.text("action.cancel"), action: close).keyboardShortcut(.cancelAction)
                Button(L10n.text("action.save"), action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(edited == nil || edited == (viewModel.settings.checkAlerts[id] ?? .init()) ||
                              !viewModel.canEditCheckAlerts)
            }
        }
        .padding(24).frame(width: 510)
        .disabled(saving.wrappedValue)
        .interactiveDismissDisabled(saving.wrappedValue)
    }

    private func row(_ status: CheckStatus, _ action: Binding<CheckAlertRule.Action>) -> some View {
        GridRow {
            Label(status.displayName, systemImage: status.symbolName)
                .foregroundStyle(status.color).fixedSize().gridColumnAlignment(.leading)
            Picker(status.displayName, selection: action) {
                Text(L10n.text("alerts.normal")).tag(CheckAlertRule.Action.normal)
                Text(L10n.text("alerts.mute")).tag(CheckAlertRule.Action.mute)
                Text(L10n.text("alerts.pin")).tag(CheckAlertRule.Action.pin)
            }
            .pickerStyle(.segmented).labelsHidden()
        }
    }
}
