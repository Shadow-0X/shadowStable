import SwiftUI

struct HistoryView: View {
    @Bindable var viewModel: AppViewModel
    @Environment(\.workbenchInset) private var workbenchInset
    @Environment(\.workbenchPreview) private var workbenchPreview
    private var showingStatistics = State(initialValue: false)
    private var showingReceipts = State(initialValue: false)
    private var savingNote = State(initialValue: false)
    private var noteError = State<String?>(initialValue: nil)
    @FocusState private var searching: Bool

    init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    var body: some View {
        let entries = viewModel.filteredHistoryEntries
        VStack(alignment: .leading, spacing: workbenchInset < 25 ? 10 : 14) {
            summary(visibleCount: entries.count)
            filters
            if viewModel.receiptSaveFailed { SettingsIssue(message: L10n.text("receipts.failed")) }
            records(entries)
            footer(visibleCount: entries.count)
        }
        .padding(.horizontal, workbenchInset)
        .padding(.top, workbenchInset < 25 ? 12 : 16)
        .padding(.bottom, workbenchInset < 25 ? 13 : 24)
        .foregroundStyle(Color.ssPrimary)
        .task {
            guard !workbenchPreview else { return }
            await viewModel.refreshPassiveStatus()
        }
        .alert(L10n.text("history.confirm"), isPresented: $viewModel.showClearHistoryConfirmation) {
            Button(L10n.text("action.cancel"), role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button(L10n.text("history.clear"), role: .destructive) {
                Task { await viewModel.clearAllHistory() }
            }
        } message: {
            let total = viewModel.totalRecordsCount
            Text(L10n.text("history.filtered", entries.count, total) + "\n" + L10n.text("history.warning", total)
                 + (viewModel.guardReceipts.isEmpty ? "" : "\n" + L10n.text("receipts.clear")))
        }
        .sheet(isPresented: showingReceipts.projectedValue) {
            ReceiptHistory(viewModel: viewModel) { showingReceipts.wrappedValue = false }
        }
        .sheet(item: $viewModel.editingHistoryEntry) { entry in
            detailSheet(entry)
        }
    }

    private func summary(visibleCount: Int) -> some View {
        HStack(spacing: 8) {
            Text(L10n.text("ui.history.summary", viewModel.totalRecordsCount,
                           viewModel.uniqueIPCount, viewModel.ipChangeEventsCount))
                .font(.system(size: 13))
                .monospacedDigit()
                .foregroundStyle(Color.ssSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                showingStatistics.wrappedValue.toggle()
            } label: {
                Image(systemName: "info.circle")
                    .frame(width: 28, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(Color.ssSecondary)
            .help(L10n.text("ui.history.statistics"))
            .accessibilityLabel(L10n.text("ui.history.statistics"))
            .popover(isPresented: showingStatistics.projectedValue) {
                ViewThatFits(in: .vertical) {
                    statistics.fixedSize(horizontal: false, vertical: true)
                    ScrollView { statistics }
                }
                .frame(maxHeight: 360)
                .frame(width: 340)
            }
            Spacer(minLength: 0)
            if !viewModel.guardReceipts.isEmpty {
                Button { showingReceipts.wrappedValue = true } label: {
                    Label(L10n.text("receipts.title"), systemImage: "clock.arrow.circlepath")
                }
                .controlSize(.large).fixedSize()
            }
            Menu {
                Text(L10n.text("ui.history.exportScope", visibleCount))
                Divider()
                Button(L10n.text("history.csv")) { viewModel.exportHistoryCSV() }
                Button(L10n.text("history.json")) { viewModel.exportHistoryJSON() }
            } label: {
                Label(L10n.text("ui.history.export"), systemImage: "square.and.arrow.up")
            }
            .controlSize(.large)
            .fixedSize()
            .disabled(viewModel.totalRecordsCount == 0)
            Button {
                viewModel.openDataDirectory()
            } label: {
                Image(systemName: "folder")
                    .frame(width: 28, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(Color.ssSecondary)
            .accessibilityLabel(L10n.text("history.folder"))
            .help(L10n.text("history.folder"))
        }
    }

    private var statistics: some View {
        let status = viewModel.passiveStatus
        return VStack(alignment: .leading, spacing: 8) {
            Text(L10n.text("ui.history.statistics")).font(.headline)
            Text(L10n.text("history.count", viewModel.totalRecordsCount))
            Text(L10n.text("history.sources", viewModel.activeRecordsCount, viewModel.passiveRecordsCount))
            Text(viewModel.settings.hasBaselineIPs
                 ? L10n.text("overview.list", viewModel.settings.allBaselineIPs.joined(separator: ", "))
                 : L10n.text("history.noBaseline"))
            Text(viewModel.ipChangeEventsCount == 0 ? L10n.text("history.stable") : L10n.text("history.changed"))
            Divider()
            Text(status.isRunning ? L10n.text("history.monitor") : L10n.text("monitor.paused"))
                .font(.headline)
            if status.isRunning {
                Text(L10n.text("history.interval", status.intervalMinutes))
            }
            if let ip = status.lastQuickIP {
                Text([ip, status.lastQuickColo].compactMap { $0 }.joined(separator: " · "))
                    .monospaced()
            } else {
                Text(status.isRunning ? L10n.text("history.waiting") : L10n.text("history.enable"))
            }
            if let checkedAt = status.lastQuickCheckAt {
                Text(L10n.text("history.last", UIFormatters.fullTimestamp(checkedAt),
                               status.networkSatisfied ? L10n.text("network.online") : L10n.text("network.offline")))
            } else {
                Text(L10n.text("history.schedule"))
            }
        }
        .font(.system(size: 13))
        .textSelection(.enabled)
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: - Filters

    private var filters: some View {
        HStack(spacing: 12) {
            ViewThatFits(in: .horizontal) {
                sourcePicker.pickerStyle(.segmented).fixedSize()
                sourcePicker.pickerStyle(.menu).fixedSize()
            }
            .layoutPriority(1)
            if viewModel.settings.hasBaselineIPs || viewModel.hasBaselineMismatchesInHistory
                || viewModel.historyBaselineMismatchOnly {
                Toggle(L10n.text("ui.history.onlyMismatch"), isOn: $viewModel.historyBaselineMismatchOnly)
                    .toggleStyle(.checkbox)
                    .font(.system(size: 12))
                    .fixedSize()
                    .frame(minHeight: 28)
                    .accessibilityLabel(L10n.text("history.onlyMismatch"))
            }
            Spacer(minLength: 0)
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(Color.ssSecondary)
                    .accessibilityHidden(true)
                TextField(L10n.text("ui.history.search"), text: $viewModel.historySearchText)
                    .textFieldStyle(.plain)
                    .focused($searching)
                    .accessibilityLabel(L10n.text("history.search"))
                    .help(L10n.text("history.search"))
                if !viewModel.historySearchText.isEmpty {
                    Button {
                        viewModel.historySearchText = ""
                        searching = true
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(Color.ssSecondary)
                            .frame(width: 28, height: 28)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(L10n.text("ui.history.cancelSearch"))
                }
            }
            .font(.system(size: 12))
            .padding(.leading, 9)
            .padding(.trailing, viewModel.historySearchText.isEmpty ? 8 : 0)
            .frame(minWidth: 165, maxWidth: 215, minHeight: 29)
            .background(Color.ssSurface, in: RoundedRectangle(cornerRadius: 7))
            .overlay {
                RoundedRectangle(cornerRadius: 7)
                    .strokeBorder(searching ? Color.ssAccent : Color.ssLine, lineWidth: searching ? 1.5 : 1)
            }
        }
    }

    private var sourcePicker: some View {
        Picker(L10n.text("history.filter"), selection: $viewModel.historyFilterMode) {
            Text(HistoryFilterMode.all.title).tag(HistoryFilterMode.all)
            Text(L10n.text("ui.history.active")).tag(HistoryFilterMode.activeOnly)
            Text(L10n.text("ui.history.passive")).tag(HistoryFilterMode.passiveOnly)
            Text(L10n.text("ui.history.changed")).tag(HistoryFilterMode.changedOnly)
        }
        .labelsHidden()
        .accessibilityLabel(L10n.text("history.filter"))
    }

    private func footer(visibleCount: Int) -> some View {
        HStack(spacing: 12) {
            Text(L10n.text("history.filtered", visibleCount, viewModel.totalRecordsCount))
                .monospacedDigit()
                .foregroundStyle(Color.ssSecondary)
            Button {
                viewModel.resetHistoryFilters()
            } label: {
                Text(L10n.text("history.reset"))
                    .foregroundStyle(Color.ssAccent)
                    .frame(minHeight: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!viewModel.hasActiveHistoryFilters)
            Spacer()
            Button(role: .destructive) {
                viewModel.showClearHistoryConfirmation = true
            } label: {
                Text(L10n.text("ui.history.clear"))
                    .foregroundStyle(Color.ssRisk)
                    .frame(minHeight: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!viewModel.canClearHistory)
        }
        .font(.system(size: 12))
    }

    // MARK: - Records

    private func records(_ entries: [IPHistoryEntry]) -> some View {
        GeometryReader { bounds in
            let width = bounds.size.width
            VStack(spacing: 0) {
                HStack(spacing: 0) {
                    Text(L10n.text("history.time")).column(width * 0.19)
                    Text(L10n.text("ui.history.ip")).column(width * 0.24)
                    Text(L10n.text("ui.history.location")).column(width * 0.19)
                    Text(L10n.text("ui.history.result")).column(width * 0.21)
                    Text(L10n.text("history.note")).column(width * 0.17)
                }
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(Color.ssSecondary)
                .padding(.vertical, 9)
                .background(Color.ssSurface)
                .accessibilityAddTraits(.isHeader)
                Rectangle().fill(Color.ssLine).frame(height: 1)
                if entries.isEmpty {
                    emptyState
                } else {
                    ScrollView {
                        LazyVStack(spacing: 0) {
                            ForEach(entries) { entry in
                                record(entry, width: width)
                            }
                        }
                    }
                }
            }
        }
    }

    private func record(_ entry: IPHistoryEntry, width: CGFloat) -> some View {
        let timestamp = UIFormatters.fullTimestamp(entry.timestamp)
        let ip = entry.ipv4 ?? L10n.text("history.unavailable")
        let location = place(entry)
        let result = entry.ignoredWarningCount.map { L10n.text("ui.menu.mutedCount", $0) } ?? verdict(entry)
        let comparison = baselineComparison(entry)
        let flags = entry.flagSummary
        let score = entry.riskLabel.map { L10n.text("ui.history.riskLabel") + " · " + $0 }
        let note = entry.previewNote ?? ""
        let repeatsResult = flags.map {
            note == L10n.text(entry.verdict == .blocked ? "note.error" : "note.warning", $0)
        } ?? false
        return Button {
            openDetails(entry)
        } label: {
            HStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(UIFormatters.shortTime(entry.timestamp))
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(Color.ssPrimary)
                    Text(entry.trigger.label(ipChanged: entry.ipChangedFromPrevious))
                    Text(UIFormatters.shortDate(entry.timestamp))
                }
                .monospacedDigit()
                .column(width * 0.19)
                .help(timestamp + " · " + entry.trigger.label(ipChanged: entry.ipChangedFromPrevious))

                VStack(alignment: .leading, spacing: 3) {
                    Text(ip)
                        .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                        .foregroundStyle(Color.ssAccent)
                    Text(comparison)
                        .foregroundStyle(entry.matchesBaseline == false ? Color.ssRisk : Color.ssSecondary)
                    if entry.ipChangedFromPrevious {
                        Label(L10n.text("history.ipChanged"), systemImage: "arrow.left.arrow.right")
                            .foregroundStyle(Color.ssWarning)
                    }
                }
                .column(width * 0.24)
                .help(L10n.text("ui.history.details") + " · " + ip)

                VStack(alignment: .leading, spacing: 3) {
                    Text(location)
                        .font(.system(size: 13))
                        .foregroundStyle(Color.ssPrimary)
                    if entry.asn != nil || entry.org != nil {
                        preview(network(entry), fallback: entry.asn ?? L10n.text("ui.history.details"), alignment: .topLeading)
                    }
                }
                .column(width * 0.19)
                .help(location + "\n" + network(entry))

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 5) {
                        Image(systemName: entry.ignoredWarningCount == nil ? entry.verdict.symbolName : "bell.slash")
                        Text(result).font(.system(size: 12, weight: .medium))
                    }
                    .foregroundStyle(entry.ignoredWarningCount == nil ? verdictColor(entry.verdict) : Color.ssSecondary)
                    if let hosts = entry.failedCoreHosts, let first = hosts.first {
                        Text(first + (hosts.count > 1 ? " +\(hosts.count - 1)" : ""))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let detail = flags ?? entry.riskLabel {
                        Text(detail).fixedSize(horizontal: false, vertical: true)
                    }
                    ForEach(entry.warningReviews ?? [], id: \.check) { review in
                        Text(review.displayLine)
                            .foregroundStyle(review.status == .fail ? Color.ssRisk : Color.ssSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if receipt(for: entry) != nil {
                        Text(L10n.text("ui.receipt.title")).foregroundStyle(Color.ssAccent)
                    }
                }
                .column(width * 0.21)
                .help([result, entry.failedCoreHosts?.joined(separator: ", "), flags, score]
                    .compactMap { $0 }.joined(separator: " · "))

                HStack(spacing: 5) {
                    Image(systemName: "square.and.pencil")
                    if note.isEmpty {
                        Text(L10n.text("ui.history.add"))
                    } else if repeatsResult {
                        Text(L10n.text("ui.history.viewNote"))
                    } else {
                        preview(note, fallback: L10n.text("ui.history.viewNote"))
                    }
                }
                .font(.system(size: 12))
                .column(width * 0.17)
                .help(note.isEmpty ? L10n.text("history.edit") : note)
            }
            .multilineTextAlignment(.leading)
            .font(.system(size: 11.5))
            .foregroundStyle(Color.ssSecondary)
            .padding(.vertical, 7)
            .contentShape(Rectangle())
        }
        .buttonStyle(HistoryRecordStyle())
        .overlay(alignment: .bottom) { Rectangle().fill(Color.ssLine).frame(height: 1) }
        .accessibilityLabel([timestamp, entry.trigger.label(ipChanged: entry.ipChangedFromPrevious), ip, comparison,
                             entry.ipChangedFromPrevious ? L10n.text("history.ipChanged") : nil,
                             location, network(entry), result, flags, score, repeatsResult ? nil : note]
            .compactMap { $0 }.joined(separator: ", "))
        .accessibilityHint(L10n.text("ui.history.details") + " · " + L10n.text("history.edit"))
        .contextMenu {
            if let address = entry.ipv4 {
                Button(L10n.text("history.copy", address)) {
                    viewModel.copyToClipboard(address, label: "IPv4")
                }
                Button(L10n.text("history.pin", address)) { viewModel.pinBaselineIP(address) }
                Divider()
            }
            Button(L10n.text("history.editMenu")) { openDetails(entry) }
            Divider()
            Button(L10n.text("history.delete"), role: .destructive) {
                viewModel.deleteHistoryEntry(id: entry.id)
            }
        }
    }

    // Keep long user notes and provider names from dominating the list. The
    // row's tooltip, accessibility label and detail sheet retain the full text.
    private func preview(_ text: String, fallback: String, alignment: Alignment = .leading) -> some View {
        ViewThatFits(in: .vertical) {
            Text(text).fixedSize(horizontal: false, vertical: true)
            Text(fallback)
        }
        .frame(maxHeight: 32, alignment: alignment)
    }

    private var emptyState: some View {
        let filtered = viewModel.hasActiveHistoryFilters
        return VStack(spacing: 10) {
            Image(systemName: filtered ? "line.3.horizontal.decrease.circle" : "clock.arrow.circlepath")
                .font(.system(size: 28))
                .foregroundStyle(Color.ssSecondary)
                .accessibilityHidden(true)
            Text(filtered ? L10n.text("history.noResults") : L10n.text("history.empty"))
                .font(.system(size: 15, weight: .medium))
            Text(filtered ? L10n.text("history.noResultsHint") : L10n.text("ui.history.emptyHint"))
                .font(.system(size: 13))
                .foregroundStyle(Color.ssSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 420)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func place(_ entry: IPHistoryEntry) -> String {
        let parts = [entry.location, entry.colo].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? "—" : parts.joined(separator: " · ")
    }

    private func network(_ entry: IPHistoryEntry) -> String {
        [entry.asn, entry.org].compactMap { $0 }.joined(separator: " · ")
    }

    private func baselineComparison(_ entry: IPHistoryEntry) -> String {
        switch entry.matchesBaseline {
        case .some(true): L10n.text("ui.history.matched")
        case .some(false): L10n.text("history.mismatch")
        case nil: L10n.text("ui.history.noComparison")
        }
    }

    private func verdict(_ entry: IPHistoryEntry) -> String {
        switch entry.verdict {
        case .ready: L10n.text("ui.history.passed")
        case .blocked: L10n.text("ui.history.risk")
        case .caution: entry.verdict.shortLabel
        }
    }

    private func verdictColor(_ verdict: OverallVerdict) -> Color {
        switch verdict {
        case .ready: .ssPrimary
        case .caution: .ssWarning
        case .blocked: .ssRisk
        }
    }

    // MARK: - Record details and note editor

    private func openDetails(_ entry: IPHistoryEntry) {
        noteError.wrappedValue = nil
        viewModel.beginEditingNote(entry)
    }

    private func saveNote(for entry: IPHistoryEntry, note: String?) {
        guard !savingNote.wrappedValue else { return }
        savingNote.wrappedValue = true
        noteError.wrappedValue = nil
        Task {
            defer { savingNote.wrappedValue = false }
            do {
                try await viewModel.updateHistoryNote(entryID: entry.id, note: note)
            } catch {
                noteError.wrappedValue = L10n.text("toast.noteFailed", error.localizedDescription)
            }
        }
    }

    private func receipt(for entry: IPHistoryEntry) -> GuardReceipt? {
        guard let id = entry.guardActionID else { return nil }
        return viewModel.guardReceipts.first { $0.id == id }
    }

    private func detailSheet(_ entry: IPHistoryEntry) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(L10n.text("ui.history.details"))
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            Text(UIFormatters.fullTimestamp(entry.timestamp) + " · " + entry.trigger.label(ipChanged: entry.ipChangedFromPrevious))
                .foregroundStyle(Color.ssSecondary)
                .monospacedDigit()
            ScrollView {
                if let receipt = receipt(for: entry) {
                    ReceiptDetails(receipt: receipt)
                    Divider()
                }
                Grid(alignment: .topLeading, horizontalSpacing: 16, verticalSpacing: 9) {
                    detailRow(L10n.text("ui.history.result"), verdict(entry))
                    if let count = entry.ignoredWarningCount {
                        detailRow(L10n.text("alerts.title"), L10n.text("ui.menu.mutedCount", count))
                    }
                    if let flags = entry.flagSummary {
                        detailRow(L10n.text("probe.rep.security_flags.title"), flags)
                    }
                    if let hosts = entry.failedCoreHosts {
                        detailRow(L10n.text("review.failedHosts"), hosts.joined(separator: ", "))
                    }
                    ForEach(entry.warningReviews ?? [], id: \.check) { review in
                        detailRow(L10n.text("review.title"), UIFormatters.shortTime(review.at) + " · " + review.summary)
                    }
                    if let risk = entry.riskLabel { detailRow(L10n.text("ui.history.riskLabel"), risk) }
                    detailRow(L10n.text("ui.history.ip"), [entry.ipv4 ?? L10n.text("history.unavailable"),
                                                            baselineComparison(entry)].joined(separator: " · "))
                    if let baseline = entry.baselineIP {
                        detailRow(L10n.text("ui.history.baseline"), baseline)
                    }
                    if entry.ipChangedFromPrevious {
                        detailRow(L10n.text("history.ipChanged"), L10n.text("ui.history.change"))
                    }
                    if let ipv6 = entry.ipv6 { detailRow("IPv6", ipv6) }
                    detailRow(L10n.text("ui.history.location"), place(entry))
                    if entry.asn != nil || entry.org != nil {
                        detailRow(L10n.text("ui.history.network"), network(entry))
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
            }
            .frame(height: 185)
            if let ip = entry.ipv4 {
                HStack {
                    Button(L10n.text("overview.copy")) { viewModel.copyToClipboard(ip, label: "IPv4") }
                    Button(L10n.text("history.pin", ip)) { viewModel.pinBaselineIP(ip) }
                }
            }
            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.text("history.note")).font(.headline)
                TextField(L10n.text("history.noteHint"), text: $viewModel.visibleHistoryNote, axis: .vertical)
                    .lineLimit(2...4)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel(L10n.text("history.note"))
                if let error = noteError.wrappedValue { SettingsIssue(message: error) }
            }
            HStack {
                if !(entry.note?.isEmpty ?? true) {
                    Button(L10n.text("history.clearNote"), role: .destructive) {
                        saveNote(for: entry, note: nil)
                    }
                }
                Spacer()
                Button(L10n.text("action.cancel")) { viewModel.editingHistoryEntry = nil }
                    .keyboardShortcut(.cancelAction)
                Button(L10n.text("action.save")) {
                    if viewModel.visibleHistoryNote == (entry.displayNote ?? "") {
                        viewModel.editingHistoryEntry = nil
                    } else {
                        saveNote(for: entry, note: viewModel.historyNoteDraft)
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .controlSize(.large)
        .disabled(savingNote.wrappedValue)
        .interactiveDismissDisabled(savingNote.wrappedValue)
        .padding(22)
        .frame(width: 540)
    }

    private func detailRow(_ title: String, _ value: String) -> some View {
        GridRow {
            Text(title).foregroundStyle(Color.ssSecondary)
            Text(value).fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

private extension View {
    func column(_ width: CGFloat) -> some View {
        padding(.horizontal, 6)
            .frame(width: width, alignment: .leading)
    }
}

private struct HistoryRecordStyle: ButtonStyle {
    private var hovering = State(initialValue: false)

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(configuration.isPressed || hovering.wrappedValue ? Color.ssSelection : Color.clear)
            .onHover { hovering.wrappedValue = $0 }
    }
}
