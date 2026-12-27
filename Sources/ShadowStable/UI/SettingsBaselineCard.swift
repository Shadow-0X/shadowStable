import SwiftUI

struct SettingsBaselineCard: View {
    @Bindable var viewModel: AppViewModel
    private var editingBaseline = State(initialValue: false)
    private var editingRanges = State(initialValue: false)

    var body: some View {
        let settings = viewModel.settings
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Text(L10n.text("ui.settings.allowed"))
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Color.ssPrimary)
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                Button {
                    viewModel.manualBaselineInput = settings.baselineIP ?? ""
                    viewModel.baselineInputError = nil
                    editingBaseline.wrappedValue = true
                } label: {
                    Label(L10n.text("ui.settings.edit"), systemImage: "pencil")
                        .frame(minHeight: 28)
                }
                .buttonStyle(.link)
                .sheet(isPresented: editingBaseline.projectedValue) { baselineEditor }
            }
            SettingsPanel {
                SettingsRow(title: L10n.text("ui.settings.primary"), detail: baselineDescription) {
                    Text(settings.baselineIP ?? L10n.text("common.unset"))
                        .font(.system(size: 13, weight: .medium, design: .monospaced))
                        .textSelection(.enabled)
                }
                Divider()
                SettingsRow(
                    title: L10n.text("ui.settings.other"),
                    detail: L10n.text("ui.settings.extraCount", settings.additionalBaselineIPs.count,
                                      settings.allowedCountryCodes.count)
                ) {
                    Button(L10n.text("ui.settings.manage")) {
                        viewModel.allowlistInputError = nil
                        editingRanges.wrappedValue = true
                    }
                    .controlSize(.large)
                    .sheet(isPresented: editingRanges.projectedValue) { rangeEditor }
                }
            }
        }
    }

    // currentIPv4 can come from a full report, a quick check or an older history entry.
    // Keep the observation time with the address, including when editing a new baseline.
    private var recordedAddress: String? {
        guard let ip = viewModel.currentIPv4 else { return nil }
        let timestamp: Date?
        if let report = viewModel.latestReport, report.snapshot.ipv4 != nil {
            timestamp = report.timestamp
        } else if viewModel.passiveStatus.lastQuickIP != nil {
            timestamp = viewModel.passiveStatus.lastQuickCheckAt
        } else {
            timestamp = viewModel.historyEntries.first(where: { $0.ipv4 != nil })?.timestamp
        }
        return L10n.text("ui.settings.observed", timestamp.map(UIFormatters.fullTimestamp) ?? L10n.text("common.unknown"), ip)
    }

    private var baselineDescription: String {
        if let address = recordedAddress, let matches = viewModel.liveMatchesBaseline {
            let result = matches ? L10n.text("ui.settings.matches") : L10n.text("ui.settings.differs")
            return address + " · " + result
        }
        return L10n.text("ui.settings.baselineHint")
    }

    private var baselineEditor: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L10n.text("ui.settings.primary"))
                .font(.system(size: 17, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
            Text(L10n.text("ui.settings.trusted"))
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.text("baseline.manual"))
                TextField(L10n.text("baseline.example"), text: $viewModel.manualBaselineInput)
                    .font(.system(size: 13, design: .monospaced))
                    .accessibilityLabel(L10n.text("baseline.manual"))
                    .onSubmit { saveManualBaseline() }
                if let error = viewModel.baselineInputError { SettingsIssue(message: error) }
            }
            if let address = recordedAddress {
                Divider()
                Text(address)
                    .monospacedDigit()
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Button(L10n.text("ui.settings.useObserved")) {
                    viewModel.pinCurrentIPAsBaseline()
                    editingBaseline.wrappedValue = false
                }
                .disabled(viewModel.settings.baselineIP == viewModel.currentIPv4)
            }
            Divider()
            HStack {
                if viewModel.settings.baselineIP != nil {
                    Button(L10n.text("baseline.clear"), role: .destructive) {
                        viewModel.clearBaselineIP()
                        editingBaseline.wrappedValue = false
                    }
                }
                Spacer()
                Button(L10n.text("action.cancel"), role: .cancel) { editingBaseline.wrappedValue = false }
                    .keyboardShortcut(.cancelAction)
                Button(L10n.text("baseline.save")) { saveManualBaseline() }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.manualBaselineInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .textFieldStyle(.roundedBorder)
        .controlSize(.large)
        .padding(24)
        .frame(width: 530)
        .onChange(of: viewModel.settings.baselineIP) { _, newValue in
            viewModel.manualBaselineInput = newValue ?? ""
            viewModel.baselineInputError = nil
        }
    }

    private func saveManualBaseline() {
        let trimmed = viewModel.manualBaselineInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard UIFormatters.isValidIPv4(trimmed) else {
            viewModel.baselineInputError = L10n.text("baseline.invalid")
            return
        }
        viewModel.baselineInputError = nil
        if viewModel.pinBaselineIP(trimmed) { editingBaseline.wrappedValue = false }
    }

    private var rangeEditor: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(L10n.text("ui.settings.other"))
                .font(.system(size: 17, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text(L10n.text("backup.title"))
                        .fontWeight(.semibold)
                    Text(viewModel.settings.baselineIP == nil
                        ? L10n.text("ui.settings.firstIP") : L10n.text("backup.description"))
                        .font(.system(size: 12))
                        .foregroundStyle(Color.ssSecondary)
                    entry(
                        label: L10n.text("backup.example"), text: $viewModel.additionalBaselineInput,
                        button: L10n.text("backup.add")
                    ) {
                        viewModel.addAdditionalBaselineIP(viewModel.additionalBaselineInput)
                    }
                    if !viewModel.settings.additionalBaselineIPs.isEmpty {
                        FlowLayout {
                            ForEach(viewModel.settings.additionalBaselineIPs, id: \.self) { ip in
                                token(ip, remove: L10n.text("backup.remove", ip)) {
                                    viewModel.removeAdditionalBaselineIP(ip)
                                }
                            }
                        }
                    }
                    Divider()
                    Text(L10n.text("regions.title"))
                        .fontWeight(.semibold)
                    entry(
                        label: L10n.text("regions.example"), text: $viewModel.allowedCountryInput,
                        button: L10n.text("regions.add")
                    ) {
                        viewModel.addAllowedCountryCode(viewModel.allowedCountryInput)
                    }
                    FlowLayout {
                        ForEach(["US", "JP", "SG"], id: \.self) { preset in
                            if !viewModel.settings.allowedCountryCodes.contains(preset) {
                                Button("+ \(preset)") { viewModel.addAllowedCountryCode(preset) }
                                    .accessibilityLabel(L10n.text("regions.add") + " " + preset)
                            }
                        }
                        if viewModel.settings.hasAllowedCountries {
                            Button(L10n.text("regions.clear"), role: .destructive) {
                                viewModel.clearAllowedCountryCodes()
                            }
                        }
                    }
                    FlowLayout {
                        ForEach(viewModel.settings.allowedCountryCodes, id: \.self) { code in
                            token(code, remove: L10n.text("regions.remove", code)) {
                                viewModel.removeAllowedCountryCode(code)
                            }
                        }
                    }
                }
                .padding(4)
            }
            .frame(height: 300)
            Divider()
            HStack {
                if let error = viewModel.allowlistInputError { SettingsIssue(message: error) }
                Spacer()
                Button(L10n.text("ui.settings.done")) { editingRanges.wrappedValue = false }
                    .keyboardShortcut(.cancelAction)
                    .buttonStyle(.borderedProminent)
            }
        }
        .textFieldStyle(.roundedBorder)
        .controlSize(.large)
        .padding(22)
        .frame(width: 550)
    }

    private func entry(label: String, text: Binding<String>, button: String, action: @escaping () -> Void) -> some View {
        HStack {
            TextField(label, text: text)
                .font(.system(size: 13, design: .monospaced))
                .onSubmit(action)
            Button(button, action: action)
                .disabled(text.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    private func token(_ value: String, remove: String, action: @escaping () -> Void) -> some View {
        HStack(spacing: 2) {
            Text(value).font(.system(size: 12, weight: .medium, design: .monospaced))
            Button(action: action) {
                Image(systemName: "xmark.circle")
                    .frame(width: 28, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(remove)
            .help(remove)
        }
        .padding(.leading, 10)
        .background(Color.ssSelection, in: Capsule())
    }
}
