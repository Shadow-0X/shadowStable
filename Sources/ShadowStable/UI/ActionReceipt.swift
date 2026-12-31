import SwiftUI

struct ActionReceipt: View {
    let viewModel: AppViewModel
    let record: GuardActionRecord
    private var showingDetails = State(initialValue: false)

    init(viewModel: AppViewModel, record: GuardActionRecord) {
        self.viewModel = viewModel
        self.record = record
    }

    // Signal delivery is recorded on the action. Only its own observation can confirm exits.
    private var observation: GuardObservation? {
        guard let current = viewModel.lastGuardObservation, current.actionID == record.id else { return nil }
        return current
    }

    private var hasFailures: Bool { !record.failedApps.isEmpty }
    private var hasSignals: Bool { !record.terminatedApps.isEmpty }

    private var allSentConfirmed: Bool {
        guard let observation, observation.sentCount > 0 else { return false }
        return observation.confirmedCount == observation.sentCount
    }

    private var summary: String {
        var parts: [String] = []
        if hasFailures {
            parts.append(L10n.text("ui.receipt.failedCount", record.failedApps.count))
        }
        if hasSignals {
            if let observation {
                let remaining = observation.sentCount - observation.confirmedCount
                if allSentConfirmed {
                    parts.append(L10n.text("ui.receipt.confirmed", observation.confirmedCount))
                } else if observation.finished {
                    parts.append(L10n.text("ui.receipt.unconfirmed", remaining))
                } else {
                    parts.append(L10n.text("ui.receipt.pending", remaining))
                }
            } else {
                parts.append(L10n.text("ui.receipt.unverified"))
            }
        }
        return parts.isEmpty ? L10n.text("ui.receipt.noSignal") : parts.joined(separator: " · ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            SurfaceCard(padding: 16) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 8) {
                        Image(systemName: allSentConfirmed && !hasFailures ? "checkmark.circle" : "exclamationmark.triangle")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(hasFailures ? Color.ssRisk : allSentConfirmed ? Color.ssOK : Color.ssWarning)
                            .accessibilityHidden(true)
                        Text(summary)
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(hasFailures ? Color.ssRisk : Color.ssPrimary)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 0)
                        Button {
                            showingDetails.wrappedValue = true
                        } label: {
                            Label(L10n.text("ui.receipt.details"), systemImage: "chevron.right")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(Color.ssAccent)
                                .frame(minHeight: 28)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .fixedSize()
                    }
                    names
                    timeline.padding(.top, 7)
                }
            }
        }
        .monospacedDigit()
        .sheet(isPresented: showingDetails.projectedValue) { details }
        .onChange(of: record.id) { showingDetails.wrappedValue = false }
    }

    private var header: some View {
        HStack(spacing: 9) {
            Text(L10n.text("ui.receipt.recent"))
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(Color.ssPrimary)
                .fixedSize()
                .accessibilityAddTraits(.isHeader)
            Text(UIFormatters.shortTime(record.timestamp) + " · " + L10n.serviceText(record.reason))
                .font(.system(size: 12))
                .foregroundStyle(Color.ssSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .help(UIFormatters.fullTimestamp(record.timestamp) + " · " + L10n.serviceText(record.reason))
            Spacer(minLength: 0)
            Button {
                guard viewModel.lastGuardAction?.id == record.id else { return }
                viewModel.dismissLastGuardAction()
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Color.ssMuted)
                    .frame(width: 28, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(L10n.text("ui.receipt.dismiss"))
            .help(L10n.text("ui.receipt.dismiss"))
        }
    }

    private var names: some View {
        FlowLayout(horizontalSpacing: 22, verticalSpacing: 7) {
            if hasFailures {
                nameGroup(L10n.text("ui.receipt.failed"), record.failedSummary, color: .ssRisk)
            }
            if hasSignals {
                nameGroup(L10n.text("ui.receipt.sent"), record.terminatedSummary, color: .ssPrimary)
            }
        }
    }

    private func nameGroup(_ label: String, _ names: String, color: Color) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(Color.ssSecondary)
                .fixedSize()
            Text(names)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(color)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }

    private var timeline: some View {
        HStack(alignment: .top, spacing: 12) {
            if let observation {
                stage("scope", title: record.trigger == .launchGate
                      ? L10n.text("ui.receipt.gate") : L10n.text("ui.receipt.decision"),
                      value: L10n.text("ui.receipt.elapsed", observation.decisionMS))
            } else {
                stage("scope", title: L10n.text("history.trigger"), value: record.trigger.displayName)
            }
            stage("paperplane", title: L10n.text("ui.receipt.sentCount", record.terminatedApps.count),
                  value: observation?.signalMS.map { L10n.text("ui.receipt.elapsed", $0) } ?? "—")
            if let observation, hasSignals {
                let status = observation.finished ? L10n.text("ui.receipt.finished") : L10n.text("ui.receipt.waiting")
                stage(allSentConfirmed ? "checkmark.circle" : "clock",
                      title: L10n.text("ui.receipt.confirmed", observation.confirmedCount),
                      value: observation.exitMS.map { L10n.text("ui.receipt.elapsed", $0) } ?? status,
                      tint: allSentConfirmed ? .ssOK : .ssWarning, last: true)
            } else {
                stage("questionmark.circle", title: L10n.text("ui.receipt.noCheck"),
                      value: hasSignals ? L10n.text("ui.receipt.noObservation") : L10n.text("ui.receipt.noSignal"),
                      tint: hasSignals ? .ssWarning : .ssSecondary, last: true)
            }
        }
        .help(observation == nil ? L10n.text("ui.receipt.noObservation") : L10n.text("ui.receipt.timing"))
    }

    private func stage(_ icon: String, title: String, value: String, tint: Color = .ssSecondary,
                       last: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: icon)
                    .font(.system(size: 15, weight: .medium))
                    .frame(width: 17)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                    .fixedSize(horizontal: false, vertical: true)
                    .layoutPriority(1)
                if !last {
                    Rectangle().fill(Color.ssLine)
                        .frame(height: 1)
                        .accessibilityHidden(true)
                }
            }
            .foregroundStyle(tint)
            Text(value)
                .font(.system(size: 12))
                .foregroundStyle(Color.ssSecondary)
                .padding(.leading, 25)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L10n.text("ui.receipt.title"))
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text(UIFormatters.fullTimestamp(record.timestamp) + " · " + record.trigger.displayName)
                        .monospacedDigit()
                        .foregroundStyle(Color.ssSecondary)
                    Text(L10n.serviceText(record.reason))
                    Divider()
                    Text(summary)
                        .font(.headline)
                        .foregroundStyle(hasFailures ? Color.ssRisk : Color.ssPrimary)
                    if hasFailures {
                        Text(L10n.text("note.failed", record.failedSummary))
                            .foregroundStyle(Color.ssRisk)
                        Text(L10n.text("notice.permissions"))
                    }
                    if hasSignals {
                        Text(L10n.text("event.closed", record.terminatedSummary))
                    }
                    Divider()
                    if let text = L10n.guardObservation(observation, for: record.id) {
                        Text(text).monospacedDigit()
                        Text(L10n.text("ui.receipt.timing"))
                            .foregroundStyle(Color.ssSecondary)
                        if hasSignals {
                            Text(L10n.text("ui.receipt.scope"))
                                .foregroundStyle(Color.ssSecondary)
                        }
                    } else {
                        Text(L10n.text("ui.receipt.noObservation"))
                    }
                    Text(L10n.text("receipts.evidence"))
                        .foregroundStyle(Color.ssSecondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            }
            .frame(height: 320)
            HStack {
                Spacer()
                Button(L10n.text("ui.receipt.close")) { showingDetails.wrappedValue = false }
                    .controlSize(.large)
                    .keyboardShortcut(.cancelAction)
            }
        }
        .padding(22)
        .frame(width: 520)
    }
}
