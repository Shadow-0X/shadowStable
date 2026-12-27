import SwiftUI

struct ProtectionHealth: View {
    let viewModel: AppViewModel
    @Environment(\.workbenchPreview) private var preview
    private var expanded = State(initialValue: false)

    init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    var body: some View {
        let reading = viewModel.egress.reading
        let status = viewModel.passiveStatus
        let monitoring = status.isRunning && viewModel.settings.passiveMonitoringEnabled
        let settings = viewModel.settings
        DisclosureGroup(isExpanded: expanded.projectedValue) {
            VStack(alignment: .leading, spacing: 9) {
                Divider()
                row("health.monitor", monitoring ? L10n.text("monitor.running", status.intervalMinutes) : L10n.text("monitor.stopped"))
                row("health.auto", settings.autoKillOnAnomalyEnabled ? viewModel.protectionTitle : L10n.text("health.off"))
                row("health.rules", L10n.text("health.ruleCount", viewModel.effectiveRuleNames.count))
                row("health.targets", L10n.text("health.allowed", settings.enabledGuardTargets.count))
                row("health.egress", viewModel.egressLabel)
                if let reading {
                    row("health.observed", UIFormatters.fullTimestamp(reading.at))
                }
                row("health.success", status.lastSuccessfulQuickAt.map(UIFormatters.fullTimestamp) ?? "—")
                row("health.login", viewModel.loginSummary)
                Text(L10n.text("health.hint")).foregroundStyle(Color.ssSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.vertical, 8)
        } label: {
            HStack(spacing: 8) {
                Text(L10n.text("health.title")).fontWeight(.semibold)
                Spacer(minLength: 2)
                if let reading {
                    Text(reading.ip).monospaced().textSelection(.enabled).fixedSize()
                }
                Text(viewModel.egressLabel)
                    .foregroundStyle(viewModel.recheckingEgress ? Color.ssAccent : Color.ssSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.vertical, 10)
        }
        .font(.system(size: 13)).foregroundStyle(Color.ssPrimary)
        .onChange(of: expanded.wrappedValue) { _, open in
            if open && !preview { Task { await viewModel.refreshHealth() } }
        }
    }

    private func row(_ title: String, _ value: String) -> some View {
        StatusValueRow(title: L10n.text(title), value: value)
    }
}

struct StatusValueRow: View {
    let title: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 16) {
            Text(title).foregroundStyle(Color.ssSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Text(value).monospacedDigit().multilineTextAlignment(.trailing)
                .foregroundStyle(Color.ssPrimary)
                .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }
}
