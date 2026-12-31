import SwiftUI

struct ReceiptHistory: View {
    let viewModel: AppViewModel
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(L10n.text("receipts.title")).font(.title2.bold())
                Spacer()
                Button(L10n.text("ui.receipt.close"), action: close).keyboardShortcut(.cancelAction)
            }
            Text(L10n.text("receipts.scope", GuardReceipt.limit))
                .foregroundStyle(Color.ssSecondary).font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 12) {
                    ForEach(viewModel.guardReceipts) { item in
                        ReceiptDetails(receipt: item)
                        Divider()
                    }
                }
            }
        }
        .padding(22).frame(width: 530, height: 445)
    }
}

struct ReceiptDetails: View {
    let receipt: GuardReceipt

    private var cause: String {
        switch receipt.reason {
        case .address: L10n.text("receipts.address")
        case .region: L10n.text("receipts.region")
        case .risk: L10n.text("receipts.riskRule")
        case .disconnect: L10n.text("ui.menu.disconnect")
        case .pathLost: L10n.text("reason.local")
        case .relaunch: L10n.text("receipts.gate")
        case .manual: L10n.text("receipts.manual")
        }
    }

    var outcome: String {
        var parts = [L10n.text("ui.receipt.sentCount", receipt.sent)]
        if receipt.failed > 0 { parts.append(L10n.text("ui.receipt.failedCount", receipt.failed)) }
        if receipt.confirmed > 0 { parts.append(L10n.text("ui.receipt.confirmed", receipt.confirmed)) }
        if receipt.sent > receipt.confirmed {
            if receipt.decisionMS == nil {
                parts.append(L10n.text("ui.receipt.noCheck"))
            } else {
                parts.append(L10n.text("ui.receipt.unconfirmed", receipt.sent - receipt.confirmed))
                parts.append(L10n.text(receipt.hasFinalObservation ? "ui.receipt.finished" : "receipts.noResult"))
            }
        }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        DisclosureGroup {
            VStack(alignment: .leading, spacing: 7) {
                Text(receipt.trigger.displayName).foregroundStyle(Color.ssSecondary)
                stage(receipt.reason == .manual ? "receipts.command" : "ui.receipt.decision",
                      receipt.decisionAt, receipt.decisionMS)
                stage("receipts.request", receipt.requestAt, receipt.requestMS)
                if let exit = receipt.confirmedAt { stage("receipts.exit", exit, receipt.exitMS) }
                Text(L10n.text(receipt.decisionMS == nil ? "receipts.noOrigin" : "receipts.timing"))
                    .font(.callout).foregroundStyle(Color.ssSecondary)
                Text(L10n.text("receipts.evidence"))
                    .font(.callout).foregroundStyle(Color.ssSecondary)
            }
            .padding(.vertical, 8).textSelection(.enabled)
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                Text(UIFormatters.fullTimestamp(receipt.decisionAt) + " · " + cause).fontWeight(.semibold)
                Text(outcome).foregroundStyle(receipt.failed > 0 ? Color.ssRisk :
                    (receipt.sent > receipt.confirmed ? .ssWarning : .ssSecondary))
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .monospacedDigit()
    }

    private func stage(_ key: String, _ time: Date, _ offset: Int?) -> some View {
        let stamp = time.formatted(.dateTime.hour(.twoDigits(amPM: .omitted))
            .minute().second().secondFraction(.fractional(3)).locale(L10n.locale))
        return StatusValueRow(title: L10n.text(key), value: stamp + (offset.map { "   +\($0) ms" } ?? ""))
    }
}
