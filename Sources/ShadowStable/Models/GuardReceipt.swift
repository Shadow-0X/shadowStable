import Foundation

/// Minimal on-disk evidence. Never persist process identities, user-entered
/// target names, addresses, or free-form probe details in the receipt file.
struct GuardReceipt: Codable, Identifiable, Equatable, Sendable {
    static let limit = 100
    enum Reason: String, Codable, Sendable {
        case address, region, risk, disconnect, pathLost, relaunch, manual
    }

    let id: UUID
    let trigger: RecordTrigger
    let reason: Reason
    let decisionAt: Date
    let requestAt: Date
    let decisionMS: Int?
    let requestMS: Int?
    let sent: Int
    let failed: Int
    private(set) var confirmed = 0
    private(set) var exitMS: Int?
    // Older receipts cannot distinguish a completed zero count from the initial value.
    private(set) var observationFinished: Bool?

    var hasFinalObservation: Bool { confirmed > 0 || observationFinished == true }

    init?(record: GuardActionRecord, reason: Reason, signals: GuardSignals,
          origin: GuardCheckStart?, decision: ContinuousClock.Instant, at time: Date) {
        guard let request = signals.firstAttempt, !record.terminatedApps.isEmpty || !record.failedApps.isEmpty else { return nil }
        id = record.id
        trigger = record.trigger
        self.reason = reason
        decisionAt = time
        requestAt = time.addingTimeInterval((request - decision) / .seconds(1))
        decisionMS = origin?.elapsedMS(to: decision)
        requestMS = origin?.elapsedMS(to: request)
        sent = record.terminatedApps.count
        failed = record.failedApps.count
        if origin != nil && sent > 0 { observationFinished = false }
    }

    mutating func finish(_ observation: GuardObservation) {
        guard observation.finished, observation.actionID == id,
              observation.sentCount == sent, observation.failedCount == failed,
              observation.decisionMS == decisionMS, observation.confirmedCount <= sent else { return }
        confirmed = observation.confirmedCount
        observationFinished = true
        if confirmed == sent && sent > 0 { exitMS = observation.exitMS }
    }

    var confirmedAt: Date? {
        guard let exitMS, let decisionMS else { return nil }
        // Millisecond offsets are truncated while the request time has sub-ms precision.
        return max(requestAt, decisionAt.addingTimeInterval(Double(exitMS - decisionMS) / 1_000))
    }

    var valid: Bool {
        guard (0...Int(Int32.max)).contains(sent), (0...Int(Int32.max)).contains(failed),
              sent + failed > 0, (0...sent).contains(confirmed), requestAt >= decisionAt,
              (decisionMS == nil) == (requestMS == nil), (decisionMS ?? 0) >= 0,
              (requestMS ?? 0) >= (decisionMS ?? 0) else { return false }
        if let exitMS { return sent > 0 && confirmed == sent && requestMS.map { $0 <= exitMS } == true }
        return confirmed < sent || sent == 0
    }
}

enum ReceiptChange: Sendable {
    case attempt(GuardReceipt)
    case observation(GuardObservation)
}

extension GuardActionRecord {
    var receiptID: UUID? { terminatedApps.isEmpty && failedApps.isEmpty ? nil : id }
}
