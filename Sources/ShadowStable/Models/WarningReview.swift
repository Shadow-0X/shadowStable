import Foundation

enum WarningCheck: String, CaseIterable, Codable, Sendable {
    case core = "claude.dependencies"
    case flags = "rep.security_flags"

    var delay: Duration { self == .core ? .seconds(15) : .seconds(30) }

    init?(_ item: CheckItemResult) {
        guard item.status == .warn, let kind = Self(rawValue: item.id) else { return nil }
        switch kind {
        case .core:
            guard item.evidence == .coreIncomplete, !item.failedCoreHosts.isEmpty else { return nil }
        case .flags:
            guard item.securityFlags == .incomplete else { return nil }
        }
        self = kind
    }
}

protocol WarningRechecking: Sendable {
    func recheckWarning(_ item: CheckItemResult, ipv4: String, ignoreStripe: Bool) async -> CheckItemResult?
}

/// A partial measurement belongs to its original history row. It has no egress or launch authority.
struct WarningReviewNote: Codable, Hashable, Sendable {
    let check: WarningCheck
    let at: Date
    let status: CheckStatus
    let failedCoreHosts: [String]?
    let flags: SecurityFlagResult?

    init(_ check: WarningCheck, result: CheckItemResult, at: Date = Date()) {
        self.check = check
        self.at = at
        status = result.status
        let hosts = result.failedCoreHosts
        failedCoreHosts = hosts.isEmpty ? nil : hosts
        flags = result.securityFlags
    }

    var summary: String {
        switch check {
        case .flags: return (flags ?? .incomplete).summary
        case .core:
            if let hosts = failedCoreHosts { return L10n.text("review.remaining", hosts.joined(separator: ", ")) }
            return L10n.text("review.coreOK")
        }
    }
}

extension StabilityReport {
    /// Retain the full check's identity, timestamp and baseline comparison for display.
    func displayingReview(_ result: CheckItemResult) -> StabilityReport {
        let rows = checks.map { $0.id == result.id ? result : $0 }
        let evaluation = VerdictEvaluator.evaluate(checks: rows, snapshot: snapshot,
            matchesBaseline: matchesBaseline, ipChangedFromPrevious: ipChangedFromPrevious)
        return StabilityReport(id: id, timestamp: timestamp, egressObservedAt: egressObservedAt, trigger: trigger,
            snapshot: snapshot, checks: rows, overallVerdict: evaluation.verdict, summary: evaluation.summary,
            baselineIP: baselineIP, additionalBaselineIPs: additionalBaselineIPs, previousIP: previousIP,
            ipChangedFromPrevious: ipChangedFromPrevious, matchesBaseline: matchesBaseline, durationMs: durationMs)
    }
}
