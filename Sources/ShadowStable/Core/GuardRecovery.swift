import Foundation

public enum GuardRecoveryMode: String, Codable, CaseIterable, Sendable {
    case byCause, strict, manual
}

/// Only the existing monitor timer offers these opportunities. A tick never
/// attests to recovery, it only authorizes a fresh full check.
struct LockReviewTick: Sendable {
    let regular: Bool
    let now: ContinuousClock.Instant
}

struct CoreOutageReview {
    private let started: ContinuousClock.Instant
    private var next: Duration? = .seconds(15)

    init?(report: StabilityReport, now: ContinuousClock.Instant = .now) {
        guard report.overallVerdict == .blocked, report.matchesBaseline != false,
              !report.ipChangedFromPrevious, !report.checks.contains(where: { $0.evidence == .udpMismatch }) else {
            return nil
        }
        guard VerdictEvaluator.onlyCoreOutage(report.checks) else { return nil }
        started = now
    }

    /// Deadlines belong to the first lock, not to each successive failure.
    /// Skip missed slots after sleep instead of replaying them in a burst.
    mutating func take(at now: ContinuousClock.Instant) -> Bool {
        let elapsed = now - started
        guard let next, elapsed >= next else { return false }
        self.next = elapsed < .seconds(45) ? .seconds(60) : nil
        return elapsed < .seconds(90)
    }
}

/// A full check can authorize recovery without changing its recorded verdict.
/// The caller separately verifies the sampling revision and the lock generation.
enum RecoveryReview: Equatable, Sendable {
    case verified, verifiedWithAdvisories
    case recheck, unauthorized, strict, missingProof, payment, udp, unresolved(String)

    var allowsLaunch: Bool {
        self == .verified || self == .verifiedWithAdvisories
    }

    static let requiredChecks = CheckItemResult.builtInIDs

    static func deadline(_ report: StabilityReport) -> Date {
        min(report.timestamp, report.egressObservedAt ?? report.timestamp).addingTimeInterval(60)
    }

    static func isFresh(_ report: StabilityReport, at now: Date = Date()) -> Bool {
        report.timestamp <= now && (report.egressObservedAt ?? report.timestamp) <= now && now <= deadline(report)
    }

    static func cleared(_ check: CheckItemResult, settings: AppSettings) -> Bool {
        check.status == .pass ||
        (check.id == "claude.dependencies" && check.status == .info &&
         check.evidence == .paymentOnly && settings.ignoreStripeDependencyWarning)
    }

    static func evaluate(_ report: StabilityReport, settings: AppSettings, failedChecks: Set<String>,
                         now: Date = Date()) -> Self {
        guard isFresh(report, at: now) else { return .recheck }
        let snap = report.snapshot
        guard settings.allowsLaunch(ip: snap.ipv4, country: snap.countryCode),
              report.matchesBaseline != false else { return .unauthorized }
        if let retest = snap.mainSiteRetestIPv4 {
            guard retest == snap.ipv4,
                  settings.allowsLaunch(ip: retest, country: snap.mainSiteRetestCountryCode) else { return .unauthorized }
        }

        if !failedChecks.isEmpty || report.overallVerdict == .caution {
            // Never release a known risk on a fallback result, partial checklist or repeated ID.
            guard snap.mainSiteIPv4Verified == true, snap.mainSiteRetestIPv4 == snap.ipv4,
                  report.checks.count == requiredChecks.count,
                  Set(report.checks.lazy.map(\.id)) == requiredChecks else { return .missingProof }
        }

        // Never let a warning exemption clear a previously confirmed leak.
        for id in failedChecks.sorted() {
            guard let check = report.checks.first(where: { $0.id == id }) else { return .missingProof }
            guard cleared(check, settings: settings) else { return .unresolved(id) }
        }
        if let failure = report.checks.first(where: { $0.status == .fail }) { return .unresolved(failure.id) }
        guard report.overallVerdict != .blocked else { return .missingProof }
        if let core = report.checks.first(where: { $0.id == "claude.dependencies" }) {
            if core.evidence == .coreIncomplete { return .unresolved(core.id) }
            if core.evidence == .paymentOnly && (!settings.ignoreStripeDependencyWarning || core.status != .info) {
                return .payment
            }
        }
        if report.overallVerdict == .ready {
            guard !report.ipChangedFromPrevious, !report.checks.contains(where: { $0.status == .warn }) else {
                return .missingProof
            }
            return .verified
        }
        guard settings.recoveryMode == .byCause else { return .strict }

        // Deviation-free primary and repeat measurements are both mandatory for
        // the two narrow exceptions. A fallback result cannot authorize either.
        guard settings.matchesAllowedBaseline(ip: snap.ipv4) == true, report.matchesBaseline == true,
              snap.countryCode?.count == 2, snap.mainSiteRetestCountryCode == snap.countryCode else {
            return .missingProof
        }

        var sawChange = false
        var sawTimeout = false
        for check in report.checks {
            switch (check.id, check.status, check.evidence) {
            case (_, .pass, _):
                continue
            case ("ip.cn_direct_ref", .info, _), ("local.timezone_locale", .info, _),
                 ("claude.official_status", .info, _), ("dns.ipv6_leak", .info, _), ("rep.ip_type", .info, _):
                continue
            case ("claude.dependencies", .info, .paymentOnly) where settings.ignoreStripeDependencyWarning:
                continue
            case ("ip.stability_baseline", .warn, .changedBetweenChecks):
                guard report.ipChangedFromPrevious, let previous = report.previousIP,
                      previous != snap.ipv4 else { return .missingProof }
                sawChange = true
            case ("dns.udp_stun_leak", .warn, .stunTimeoutWithReference):
                sawTimeout = true
            default:
                return .unresolved(check.id)
            }
        }
        guard report.ipChangedFromPrevious == sawChange, sawChange || sawTimeout else { return .missingProof }
        if sawTimeout && !settings.expectPublicUDPBlocked { return .udp }
        return .verifiedWithAdvisories
    }
}
