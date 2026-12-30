import Foundation
import os

// MARK: - Trigger & Status Enums

/// How a stability check or IP record was triggered.
public enum RecordTrigger: String, Codable, Sendable, CaseIterable, Identifiable, Hashable {
    case appOpen = "app_open"
    case manualClick = "manual_click"
    case passiveIPChange = "passive_ip_change"
    case passiveNetworkChange = "passive_network_change"
    case passiveWake = "passive_wake"
    case launchGate = "launch_gate"

    public var id: String { rawValue }

    // The existing timer trigger also covers periodic reviews at a stable address.
    func label(ipChanged: Bool) -> String {
        self == .passiveIPChange && !ipChanged ? L10n.text("trigger.background") : displayName
    }

    public var displayName: String {
        switch self {
        case .appOpen:
            return L10n.text("trigger.open")
        case .manualClick:
            return L10n.text("trigger.manual")
        case .passiveIPChange:
            return L10n.text("trigger.ip")
        case .passiveNetworkChange:
            return L10n.text("trigger.network")
        case .passiveWake:
            return L10n.text("trigger.wake")
        case .launchGate:
            return L10n.text("trigger.gate")
        }
    }

    public var isPassive: Bool {
        switch self {
        case .appOpen, .manualClick:
            return false
        case .passiveIPChange, .passiveNetworkChange, .passiveWake, .launchGate:
            return true
        }
    }

    public var symbolName: String {
        switch self {
        case .appOpen:
            return "app.badge.checkmark"
        case .manualClick:
            return "hand.tap"
        case .passiveIPChange:
            return "arrow.triangle.2.circlepath"
        case .passiveNetworkChange:
            return "wifi.exclamationmark"
        case .passiveWake:
            return "moon.zzz"
        case .launchGate:
            return "lock.shield.fill"
        }
    }
}

/// Outcome level for an individual probe check item.
public enum CheckStatus: String, Codable, Sendable, CaseIterable, Hashable {
    case pass
    case warn
    case fail
    case info

    public var displayName: String {
        switch self {
        case .pass:
            return L10n.text("status.pass")
        case .warn:
            return L10n.text("status.warn")
        case .fail:
            return L10n.text("status.fail")
        case .info:
            return L10n.text("status.info")
        }
    }

    public var severityRank: Int {
        switch self {
        case .info:
            return 0
        case .pass:
            return 1
        case .warn:
            return 2
        case .fail:
            return 3
        }
    }
}

/// Logical grouping of verification checks.
public enum CheckCategory: String, Codable, Sendable, CaseIterable, Identifiable, Hashable {
    case ipIdentity = "ip_identity"
    case reputation = "reputation"
    case dnsAndLeak = "dns_and_leak"
    case claudeReachability = "claude_reachability"
    case localEnv = "local_env"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .ipIdentity:
            return L10n.text("category.ip")
        case .reputation:
            return L10n.text("category.reputation")
        case .dnsAndLeak:
            return L10n.text("category.dns")
        case .claudeReachability:
            return L10n.text("category.claude")
        case .localEnv:
            return L10n.text("category.local")
        }
    }

    public var symbolName: String {
        switch self {
        case .ipIdentity:
            return "network"
        case .reputation:
            return "shield.lefthalf.filled"
        case .dnsAndLeak:
            return "lock.shield"
        case .claudeReachability:
            return "bolt.horizontal.circle"
        case .localEnv:
            return "macbook"
        }
    }
}

/// Overall verdict for the network checks.
public enum OverallVerdict: String, Codable, Sendable, CaseIterable, Hashable {
    case ready
    case caution
    case blocked

    public var displayName: String {
        switch self {
        case .ready:
            return L10n.text("verdict.ready")
        case .caution:
            return L10n.text("verdict.caution")
        case .blocked:
            return L10n.text("verdict.blocked")
        }
    }

    public var shortLabel: String {
        switch self {
        case .ready:
            return L10n.text("verdict.shortReady")
        case .caution:
            return L10n.text("verdict.shortCaution")
        case .blocked:
            return L10n.text("verdict.shortBlocked")
        }
    }

    public var symbolName: String {
        switch self {
        case .ready:
            return "checkmark.shield.fill"
        case .caution:
            return "exclamationmark.shield.fill"
        case .blocked:
            return "xmark.shield.fill"
        }
    }
}

// MARK: - Probe & Snapshot Models

/// Result of a single check within a stability report.
public struct CheckItemResult: Codable, Sendable, Identifiable, Equatable, Hashable {
    // Avoid loading the English fallback table just to validate saved preferences.
    static let builtInIDs: Set<String> = [
        "ip.claude_exit", "ip.stability_baseline", "ip.split_consistency", "ip.multi_service_anchors",
        "ip.geo_asn", "ip.cn_direct_ref", "rep.region_support", "rep.trust_score", "rep.ip_type",
        "rep.security_flags", "dns.txt_ecs_leak", "dns.a_record_leak", "dns.ipv6_leak",
        "dns.udp_stun_leak", "claude.core_latency", "claude.dependencies", "claude.official_status",
        "local.system_proxy", "local.proxy_processes", "local.process_sockets", "local.gateway_dns",
        "local.timezone_locale"
    ]

    /// Stable policy evidence for checks with multiple failure modes.
    public enum FailureReason: String, Codable, Sendable, Hashable {
        case unreachable
        case restrictedRegion
    }

    public let id: String
    public let category: CheckCategory
    public let title: String
    public let status: CheckStatus
    public let value: String
    public let detail: String
    public let latencyMs: Int?
    /// Narrow facts available only from the probe that performed the comparison.
    /// UI choices and localized error text are never evidence for recovery.
    public enum Evidence: String, Codable, Sendable {
        case paymentOnly, coreIncomplete, stunTimeoutWithReference, udpMismatch, changedBetweenChecks
    }
    public let failureReason: FailureReason?
    public let evidence: Evidence?
    public let securityFlags: SecurityFlagResult?
    // Only a complete probe with failed core hosts needs a per-host retry snapshot.
    var dependencyReadings: [String: StabilityProbeService.DependencyProbeOutcome.Reading]?

    var failedCoreHosts: [String] {
        guard id == "claude.dependencies", let dependencyReadings else { return [] }
        return ProbeConstants.claudeDependencyTargets.compactMap { target in
            !target.isPayment && dependencyReadings[target.host]?.isHealthy == false ? target.host : nil
        }
    }

    var displayTitle: String {
        switch id {
        case "claude.dependencies" where evidence == .coreIncomplete: return L10n.text("dependency.coreAlert")
        case "claude.dependencies" where evidence == .paymentOnly: return L10n.text("dependency.paymentAlert")
        case "claude.official_status", "ip.split_consistency", "rep.security_flags": return L10n.text("probe.\(id).title")
        default: return L10n.serviceText(title)
        }
    }

    var displayValue: String { securityFlags?.summary ?? L10n.serviceText(value) }

    // Older reports still have the exact outcome in value. Never list the scope as a finding.
    var alertTitle: String {
        guard id == "rep.security_flags" else { return displayTitle }
        let outcome = displayValue
        return outcome.isEmpty ? displayTitle : outcome
    }
    var displayDetail: String { L10n.serviceText(detail) }

    public init(
        id: String = UUID().uuidString,
        category: CheckCategory,
        title: String,
        status: CheckStatus,
        value: String,
        detail: String = "",
        latencyMs: Int? = nil,
        failureReason: FailureReason? = nil,
        evidence: Evidence? = nil,
        securityFlags: SecurityFlagResult? = nil
    ) {
        self.id = id
        self.category = category
        self.title = title
        self.status = status
        self.value = value
        self.detail = L10n.serviceText(detail)
        self.latencyMs = latencyMs
        self.failureReason = failureReason
        self.evidence = evidence
        self.securityFlags = id == "rep.security_flags" ? securityFlags : nil
    }
}

/// Snapshot of egress IP identity, geolocation, Cloudflare POP, and risk metadata.
public struct IPSnapshot: Codable, Sendable, Equatable, Hashable {
    public let ipv4: String?
    public let ipv6: String?
    public let asn: String?
    public let org: String?
    public let country: String?
    public let countryCode: String?
    public let region: String?
    public let city: String?
    public let timezone: String?
    public let cloudflareColo: String?
    public let ipType: String?
    public let riskScore: Double?
    public let riskLabel: String?
    public let rawSource: String?
    /// Absent on older snapshots. A fallback address alone cannot overrule a
    /// direct confirmation from the main service in the same guard check.
    public let mainSiteIPv4Verified: Bool?
    /// A later main-site sample is independent of the first IP and its risk lookups.
    public let mainSiteRetestIPv4: String?
    public let mainSiteRetestCountryCode: String?

    public static let empty = IPSnapshot()

    public init(
        ipv4: String? = nil,
        ipv6: String? = nil,
        asn: String? = nil,
        org: String? = nil,
        country: String? = nil,
        countryCode: String? = nil,
        region: String? = nil,
        city: String? = nil,
        timezone: String? = nil,
        cloudflareColo: String? = nil,
        ipType: String? = nil,
        riskScore: Double? = nil,
        riskLabel: String? = nil,
        rawSource: String? = nil,
        mainSiteIPv4Verified: Bool? = nil,
        mainSiteRetestIPv4: String? = nil,
        mainSiteRetestCountryCode: String? = nil
    ) {
        self.ipv4 = Self.normalizedOptional(ipv4)
        self.ipv6 = Self.normalizedOptional(ipv6)
        self.asn = Self.normalizedOptional(asn)
        self.org = Self.normalizedOptional(org)
        self.country = Self.normalizedOptional(country)
        self.countryCode = Self.normalizedOptional(countryCode)?.uppercased()
        self.region = Self.normalizedOptional(region)
        self.city = Self.normalizedOptional(city)
        self.timezone = Self.normalizedOptional(timezone)
        self.cloudflareColo = Self.normalizedOptional(cloudflareColo)
        self.ipType = Self.normalizedOptional(ipType)
        self.riskScore = riskScore
        self.riskLabel = Self.normalizedOptional(riskLabel)
        self.rawSource = Self.normalizedOptional(rawSource)
        self.mainSiteIPv4Verified = mainSiteIPv4Verified
        self.mainSiteRetestIPv4 = mainSiteRetestIPv4
        self.mainSiteRetestCountryCode = mainSiteRetestCountryCode
    }

    /// Compact human-readable geographic location string.
    public var formattedLocation: String {
        var parts: [String] = []
        for candidate in [country, region, city] {
            if let value = candidate, !value.isEmpty, !parts.contains(value) {
                parts.append(value)
            }
        }
        return parts.joined(separator: " · ")
    }

    public var displayIP: String {
        ipv4 ?? ipv6 ?? L10n.text("common.unknown")
    }

    private static func normalizedOptional(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}

/// Complete stability verification report for one check run.
public struct StabilityReport: Codable, Sendable, Identifiable, Equatable {
    /// A full check may spend several seconds on other probes after observing its IPv4.
    public let egressObservedAt: Date?
    public let id: UUID
    public let timestamp: Date
    public let trigger: RecordTrigger
    public let snapshot: IPSnapshot
    public let checks: [CheckItemResult]
    public let overallVerdict: OverallVerdict
    public let summary: String
    public let baselineIP: String?
    public let additionalBaselineIPs: [String]
    public let previousIP: String?
    public let ipChangedFromPrevious: Bool
    public let matchesBaseline: Bool?
    public let durationMs: Int

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        egressObservedAt: Date? = nil,
        trigger: RecordTrigger,
        snapshot: IPSnapshot,
        checks: [CheckItemResult],
        overallVerdict: OverallVerdict,
        summary: String,
        baselineIP: String? = nil,
        additionalBaselineIPs: [String] = [],
        previousIP: String? = nil,
        ipChangedFromPrevious: Bool,
        matchesBaseline: Bool?,
        durationMs: Int
    ) {
        let normalizedPrimary = Self.normalizeIP(baselineIP)
        self.id = id
        self.timestamp = timestamp
        self.trigger = trigger
        self.snapshot = snapshot
        self.egressObservedAt = egressObservedAt
        self.checks = checks
        self.overallVerdict = overallVerdict
        self.summary = summary
        self.baselineIP = normalizedPrimary
        self.additionalBaselineIPs = AppSettings.sanitizeAdditionalIPs(
            additionalBaselineIPs,
            excludingPrimary: normalizedPrimary
        )
        self.previousIP = Self.normalizeIP(previousIP)
        self.ipChangedFromPrevious = ipChangedFromPrevious
        self.matchesBaseline = matchesBaseline
        self.durationMs = max(0, durationMs)
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case timestamp
        case egressObservedAt
        case trigger
        case snapshot
        case checks
        case overallVerdict
        case summary
        case baselineIP
        case additionalBaselineIPs
        case previousIP
        case ipChangedFromPrevious
        case matchesBaseline
        case durationMs
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let id = try container.decode(UUID.self, forKey: .id)
        let timestamp = try container.decode(Date.self, forKey: .timestamp)
        let trigger = try container.decode(RecordTrigger.self, forKey: .trigger)
        let snapshot = try container.decode(IPSnapshot.self, forKey: .snapshot)
        let egressObservedAt = try container.decodeIfPresent(Date.self, forKey: .egressObservedAt)
        let checks = try container.decode([CheckItemResult].self, forKey: .checks)
        let overallVerdict = try container.decode(OverallVerdict.self, forKey: .overallVerdict)
        let summary = try container.decode(String.self, forKey: .summary)
        let baselineIP = try container.decodeIfPresent(String.self, forKey: .baselineIP)
        let additionalBaselineIPs = try container.decodeIfPresent([String].self, forKey: .additionalBaselineIPs) ?? []
        let previousIP = try container.decodeIfPresent(String.self, forKey: .previousIP)
        let ipChangedFromPrevious = try container.decode(Bool.self, forKey: .ipChangedFromPrevious)
        let matchesBaseline = try container.decodeIfPresent(Bool.self, forKey: .matchesBaseline)
        let durationMs = try container.decode(Int.self, forKey: .durationMs)
        self.init(
            id: id,
            timestamp: timestamp,
            egressObservedAt: egressObservedAt,
            trigger: trigger,
            snapshot: snapshot,
            checks: checks,
            overallVerdict: overallVerdict,
            summary: summary,
            baselineIP: baselineIP,
            additionalBaselineIPs: additionalBaselineIPs,
            previousIP: previousIP,
            ipChangedFromPrevious: ipChangedFromPrevious,
            matchesBaseline: matchesBaseline,
            durationMs: durationMs
        )
    }

    /// Computes whether the current IPv4 changed compared to the previous recorded IPv4.
    /// Returns `false` if either value is missing (e.g. first ever check or offline).
    public static func computeIPChange(currentIP: String?, previousIP: String?) -> Bool {
        guard let current = normalizeIP(currentIP),
              let previous = normalizeIP(previousIP) else {
            return false
        }
        return current != previous
    }

    /// Computes whether the current IPv4 matches the user's pinned baseline IP (or optional backup allowlist).
    /// Returns `nil` when no baseline is pinned or current IPv4 is unavailable.
    public static func computeMatchesBaseline(
        currentIP: String?,
        baselineIP: String?,
        additionalBaselineIPs: [String] = []
    ) -> Bool? {
        guard let current = normalizeIP(currentIP) else {
            return nil
        }
        let primary = normalizeIP(baselineIP)
        let backups = AppSettings.sanitizeAdditionalIPs(additionalBaselineIPs, excludingPrimary: primary)
        let allowed = (primary.map { [$0] } ?? []) + backups
        guard !allowed.isEmpty else {
            return nil
        }
        return allowed.contains(current)
    }

    /// Computes whether an ISO country code matches the user's configured country allowlist.
    /// Returns `nil` when no country allowlist is set or the country code is unavailable.
    public static func computeMatchesAllowedCountry(
        countryCode: String?,
        allowedCountryCodes: [String]
    ) -> Bool? {
        let allowed = AppSettings.sanitizeCountryCodes(allowedCountryCodes)
        guard !allowed.isEmpty,
              let normalizedCode = ProbeParsers.regionCode(countryCode) else {
            return nil
        }
        return allowed.contains(normalizedCode)
    }

    public static func normalizeIP(_ ip: String?) -> String? {
        guard let trimmed = ip?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }

    /// Converts this full report into a compact persistent history timeline entry.
    public func toHistoryEntry(note: String? = nil) -> IPHistoryEntry {
        IPHistoryEntry(from: self, note: note)
    }

    /// Generates a concise 1-line diagnostic note for abnormal/caution runs or guard terminations
    /// so `history.json` preserves failure context even after `latest_report.json` is overwritten.
    public func automaticDiagnosticNote(guardAction: GuardActionRecord? = nil) -> String? {
        var parts: [String] = []

        if let guardAction, !guardAction.terminatedApps.isEmpty {
            parts.append(L10n.text("note.closed", guardAction.terminatedSummary))
        }

        if let guardAction, !guardAction.failedApps.isEmpty {
            parts.append(L10n.text("note.failed", guardAction.failedSummary))
        }

        switch overallVerdict {
        case .blocked:
            let failChecks = checks.filter { $0.status == .fail }
            if let exitFail = failChecks.first(where: { $0.id == "ip.claude_exit" }) {
                let detail = exitFail.detail.isEmpty ? exitFail.value : exitFail.detail
                parts.append(L10n.text("note.error", detail))
            } else if !failChecks.isEmpty {
                let items = failChecks.prefix(2).map { item -> String in
                    if item.id == "rep.security_flags" { return item.alertTitle }
                    return item.detail.isEmpty ? "\(item.title)(\(item.value))" : "\(item.title): \(item.detail)"
                }
                parts.append(L10n.text("note.error", items.joined(separator: L10n.text("list.details"))))
            } else if !summary.isEmpty {
                parts.append(summary)
            }

        case .caution:
            if matchesBaseline == false, let baselineIP {
                let curr = snapshot.ipv4 ?? L10n.text("common.unknown")
                parts.append(L10n.text("note.mismatch", baselineIP, curr))
            }
            // The history row stores the first address. Retain any later drift
            // that explains an action even when that first address was allowed.
            if let first = snapshot.ipv4, let second = snapshot.mainSiteRetestIPv4, second != first {
                parts.append(L10n.text("note.ip", first, second))
            }
            if let first = snapshot.countryCode, let second = snapshot.mainSiteRetestCountryCode, second != first {
                parts.append(L10n.text("stability.regionChanged", first, second))
            }
            let warnChecks = checks.filter { $0.status == .warn && $0.id != "ip.stability_baseline" }
            if !warnChecks.isEmpty {
                let titles = warnChecks.prefix(2).map { item in
                    item.id == "rep.security_flags" ? item.alertTitle : "\(item.alertTitle)(\(item.value))"
                }.joined(separator: L10n.text("list.separator"))
                parts.append(L10n.text("note.warning", titles))
            } else if parts.isEmpty, ipChangedFromPrevious, let prev = previousIP, let curr = snapshot.ipv4 {
                parts.append(L10n.text("note.ip", prev, curr))
            }

        case .ready:
            break
        }

        guard !parts.isEmpty else { return nil }
        let combined = parts.joined(separator: " · ")
        if combined.count > 220 {
            return String(combined.prefix(217)) + "…"
        }
        return combined
    }

    /// Returns a copy with updated IP comparison context (used by HistoryStore when reconciling).
    public func withComparisonContext(
        baselineIP: String?,
        additionalBaselineIPs: [String] = [],
        previousIP: String?
    ) -> StabilityReport {
        let normalizedBaseline = Self.normalizeIP(baselineIP)
        let normalizedBackups = AppSettings.sanitizeAdditionalIPs(
            additionalBaselineIPs,
            excludingPrimary: normalizedBaseline
        )
        let normalizedPrevious = Self.normalizeIP(previousIP)
        return StabilityReport(
            id: id,
            timestamp: timestamp,
            egressObservedAt: egressObservedAt,
            trigger: trigger,
            snapshot: snapshot,
            checks: checks,
            overallVerdict: overallVerdict,
            summary: summary,
            baselineIP: normalizedBaseline,
            additionalBaselineIPs: normalizedBackups,
            previousIP: normalizedPrevious,
            ipChangedFromPrevious: Self.computeIPChange(
                currentIP: snapshot.ipv4,
                previousIP: normalizedPrevious
            ),
            matchesBaseline: Self.computeMatchesBaseline(
                currentIP: snapshot.ipv4,
                baselineIP: normalizedBaseline,
                additionalBaselineIPs: normalizedBackups
            ),
            durationMs: durationMs
        )
    }
}

// MARK: - History Entry

/// Lightweight persisted timeline record for IP history browsing and CSV/JSON export.
public struct IPHistoryEntry: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: UUID
    public let timestamp: Date
    public let trigger: RecordTrigger
    public let ipv4: String?
    public let ipv6: String?
    public let asn: String?
    public let org: String?
    public let location: String
    public let colo: String?
    public let riskLabel: String?
    public let verdict: OverallVerdict
    public let baselineIP: String?
    public let matchesBaseline: Bool?
    public let ipChangedFromPrevious: Bool
    public var note: String?
    private(set) var securityFlags: SecurityFlagResult?
    var displayNote: String? { note.map(L10n.serviceText) }
    var guardActionID: UUID?
    // Only recorded when all warnings were muted at check time. Older rows keep their raw verdict.
    var ignoredWarningCount: Int?
    private(set) var failedCoreHosts: [String]?
    var warningReviews: [WarningReviewNote]?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        trigger: RecordTrigger,
        ipv4: String?,
        ipv6: String? = nil,
        asn: String? = nil,
        org: String? = nil,
        location: String = "",
        colo: String? = nil,
        riskLabel: String? = nil,
        verdict: OverallVerdict,
        baselineIP: String? = nil,
        matchesBaseline: Bool? = nil,
        ipChangedFromPrevious: Bool = false,
        note: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.trigger = trigger
        self.ipv4 = StabilityReport.normalizeIP(ipv4)
        self.ipv6 = StabilityReport.normalizeIP(ipv6)
        self.asn = asn?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        self.org = org?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        self.location = location.trimmingCharacters(in: .whitespacesAndNewlines)
        self.colo = colo?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        self.riskLabel = riskLabel?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        self.verdict = verdict
        self.baselineIP = StabilityReport.normalizeIP(baselineIP)
        self.matchesBaseline = matchesBaseline
        self.ipChangedFromPrevious = ipChangedFromPrevious
        self.note = note?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
    }

    public init(from report: StabilityReport, note: String? = nil) {
        self.init(
            id: report.id,
            timestamp: report.timestamp,
            trigger: report.trigger,
            ipv4: report.snapshot.ipv4,
            ipv6: report.snapshot.ipv6,
            asn: report.snapshot.asn,
            org: report.snapshot.org,
            location: report.snapshot.formattedLocation,
            colo: report.snapshot.cloudflareColo,
            riskLabel: report.snapshot.riskLabel,
            verdict: report.overallVerdict,
            baselineIP: report.baselineIP,
            matchesBaseline: report.matchesBaseline,
            ipChangedFromPrevious: report.ipChangedFromPrevious,
            note: note
        )
        securityFlags = report.checks.first { $0.id == "rep.security_flags" }?.securityFlags
        if let hosts = report.checks.first(where: { $0.id == "claude.dependencies" })?.failedCoreHosts,
           !hosts.isEmpty { failedCoreHosts = hosts }
    }

    /// Single source of truth for case-insensitive history search across `HistoryStore` and UI.
    public func matches(searchQuery rawQuery: String) -> Bool {
        let query = rawQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return true }
        let fields: [String] = [
            ipv4 ?? "",
            ipv6 ?? "",
            asn ?? "",
            org ?? "",
            location,
            colo ?? "",
            riskLabel ?? "",
            flagSummary ?? "",
            failedCoreHosts?.joined(separator: " ") ?? "",
            warningReviews?.map(\.summary).joined(separator: " ") ?? "",
            previewNote ?? "",
            trigger.displayName,
            verdict.displayName
        ]
        return fields.contains { $0.lowercased().contains(query) }
    }
}

// MARK: - Anomaly Kill-Switch Guard Models

/// Configurable application or CLI process target to force-terminate upon IP/network anomalies.
public struct GuardTargetApp: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: UUID
    public var displayName: String
    public var bundleIdentifier: String?
    public var processName: String?
    public var appBundlePath: String?
    public var isEnabled: Bool

    var isCommandLine: Bool {
        bundleIdentifier == nil && appBundlePath == nil && processName != nil
    }

    public init(
        id: UUID = UUID(),
        displayName: String,
        bundleIdentifier: String? = nil,
        processName: String? = nil,
        appBundlePath: String? = nil,
        isEnabled: Bool = true
    ) {
        self.id = id
        self.displayName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        self.bundleIdentifier = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        self.processName = processName?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        self.appBundlePath = appBundlePath?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        self.isEnabled = isEnabled
    }

    static let claudeDesktopID = "com.anthropic.claudefordesktop"

    /// Stable default protected targets: Claude Desktop & Claude Code CLI.
    public static let defaultTargets: [GuardTargetApp] = [
        GuardTargetApp(
            id: UUID(uuidString: "A60C6A1B-7B40-4A42-9E15-942B37E4C001")!,
            displayName: "Claude",
            bundleIdentifier: claudeDesktopID,
            processName: "Claude",
            appBundlePath: "/Applications/Claude.app",
            isEnabled: true
        ),
        GuardTargetApp(
            id: UUID(uuidString: "A60C6A1B-7B40-4A42-9E15-942B37E4C002")!,
            displayName: "Claude Code (CLI)",
            bundleIdentifier: nil,
            processName: "claude",
            appBundlePath: nil,
            isEnabled: true
        )
    ]

    /// Compact technical descriptor displayed in Settings.
    public var identifierSummary: String {
        if let bundleID = bundleIdentifier {
            if bundleID.lowercased() == Self.claudeDesktopID {
                return appBundlePath ?? "Claude Desktop"
            }
            return bundleID
        }
        if let proc = processName {
            return L10n.text("target.process", proc)
        }
        if let path = appBundlePath {
            return path
        }
        return displayName
    }

    /// Checks whether another target represents the same app/process to prevent duplicate entries.
    public func matchesSameIdentity(as other: GuardTargetApp) -> Bool {
        if let lhsBundle = bundleIdentifier?.lowercased(),
           let rhsBundle = other.bundleIdentifier?.lowercased(),
           lhsBundle == rhsBundle {
            return true
        }
        if let lhsPath = appBundlePath?.lowercased(),
           let rhsPath = other.appBundlePath?.lowercased(),
           lhsPath == rhsPath {
            return true
        }
        if bundleIdentifier == nil && other.bundleIdentifier == nil,
           let lhsProc = processName?.lowercased(),
           let rhsProc = other.processName?.lowercased(),
           lhsProc == rhsProc {
            return true
        }
        return false
    }

    var hasValidIdentity: Bool {
        guard !displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              bundleIdentifier != nil || appBundlePath != nil || processName != nil else { return false }
        if let id = bundleIdentifier, id.isEmpty || id.contains("/") || id.contains(where: \.isWhitespace) { return false }
        if let path = appBundlePath, !path.hasPrefix("/") || !path.lowercased().hasSuffix(".app") { return false }
        if let name = processName, name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || name.contains("/") { return false }
        // A damaged Desktop entry must not become a standalone name-only rule.
        if let preset = Self.defaultTargets.first(where: { $0.id == id }) {
            return bundleIdentifier?.lowercased() == preset.bundleIdentifier?.lowercased()
                && (bundleIdentifier != nil || (appBundlePath == nil && processName == preset.processName))
        }
        return true
    }
}

/// Live exit observation. All times are cumulative from the same monotonic origin.
/// A completed observation can still contain unconfirmed process exits.
public struct GuardObservation: Sendable, Equatable {
    public let actionID: UUID
    public let trigger: RecordTrigger
    public let decisionMS: Int
    public let signalMS: Int?
    public internal(set) var exitMS: Int?
    public let sentCount: Int
    public let failedCount: Int
    public internal(set) var confirmedCount: Int
    public internal(set) var finished: Bool
}

/// One process included in a signal attempt.
public struct TerminatedAppInfo: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: UUID
    public let displayName: String
    public let pid: Int32
    public let matchRule: String

    public init(
        id: UUID = UUID(),
        displayName: String,
        pid: Int32,
        matchRule: String
    ) {
        self.id = id
        self.displayName = displayName
        self.pid = pid
        self.matchRule = matchRule
    }
}

/// Audit record emitted whenever the anomaly Kill-Switch Guard executes.
public struct GuardActionRecord: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: UUID
    public let timestamp: Date
    public let reason: String
    public let trigger: RecordTrigger
    public let detectedIP: String?
    public let baselineIP: String?
    /// Successful signal delivery only. Exit evidence belongs to the matching observation.
    public let terminatedApps: [TerminatedAppInfo]
    public let failedApps: [TerminatedAppInfo]
    public let checkedTargetsCount: Int

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        reason: String,
        trigger: RecordTrigger,
        detectedIP: String? = nil,
        baselineIP: String? = nil,
        terminatedApps: [TerminatedAppInfo],
        failedApps: [TerminatedAppInfo] = [],
        checkedTargetsCount: Int
    ) {
        self.id = id
        self.timestamp = timestamp
        self.reason = reason
        self.trigger = trigger
        self.detectedIP = StabilityReport.normalizeIP(detectedIP)
        self.baselineIP = StabilityReport.normalizeIP(baselineIP)
        self.terminatedApps = terminatedApps
        self.failedApps = failedApps
        self.checkedTargetsCount = checkedTargetsCount
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case timestamp
        case reason
        case trigger
        case detectedIP
        case baselineIP
        case terminatedApps
        case failedApps
        case checkedTargetsCount
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        let timestamp = try container.decodeIfPresent(Date.self, forKey: .timestamp) ?? Date()
        let reason = try container.decode(String.self, forKey: .reason)
        let trigger = try container.decode(RecordTrigger.self, forKey: .trigger)
        let detectedIP = try container.decodeIfPresent(String.self, forKey: .detectedIP)
        let baselineIP = try container.decodeIfPresent(String.self, forKey: .baselineIP)
        let terminatedApps = try container.decodeIfPresent([TerminatedAppInfo].self, forKey: .terminatedApps) ?? []
        let failedApps = try container.decodeIfPresent([TerminatedAppInfo].self, forKey: .failedApps) ?? []
        let checkedTargetsCount = try container.decodeIfPresent(Int.self, forKey: .checkedTargetsCount) ?? 0
        self.init(
            id: id,
            timestamp: timestamp,
            reason: reason,
            trigger: trigger,
            detectedIP: detectedIP,
            baselineIP: baselineIP,
            terminatedApps: terminatedApps,
            failedApps: failedApps,
            checkedTargetsCount: checkedTargetsCount
        )
    }

    public var terminatedSummary: String {
        Self.summarize(terminatedApps, emptyFallback: L10n.text("target.noRunning"))
    }

    public var failedSummary: String {
        Self.summarize(failedApps, emptyFallback: "")
    }

    private static func summarize(_ apps: [TerminatedAppInfo], emptyFallback: String) -> String {
        if apps.isEmpty {
            return emptyFallback
        }
        let grouped = Dictionary(grouping: apps, by: \.displayName)
        return grouped.keys.sorted().map { name in
            let count = grouped[name]?.count ?? 1
            return count > 1 ? L10n.text("target.processes", name, count) : name
        }.joined(separator: L10n.text("list.separator"))
    }
}

// MARK: - Settings & Filtering

/// Presentation only. Never substitute the user's display choice for probe evidence.
struct CheckAlertRule: Codable, Hashable, Sendable {
    enum Action: String, Codable, Sendable { case normal, mute, pin }
    var info: Action = .normal
    var warn: Action = .normal
    var fail: Action = .normal
    var overMS: Int?

    static let limits = 1...60_000
    var valid: Bool { overMS.map(Self.limits.contains) ?? true }

    // These checks derive a classification without measuring a duration.
    static func supportsDuration(_ id: String) -> Bool {
        switch id {
        case "rep.ip_type", "rep.region_support", "rep.security_flags", "local.process_sockets",
             "local.proxy_processes", "local.system_proxy", "local.timezone_locale":
            false
        default:
            L10n.checkIDs.contains(id)
        }
    }

    // Decode failures are isolated to the affected row in an otherwise valid settings file.
    struct Stored: Decodable {
        let rule: CheckAlertRule?
        init(from decoder: Decoder) { rule = try? CheckAlertRule(from: decoder) }
    }

    func action(for item: CheckItemResult) -> Action {
        let action: Action = switch item.status {
        case .info: info
        case .warn: warn
        case .fail: fail
        case .pass: .normal
        }
        // An old blanket warning mute must not also silence a failing core service
        // or a measured UDP mismatch. A separate failure rule still applies.
        if action == .mute, item.status == .warn,
           (item.id == "claude.dependencies" && item.evidence == .coreIncomplete ||
            item.id == "dns.udp_stun_leak" && item.evidence == .udpMismatch) { return .normal }
        if action == .normal, let overMS, let measured = item.latencyMs, measured > overMS {
            return .pin
        }
        return action
    }
}

/// Presentation only. Neither the guard nor a recovery decision reads this summary.
struct ReportAttention {
    let verdict: OverallVerdict
    private(set) var mutedCount = 0

    init(_ report: StabilityReport, rules: [String: CheckAlertRule],
         visit: (CheckItemResult, Bool) -> Void = { _, _ in }) {
        var mutedWarning = false, mutedFailure = false, warning = false, failure = false
        for item in report.checks {
            let muted = rules[item.id]?.action(for: item) == .mute
            if muted { mutedCount += 1 }
            switch (item.status, muted) {
            case (.fail, false): failure = true
            case (.warn, false): warning = true
            case (.fail, true): mutedFailure = true
            case (.warn, true): mutedWarning = true
            default: break
            }
            visit(item, muted)
        }
        if failure || (report.overallVerdict == .blocked && !mutedFailure) {
            verdict = .blocked
        } else if warning || report.ipChangedFromPrevious || report.matchesBaseline == false ||
                    (report.overallVerdict == .caution && !mutedWarning) {
            verdict = .caution
        } else {
            verdict = .ready
        }
    }

    var noPendingAlerts: Bool { verdict == .ready && mutedCount > 0 }
}

/// Persisted user preferences for shadowStable.
public struct AppSettings: Codable, Sendable, Equatable, Hashable {
    public static let validCheckIntervals: [Int] = [1, 2, 3, 5, 10, 15, 30, 60]
    public static let validPauseDurationsMinutes: [Int] = [15, 30, 60]
    public static let defaultCheckIntervalMinutes: Int = 10
    public static let `default` = AppSettings()

    public var baselineIP: String?
    public var additionalBaselineIPs: [String]
    public var allowedCountryCodes: [String]
    public var passiveMonitoringEnabled: Bool
    public var passiveCheckIntervalMinutes: Int
    public var notifyOnIPChange: Bool
    public var keepRunningInMenuBar: Bool
    public var launchAtLogin: Bool

    // Probe policy options
    public var ignoreStripeDependencyWarning: Bool
    public var expectPublicUDPBlocked: Bool
    public var recoveryMode: GuardRecoveryMode
    var checkAlerts: [String: CheckAlertRule] = [:]

    // Anomaly Kill-Switch Guard settings
    public var autoKillOnAnomalyEnabled: Bool
    public var killOnBaselineMismatch: Bool
    public var killOnBlockedVerdict: Bool
    public var killOnNetworkUnreachable: Bool
    public var confirmBaselineMismatchBeforeKill: Bool
    public var blockRelaunchWhileTripped: Bool
    public var guardPausedUntil: Date?
    public var guardTargetApps: [GuardTargetApp]

    public init(
        baselineIP: String? = nil,
        additionalBaselineIPs: [String] = [],
        allowedCountryCodes: [String] = [],
        passiveMonitoringEnabled: Bool = true,
        passiveCheckIntervalMinutes: Int = AppSettings.defaultCheckIntervalMinutes,
        notifyOnIPChange: Bool = true,
        keepRunningInMenuBar: Bool = true,
        launchAtLogin: Bool = false,
        ignoreStripeDependencyWarning: Bool = false,
        expectPublicUDPBlocked: Bool = false,
        recoveryMode: GuardRecoveryMode = .byCause,
        autoKillOnAnomalyEnabled: Bool = false,
        killOnBaselineMismatch: Bool = true,
        killOnBlockedVerdict: Bool = true,
        killOnNetworkUnreachable: Bool = false,
        confirmBaselineMismatchBeforeKill: Bool = false,
        blockRelaunchWhileTripped: Bool = true,
        guardPausedUntil: Date? = nil,
        guardTargetApps: [GuardTargetApp] = GuardTargetApp.defaultTargets
    ) {
        let normalizedPrimary = StabilityReport.normalizeIP(baselineIP)
        self.baselineIP = normalizedPrimary
        self.additionalBaselineIPs = Self.sanitizeAdditionalIPs(
            additionalBaselineIPs,
            excludingPrimary: normalizedPrimary
        )
        self.allowedCountryCodes = Self.sanitizeCountryCodes(allowedCountryCodes)
        self.passiveMonitoringEnabled = passiveMonitoringEnabled
        self.passiveCheckIntervalMinutes = Self.sanitizeInterval(passiveCheckIntervalMinutes)
        self.notifyOnIPChange = notifyOnIPChange
        self.keepRunningInMenuBar = keepRunningInMenuBar
        self.launchAtLogin = launchAtLogin
        self.ignoreStripeDependencyWarning = ignoreStripeDependencyWarning
        self.expectPublicUDPBlocked = expectPublicUDPBlocked
        self.recoveryMode = recoveryMode
        self.autoKillOnAnomalyEnabled = autoKillOnAnomalyEnabled
        self.killOnBaselineMismatch = killOnBaselineMismatch
        self.killOnBlockedVerdict = killOnBlockedVerdict
        self.killOnNetworkUnreachable = killOnNetworkUnreachable
        self.confirmBaselineMismatchBeforeKill = confirmBaselineMismatchBeforeKill
        self.blockRelaunchWhileTripped = blockRelaunchWhileTripped
        self.guardPausedUntil = guardPausedUntil
        self.guardTargetApps = guardTargetApps
    }

    public static func sanitizeInterval(_ minutes: Int) -> Int {
        if validCheckIntervals.contains(minutes) {
            return minutes
        }
        if minutes <= 1 { return 1 }
        return validCheckIntervals.min(by: { abs($0 - minutes) < abs($1 - minutes) })
            ?? defaultCheckIntervalMinutes
    }

    public static func sanitizeAdditionalIPs(_ rawIPs: [String], excludingPrimary primary: String?) -> [String] {
        var seen = Set<String>()
        if let primary = StabilityReport.normalizeIP(primary) {
            seen.insert(primary)
        }
        var result: [String] = []
        for raw in rawIPs {
            guard let clean = StabilityReport.normalizeIP(raw),
                  seen.insert(clean).inserted else {
                continue
            }
            result.append(clean)
        }
        return result
    }

    public static func sanitizeCountryCodes(_ rawCodes: [String]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for raw in rawCodes {
            guard let clean = ProbeParsers.regionCode(raw),
                  seen.insert(clean).inserted else {
                continue
            }
            result.append(clean)
        }
        return result
    }

    private static func validTargets(_ targets: [GuardTargetApp]) -> Bool {
        var ids = Set<UUID>()
        return targets.allSatisfy { $0.hasValidIdentity && ids.insert($0.id).inserted }
    }

    var hasValidGuardFields: Bool {
        (baselineIP.map(IPAddressValidator.isValidIPv4) ?? true) &&
            additionalBaselineIPs.allSatisfy(IPAddressValidator.isValidIPv4) &&
            allowedCountryCodes.allSatisfy { ProbeParsers.regionCode($0) != nil } &&
            Self.validTargets(guardTargetApps)
    }

    public var allBaselineIPs: [String] {
        var result: [String] = []
        if let primary = StabilityReport.normalizeIP(baselineIP) {
            result.append(primary)
        }
        result.append(contentsOf: Self.sanitizeAdditionalIPs(additionalBaselineIPs, excludingPrimary: baselineIP))
        return result
    }

    public var hasBaselineIPs: Bool {
        !allBaselineIPs.isEmpty
    }

    public var hasAllowedCountries: Bool {
        !allowedCountryCodes.isEmpty
    }

    public var baselineSummaryText: String {
        let all = allBaselineIPs
        guard let first = all.first else { return L10n.text("common.unset") }
        if all.count == 1 {
            return first
        }
        return L10n.text("baseline.summary", first, all.count)
    }

    public func matchesAllowedBaseline(ip: String?) -> Bool? {
        StabilityReport.computeMatchesBaseline(
            currentIP: ip,
            baselineIP: baselineIP,
            additionalBaselineIPs: additionalBaselineIPs
        )
    }

    public func matchesAllowedCountry(countryCode: String?) -> Bool? {
        StabilityReport.computeMatchesAllowedCountry(
            countryCode: countryCode,
            allowedCountryCodes: allowedCountryCodes
        )
    }

    public func isGuardPaused(at now: Date = Date()) -> Bool {
        guard let until = guardPausedUntil else { return false }
        return until > now
    }

    public func activeGuardPausedUntil(at now: Date = Date()) -> Date? {
        guard let until = guardPausedUntil, until > now else { return nil }
        return until
    }

    public var enabledGuardTargets: [GuardTargetApp] {
        guardTargetApps.filter(\.isEnabled)
    }

    var guardEnabled: Bool {
        autoKillOnAnomalyEnabled && !isGuardPaused() && guardTargetApps.contains(where: \.isEnabled)
    }

    var hasEffectiveGuardRule: Bool {
        killOnBlockedVerdict || killOnNetworkUnreachable ||
            (killOnBaselineMismatch && (hasBaselineIPs || hasAllowedCountries))
    }

    func allowsLaunch(ip: String?, country: String?) -> Bool {
        guard let ip, IPAddressValidator.isValidIPv4(ip) else { return false }
        return (!hasBaselineIPs || matchesAllowedBaseline(ip: ip) == true)
            && (!hasAllowedCountries || matchesAllowedCountry(countryCode: country) == true)
    }

    public var sanitized: AppSettings {
        var result = AppSettings(
            baselineIP: baselineIP,
            additionalBaselineIPs: additionalBaselineIPs,
            allowedCountryCodes: allowedCountryCodes,
            passiveMonitoringEnabled: passiveMonitoringEnabled,
            passiveCheckIntervalMinutes: passiveCheckIntervalMinutes,
            notifyOnIPChange: notifyOnIPChange,
            keepRunningInMenuBar: keepRunningInMenuBar,
            launchAtLogin: launchAtLogin,
            ignoreStripeDependencyWarning: ignoreStripeDependencyWarning,
            expectPublicUDPBlocked: expectPublicUDPBlocked,
            recoveryMode: recoveryMode,
            autoKillOnAnomalyEnabled: autoKillOnAnomalyEnabled,
            killOnBaselineMismatch: killOnBaselineMismatch,
            killOnBlockedVerdict: killOnBlockedVerdict,
            killOnNetworkUnreachable: killOnNetworkUnreachable,
            confirmBaselineMismatchBeforeKill: confirmBaselineMismatchBeforeKill,
            blockRelaunchWhileTripped: blockRelaunchWhileTripped,
            guardPausedUntil: guardPausedUntil,
            guardTargetApps: guardTargetApps
        )
        result.checkAlerts = checkAlerts
        return result
    }

    private enum CodingKeys: String, CodingKey {
        case baselineIP
        case additionalBaselineIPs
        case allowedCountryCodes
        case passiveMonitoringEnabled
        case passiveCheckIntervalMinutes
        case notifyOnIPChange
        case keepRunningInMenuBar
        case launchAtLogin
        case ignoreStripeDependencyWarning
        case expectPublicUDPBlocked
        case recoveryMode
        case checkAlerts
        case autoKillOnAnomalyEnabled
        case killOnBaselineMismatch
        case killOnBlockedVerdict
        case killOnNetworkUnreachable
        case confirmBaselineMismatchBeforeKill
        case blockRelaunchWhileTripped
        case guardPausedUntil
        case guardTargetApps
    }

    // A per-decode flag lets the store protect the original bytes before a
    // later settings change persists a safe, partially recovered configuration.
    struct DecodeStatus: Sendable {
        static let key = CodingUserInfoKey(rawValue: "shadowStable.settingsDecodeStatus")!
        private let flag = OSAllocatedUnfairLock(initialState: false)
        var recovered: Bool { flag.withLock { $0 } }
        func markRecovered() { flag.withLock { $0 = true } }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let status = decoder.userInfo[DecodeStatus.key] as? DecodeStatus
        let autoKill = try container.decodeIfPresent(Bool.self, forKey: .autoKillOnAnomalyEnabled) ?? false
        // Never keep just the valid subset of an allowlist. It could turn a
        // previously permitted exit into a mismatch when the user enables guard.
        let baseline: String?
        let additional: [String]
        do {
            let primary = try container.decodeIfPresent(String.self, forKey: .baselineIP)
            let backups = try container.decodeIfPresent([String].self, forKey: .additionalBaselineIPs) ?? []
            guard primary.map(IPAddressValidator.isValidIPv4) ?? true, backups.allSatisfy(IPAddressValidator.isValidIPv4) else {
                throw DecodingError.dataCorruptedError(forKey: .baselineIP, in: container, debugDescription: "Invalid IPv4 allowlist")
            }
            baseline = primary
            additional = backups
        } catch {
            if autoKill { throw error }
            status?.markRecovered()
            baseline = nil
            additional = []
        }
        let countries = try? (container.decodeIfPresent([String].self, forKey: .allowedCountryCodes) ?? [])
        let validCountries = countries?.allSatisfy { ProbeParsers.regionCode($0) != nil } == true
        // Default suggestions are for new settings only. A legacy file must
        // explicitly authorize each target, including its enabled state.
        let targets = try? (container.decodeIfPresent([GuardTargetApp].self, forKey: .guardTargetApps) ?? [])
        let validTargets = targets.map(Self.validTargets) == true
        if !validCountries || !validTargets { status?.markRecovered() }
        let passiveEnabled = try container.decodeIfPresent(Bool.self, forKey: .passiveMonitoringEnabled) ?? true
        let interval = try container.decodeIfPresent(Int.self, forKey: .passiveCheckIntervalMinutes) ?? Self.defaultCheckIntervalMinutes
        let notify = try container.decodeIfPresent(Bool.self, forKey: .notifyOnIPChange) ?? true
        let menuBar = try container.decodeIfPresent(Bool.self, forKey: .keepRunningInMenuBar) ?? true
        let launch = try container.decodeIfPresent(Bool.self, forKey: .launchAtLogin) ?? false
        let ignoreStripe = try container.decodeIfPresent(Bool.self, forKey: .ignoreStripeDependencyWarning) ?? false
        let expectedUDP: Bool
        let recovery: GuardRecoveryMode
        do {
            expectedUDP = try container.decodeIfPresent(Bool.self, forKey: .expectPublicUDPBlocked) ?? false
        } catch {
            expectedUDP = false
            status?.markRecovered()
        }
        do {
            recovery = try container.decodeIfPresent(GuardRecoveryMode.self, forKey: .recoveryMode) ?? .byCause
        } catch {
            recovery = .manual
            status?.markRecovered()
        }
        let killBaseline = try container.decodeIfPresent(Bool.self, forKey: .killOnBaselineMismatch) ?? true
        let killBlocked = try container.decodeIfPresent(Bool.self, forKey: .killOnBlockedVerdict) ?? true
        let killUnreachable = try container.decodeIfPresent(Bool.self, forKey: .killOnNetworkUnreachable) ?? false
        let confirmBeforeKill = try container.decodeIfPresent(Bool.self, forKey: .confirmBaselineMismatchBeforeKill) ?? false
        let blockRelaunch = try container.decodeIfPresent(Bool.self, forKey: .blockRelaunchWhileTripped) ?? true
        let pausedUntil = try container.decodeIfPresent(Date.self, forKey: .guardPausedUntil)
        self.init(
            baselineIP: baseline,
            additionalBaselineIPs: additional,
            allowedCountryCodes: validCountries ? (countries ?? []) : [],
            passiveMonitoringEnabled: passiveEnabled,
            passiveCheckIntervalMinutes: interval,
            notifyOnIPChange: notify,
            keepRunningInMenuBar: menuBar,
            launchAtLogin: launch,
            ignoreStripeDependencyWarning: ignoreStripe,
            expectPublicUDPBlocked: expectedUDP,
            recoveryMode: recovery,
            autoKillOnAnomalyEnabled: autoKill,
            killOnBaselineMismatch: killBaseline,
            killOnBlockedVerdict: killBlocked,
            killOnNetworkUnreachable: killUnreachable,
            confirmBaselineMismatchBeforeKill: confirmBeforeKill,
            blockRelaunchWhileTripped: blockRelaunch,
            guardPausedUntil: pausedUntil,
            guardTargetApps: validTargets ? (targets ?? []) : []
        )
        // Malformed display preferences must not disable protection or authorize new targets.
        if let rules = try? container.decode([String: CheckAlertRule.Stored].self, forKey: .checkAlerts) {
            for (id, stored) in rules where L10n.checkIDs.contains(id) {
                guard let rule = stored.rule, rule.valid, rule != CheckAlertRule() else { continue }
                checkAlerts[id] = rule
            }
        }
    }
}

/// Filter parameters for querying history entries.
public struct HistoryFilter: Sendable, Equatable, Hashable {
    public var triggers: Set<RecordTrigger>?
    public var changedOnly: Bool
    public var baselineMismatchOnly: Bool
    public var searchText: String
    public var limit: Int?

    public static let all = HistoryFilter()

    public init(
        triggers: Set<RecordTrigger>? = nil,
        changedOnly: Bool = false,
        baselineMismatchOnly: Bool = false,
        searchText: String = "",
        limit: Int? = nil
    ) {
        self.triggers = triggers
        self.changedOnly = changedOnly
        self.baselineMismatchOnly = baselineMismatchOnly
        self.searchText = searchText
        self.limit = limit
    }
}

// MARK: - Private Utilities

private extension String {
    var nilIfEmpty: String? {
        isEmpty ? nil : self
    }
}
