import Foundation

// MARK: - Actor-Protected 30-Minute Per-IP Secondary Risk Cache (with Rate-Limit Cooldown)

/// In-memory 30-minute per-IP TTL cache protecting secondary risk API quotas
/// (`proxycheck.io` 100/day free tier, `my.ippure.com`, `blackbox.ipinfo.app`),
/// plus negative-caching cooldown when `proxycheck.io` returns HTTP 429 or `status == "denied"`.
public actor SecondaryRiskCache {
    private struct Entry<Value: Sendable>: Sendable {
        let value: Value
        let storedAt: Date
    }

    private let ttlSeconds: TimeInterval
    private let maxEntries: Int
    private var proxyCheckEntries: [String: Entry<IPRiskInfo>] = [:]
    private var ipPureEntries: [String: Entry<IPPureInfo>] = [:]
    private var blackboxEntries: [String: Entry<Bool>] = [:]
    private var proxyCheckRateLimitedUntil: Date?

    public init(ttlSeconds: TimeInterval = 30 * 60, maxEntries: Int = 64) {
        self.ttlSeconds = max(1, ttlSeconds)
        self.maxEntries = max(1, maxEntries)
    }

    public func proxyCheck(for ip: String, now: Date = Date()) -> IPRiskInfo? {
        lookup(ip, in: &proxyCheckEntries, now: now)
    }

    public func storeProxyCheck(_ value: IPRiskInfo, for ip: String, now: Date = Date()) {
        proxyCheckRateLimitedUntil = nil
        store(value, for: ip, in: &proxyCheckEntries, now: now)
    }

    public func isProxyCheckRateLimited(now: Date = Date()) -> Bool {
        guard let until = proxyCheckRateLimitedUntil else { return false }
        if now < until {
            return true
        }
        proxyCheckRateLimitedUntil = nil
        return false
    }

    public func recordProxyCheckRateLimited(cooldownSeconds: TimeInterval = 30 * 60, now: Date = Date()) {
        proxyCheckRateLimitedUntil = now.addingTimeInterval(max(1, cooldownSeconds))
    }

    public func ipPure(for ip: String, now: Date = Date()) -> IPPureInfo? {
        lookup(ip, in: &ipPureEntries, now: now)
    }

    public func storeIPPure(_ value: IPPureInfo, for ip: String, now: Date = Date()) {
        guard value.ip == ip else { return }
        store(value, for: ip, in: &ipPureEntries, now: now)
    }

    public func blackbox(for ip: String, now: Date = Date()) -> Bool? {
        lookup(ip, in: &blackboxEntries, now: now)
    }

    public func storeBlackbox(_ value: Bool, for ip: String, now: Date = Date()) {
        store(value, for: ip, in: &blackboxEntries, now: now)
    }

    private func lookup<V: Sendable>(
        _ ip: String,
        in map: inout [String: Entry<V>],
        now: Date
    ) -> V? {
        guard let entry = map[ip] else { return nil }
        if now.timeIntervalSince(entry.storedAt) < ttlSeconds {
            return entry.value
        }
        map.removeValue(forKey: ip)
        return nil
    }

    private func store<V: Sendable>(
        _ value: V,
        for ip: String,
        in map: inout [String: Entry<V>],
        now: Date
    ) {
        if map.count >= maxEntries && map[ip] == nil {
            map = map.filter { now.timeIntervalSince($0.value.storedAt) < ttlSeconds }
            if map.count >= maxEntries,
               let oldestKey = map.min(by: { $0.value.storedAt < $1.value.storedAt })?.key {
                map.removeValue(forKey: oldestKey)
            }
        }
        map[ip] = Entry(value: value, storedAt: now)
    }
}

// MARK: - Pure Multi-Database Risk Consensus Evaluator

public enum RiskConsensusEvaluator {
    public struct TrustScoreEvaluation: Sendable, Equatable {
        public let effectiveScore: Double?
        public let effectiveLabel: String?
        public let check: CheckItemResult
    }

    /// Returns `true` iff Stage 2 should concurrently cross-verify via `proxycheck.io` & `my.ippure.com`.
    /// Clean residential/ISP primary responses return `false` so zero extra external requests are made.
    public static func needsCrossVerification(_ primary: IPRiskInfo?) -> Bool {
        guard let primary, let score = primary.trustScore else { return true }
        return primary.isDatacenter != false
            || primary.isResidential != true
            || primary.companyType == "hosting"
            || primary.asnKind == "hosting"
            || primary.datacenterName?.isEmpty == false
            || score < 80
            || !hasCompleteCleanFlags(primary)
    }

    private static func hasCompleteCleanFlags(_ info: IPRiskInfo?) -> Bool {
        guard let info else { return false }
        return info.isVPN == false && info.isProxy == false && info.isTor == false
            && info.isAbuser == false && info.isCrawler == false
    }

    /// Returns `true` iff no authoritative source flagged VPN/Proxy/Tor/Abuser.
    public static func hasNoSecurityFlag(_ consensus: RiskConsensusResult) -> Bool {
        !hasSecurityFlag(consensus.primary)
            && !hasSecurityFlag(consensus.proxyCheck)
            && (consensus.blackboxIsProxy != true)
    }

    /// Evaluates `rep.ip_type` using deterministic multi-database consensus rules.
    /// - Eliminates single-database broadcast/transfer-block mislabeling.
    /// - Preserves `.warn` for genuine VPS / cloud datacenters.
    /// - Never lets `my.ippure.com` alone downgrade or veto a clean IP.
    public static func evaluateIPType(
        consensus: RiskConsensusResult,
        ptrHostname: String?
    ) -> CheckItemResult {
        guard consensus.primary != nil || consensus.proxyCheck != nil else {
            return CheckItemResult(
                id: "rep.ip_type",
                category: .reputation,
                title: L10n.text("probe.rep.ip_type.title"),
                status: .warn,
                value: L10n.text("flags.incomplete"),
                detail: L10n.text("type.noData"),
                latencyMs: nil
            )
        }

        let primary = consensus.primary
        let proxyCheck = consensus.proxyCheck
        let ipPure = consensus.ipPure
        let ptrFlagged = ptrHostname.map { ProbeParsers.hasDatacenterPTRKeyword($0) } ?? false
        let primaryASNKind = primary?.asnKind?.lowercased()
        let primaryDCName = primary?.datacenterName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let isBroadcast = (primary?.isBroadcast == true) || (ipPure?.isBroadcast == true)

        // 1. Residential / ISP evidence votes
        var resVotes = 0
        if primary?.isResidential == true { resVotes += 1 }
        if let kind = primaryASNKind, kind == "residential" || kind == "isp" { resVotes += 1 }
        let proxyCheckConfirmsResidential = (proxyCheck?.isResidential == true && proxyCheck?.isProxy == false)
        if proxyCheckConfirmsResidential { resVotes += 1 }
        let ipPureConfirmsResidential = (ipPure?.isResidential == true && (ipPure?.fraudScore ?? 100) <= 30)
        if ipPureConfirmsResidential { resVotes += 1 }

        // 2. Datacenter evidence votes & hard datacenter signals
        var dcVotes = 0
        let primaryFlagsDC = (primary?.isDatacenter == true || primary?.companyType == "hosting")
        if primaryFlagsDC { dcVotes += 1 }
        let proxyCheckFlagsDC = (proxyCheck?.isDatacenter == true)
        if proxyCheckFlagsDC { dcVotes += 1 }
        if ptrFlagged { dcVotes += 1 }

        let hasHardDatacenterSignal = ptrFlagged || !primaryDCName.isEmpty || (primaryASNKind == "hosting")

        // 3. No-security-flag prerequisite
        let noSecurityFlag = hasNoSecurityFlag(consensus)
        let hasExternalResidential = proxyCheckConfirmsResidential || ipPureConfirmsResidential
        let effectiveCompanyType = primary?.companyType ?? proxyCheck?.companyType
        let hasResidentialOrISPSignal = primary?.isResidential == true
            || primaryASNKind == "residential" || primaryASNKind == "isp"
            || proxyCheckConfirmsResidential
            || (primary?.companyType == "isp")
            || (proxyCheck?.companyType == "isp")
            || (primary?.isMobile == true)
            || (proxyCheck?.isMobile == true)

        // 4. Deterministic final status mapping

        // Branch A: Hard datacenter signals OR >= 2 datacenter votes -> confirmed datacenter (.warn)
        if hasHardDatacenterSignal || dcVotes >= 2 {
            return CheckItemResult(
                id: "rep.ip_type",
                category: .reputation,
                title: L10n.text("probe.rep.ip_type.title"),
                status: .warn,
                value: L10n.text("type.datacenter"),
                detail: formatAllSourcesDetail(consensus: consensus, ptrHostname: ptrHostname),
                latencyMs: nil
            )
        }

        // Branch B: Single-source datacenter/hosting flag (dcVotes == 1, no hard DC signals)
        if dcVotes == 1 {
            if noSecurityFlag
                && proxyCheck?.isDatacenter != true
                && hasExternalResidential
                && resVotes >= 2 {
                let value = isBroadcast ? L10n.text("type.broadcastVerified") : L10n.text("type.residentialVerified")
                return CheckItemResult(
                    id: "rep.ip_type",
                    category: .reputation,
                    title: L10n.text("probe.rep.ip_type.title"),
                    status: .pass,
                    value: value,
                    detail: formatConsensusOverrideDetail(
                        consensus: consensus,
                        ptrHostname: ptrHostname,
                        isBroadcast: isBroadcast
                    ),
                    latencyMs: nil
                )
            }
            return CheckItemResult(
                id: "rep.ip_type",
                category: .reputation,
                title: L10n.text("probe.rep.ip_type.title"),
                status: .warn,
                value: L10n.text("type.datacenter"),
                detail: formatAllSourcesDetail(consensus: consensus, ptrHostname: ptrHostname),
                latencyMs: nil
            )
        }

        // Branch C: Zero datacenter votes & no hard datacenter signals

        // C1. Pure Business line — never false-warns when clean
        if effectiveCompanyType == "business" {
            let anyConfirmedResidential = (primary?.isResidential == true)
                || proxyCheckConfirmsResidential
            if anyConfirmedResidential && noSecurityFlag {
                let value = isBroadcast ? L10n.text("type.broadcast") : L10n.text("type.businessResidential")
                return CheckItemResult(
                    id: "rep.ip_type",
                    category: .reputation,
                    title: L10n.text("probe.rep.ip_type.title"),
                    status: .pass,
                    value: value,
                    detail: formatAllSourcesDetail(consensus: consensus, ptrHostname: ptrHostname),
                    latencyMs: nil
                )
            }
            if noSecurityFlag {
                return CheckItemResult(
                    id: "rep.ip_type",
                    category: .reputation,
                    title: L10n.text("probe.rep.ip_type.title"),
                    status: .info,
                    value: L10n.text("type.business"),
                    detail: formatAllSourcesDetail(consensus: consensus, ptrHostname: ptrHostname),
                    latencyMs: nil
                )
            }
            return CheckItemResult(
                id: "rep.ip_type",
                category: .reputation,
                title: L10n.text("probe.rep.ip_type.title"),
                status: .warn,
                value: L10n.text("type.notResidentialBusiness"),
                detail: formatAllSourcesDetail(consensus: consensus, ptrHostname: ptrHostname),
                latencyMs: nil
            )
        }

        // C2. Clear residential / ISP (.pass)
        if hasResidentialOrISPSignal && (primary?.isDatacenter == false || proxyCheck?.isDatacenter == false) {
            let value: String
            if primary?.isResidential == true && primary?.companyType == "isp" {
                value = isBroadcast ? L10n.text("type.ispBroadcast") : L10n.text("type.isp")
            } else if primary?.isResidential == true || hasExternalResidential {
                value = isBroadcast ? L10n.text("type.broadcast") : L10n.text("type.residential")
            } else if primary?.isMobile == true || proxyCheck?.isMobile == true {
                value = L10n.text("type.mobile")
            } else {
                value = L10n.text("type.isp")
            }
            return CheckItemResult(
                id: "rep.ip_type",
                category: .reputation,
                title: L10n.text("probe.rep.ip_type.title"),
                status: .pass,
                value: value,
                detail: formatAllSourcesDetail(consensus: consensus, ptrHostname: ptrHostname),
                latencyMs: nil
            )
        }

        // C3. Explicitly non-residential with no residential corroboration
        if primary?.isResidential == false || proxyCheck?.isResidential == false {
            let value = effectiveCompanyType.map { L10n.text("type.nonResidential", $0.uppercased()) } ?? L10n.text("type.hosting")
            return CheckItemResult(
                id: "rep.ip_type",
                category: .reputation,
                title: L10n.text("probe.rep.ip_type.title"),
                status: .warn,
                value: value,
                detail: formatAllSourcesDetail(consensus: consensus, ptrHostname: ptrHostname),
                latencyMs: nil
            )
        }

        // C4. Insufficient classification metadata
        return CheckItemResult(
            id: "rep.ip_type",
            category: .reputation,
            title: L10n.text("probe.rep.ip_type.title"),
            status: .warn,
            value: L10n.text("type.unknown"),
            detail: formatAllSourcesDetail(consensus: consensus, ptrHostname: ptrHostname),
            latencyMs: nil
        )
    }

    /// Evaluates `rep.trust_score` with multi-source score comparison and median protection against
    /// single-database `50..<70` mislabeling when both `proxyCheck` and `ipPure` are clean.
    public static func evaluateTrustScore(
        consensus: RiskConsensusResult,
        isRestricted: Bool,
        countryCode: String?,
        latencyMs: Int?
    ) -> TrustScoreEvaluation {
        if isRestricted {
            let label = ProbeParsers.trustScoreLabel(score: 0, isRestricted: true)
            let check = CheckItemResult(
                id: "rep.trust_score",
                category: .reputation,
                title: L10n.text("probe.rep.trust_score.title"),
                status: .fail,
                value: L10n.text("trust.restricted"),
                detail: L10n.text("trust.zero", countryCode ?? "-"),
                latencyMs: latencyMs
            )
            return TrustScoreEvaluation(effectiveScore: 0.0, effectiveLabel: label, check: check)
        }

        let primaryScore = consensus.primary?.trustScore
        let proxyCheckScore = consensus.proxyCheck?.trustScore
        let ipPureTrustScore = consensus.ipPure?.fraudScore.map { 100.0 - $0 }

        guard let baseScore = primaryScore ?? proxyCheckScore else {
            let check = CheckItemResult(
                id: "rep.trust_score",
                category: .reputation,
                title: L10n.text("probe.rep.trust_score.title"),
                status: .warn,
                value: L10n.text("flags.incomplete"),
                detail: L10n.text("trust.unavailable"),
                latencyMs: latencyMs
            )
            return TrustScoreEvaluation(effectiveScore: nil, effectiveLabel: nil, check: check)
        }

        var effectiveScore = baseScore
        var usedMedianOverride = false

        // Only apply 3-source median when primary is in 50..<70 AND proxyCheck (risk<=15, proxy=no)
        // AND ipPure (fraud<=25) are both clean with zero security flags.
        if let pScore = primaryScore,
           (50.0..<70.0).contains(pScore),
           let pc = consensus.proxyCheck,
           let pcScore = pc.trustScore,
           pc.isProxy == false,
           pcScore >= 85.0,
           let pure = consensus.ipPure,
           let fraud = pure.fraudScore,
           fraud <= 25.0,
           let pureScore = ipPureTrustScore,
           hasNoSecurityFlag(consensus) {
            let sorted = [pScore, pcScore, pureScore].sorted()
            effectiveScore = sorted[1]
            usedMedianOverride = true
        }

        let label = ProbeParsers.trustScoreLabel(score: effectiveScore, isRestricted: false)
        let status: CheckStatus
        if effectiveScore < 50 {
            status = .fail
        } else if effectiveScore < 70 {
            status = .warn
        } else {
            status = .pass
        }

        let detail: String
        if consensus.hasCrossCheckSources {
            var comparisons: [String] = []
            if let pScore = primaryScore {
                comparisons.append("ip.net.coffee \(Int(pScore.rounded()))")
            }
            if let pcScore = proxyCheckScore {
                let risk = max(0, Int((100.0 - pcScore).rounded()))
                comparisons.append("proxycheck \(Int(pcScore.rounded()))(risk \(risk))")
            }
            if let fraud = consensus.ipPure?.fraudScore, let pureTrust = ipPureTrustScore {
                comparisons.append("ippure \(Int(pureTrust.rounded()))(fraud \(Int(fraud.rounded())))")
            }
            if let bb = consensus.blackboxIsProxy {
                comparisons.append("blackbox \(bb ? "Y" : "N")")
            }
            var combined = comparisons.joined(separator: " · ")
            if usedMedianOverride {
                combined += L10n.text("trust.median", Int(effectiveScore.rounded()))
            } else if let cidr = consensus.effectiveRisk?.cidr {
                combined += L10n.text("trust.range", cidr)
            }
            detail = combined
        } else {
            let sourceName = consensus.effectiveRisk?.source ?? "ip.net.coffee/api/iprisk"
            var single = L10n.text("trust.source", sourceName)
            if let cidr = consensus.effectiveRisk?.cidr {
                single += L10n.text("trust.estimate", cidr)
            }
            detail = single
        }

        let check = CheckItemResult(
            id: "rep.trust_score",
            category: .reputation,
            title: L10n.text("probe.rep.trust_score.title"),
            status: status,
            value: label,
            detail: detail,
            latencyMs: latencyMs
        )
        return TrustScoreEvaluation(effectiveScore: effectiveScore, effectiveLabel: label, check: check)
    }

    /// Evaluates `rep.security_flags` across primary + secondary risk sources.
    public static func evaluateSecurityFlags(consensus: RiskConsensusResult) -> CheckItemResult {
        var severeFlags: [String] = []
        var warnFlags: [String] = []

        func appendUnique(_ flag: String, to list: inout [String]) {
            if !list.contains(flag) {
                list.append(flag)
            }
        }

        for info in [consensus.primary, consensus.proxyCheck].compactMap({ $0 }) {
            if info.isTor == true { appendUnique("Tor", to: &severeFlags) }
            if info.isAbuser == true { appendUnique("Abuser", to: &severeFlags) }
            if info.isVPN == true { appendUnique("VPN", to: &warnFlags) }
            if info.isProxy == true { appendUnique("Proxy", to: &warnFlags) }
            if info.isCrawler == true { appendUnique("Crawler", to: &warnFlags) }
        }
        if consensus.blackboxIsProxy == true {
            appendUnique("Proxy", to: &warnFlags)
        }

        let abuserDetail = consensus.primary?.abuserScore.map { "abuser_score: \($0)" } ?? L10n.text("flags.noScore")
        let sourceSummary: String = {
            var srcs: [String] = []
            if let p = consensus.primary { srcs.append(p.source) }
            if let pc = consensus.proxyCheck { srcs.append(pc.source) }
            if let bb = consensus.blackboxIsProxy { srcs.append("blackbox.ipinfo.app=\(bb ? "Y" : "N")") }
            return srcs.joined(separator: " + ")
        }()

        if !severeFlags.isEmpty {
            let all = (severeFlags + warnFlags).joined(separator: " / ")
            return CheckItemResult(
                id: "rep.security_flags",
                category: .reputation,
                title: L10n.text("probe.rep.security_flags.title"),
                status: .fail,
                value: L10n.text("flags.high", all),
                detail: L10n.text("flags.source", sourceSummary, abuserDetail),
                latencyMs: nil
            )
        }

        if !warnFlags.isEmpty {
            let all = warnFlags.joined(separator: " / ")
            return CheckItemResult(
                id: "rep.security_flags",
                category: .reputation,
                title: L10n.text("probe.rep.security_flags.title"),
                status: .warn,
                value: L10n.text("flags.warning", all),
                detail: L10n.text("flags.source", sourceSummary, abuserDetail),
                latencyMs: nil
            )
        }

        guard hasCompleteCleanFlags(consensus.primary) else {
            return CheckItemResult(
                id: "rep.security_flags",
                category: .reputation,
                title: L10n.text("probe.rep.security_flags.title"),
                status: .warn,
                value: L10n.text("flags.partial"),
                detail: L10n.text("flags.partialHint"),
                latencyMs: nil
            )
        }

        var cleanDetail = L10n.text("flags.none", abuserDetail)
        if consensus.proxyCheck?.isProxy == false {
            cleanDetail += " · proxycheck=no"
        }
        if let bb = consensus.blackboxIsProxy {
            cleanDetail += " · blackbox=\(bb ? "Y" : "N")"
        }

        return CheckItemResult(
            id: "rep.security_flags",
            category: .reputation,
            title: L10n.text("probe.rep.security_flags.title"),
            status: .pass,
            value: L10n.text("flags.clean"),
            detail: cleanDetail,
            latencyMs: nil
        )
    }

    // MARK: - Private Formatting Helpers

    private static func hasSecurityFlag(_ info: IPRiskInfo?) -> Bool {
        guard let info else { return false }
        return info.isVPN == true
            || info.isProxy == true
            || info.isTor == true
            || info.isAbuser == true
            || info.isCrawler == true
    }

    private static func formatProxyCheckToken(_ pc: IPRiskInfo) -> String {
        let typeLabel: String = {
            switch pc.companyType?.lowercased() {
            case "residential": return "Residential"
            case "business": return "Business"
            case "hosting": return "Hosting"
            case "datacenter": return "Datacenter"
            case "vpn": return "VPN"
            case "wireless": return "Wireless"
            case "mobile": return "Mobile"
            case let other?: return other.capitalized
            case nil: return "Unknown"
            }
        }()
        var extra: [String] = []
        if let score = pc.trustScore {
            let risk = max(0, Int((100.0 - score).rounded()))
            extra.append("risk \(risk)")
        }
        if pc.isProxy == true {
            extra.append("proxy=yes")
        }
        if extra.isEmpty {
            return "proxycheck=\(typeLabel)"
        }
        return "proxycheck=\(typeLabel)(\(extra.joined(separator: ", ")))"
    }

    private static func formatIPPureToken(_ pure: IPPureInfo) -> String {
        let kind: String
        switch pure.isResidential {
        case .some(true): kind = L10n.text("type.home")
        case .some(false): kind = L10n.text("type.other")
        case .none: kind = L10n.text("common.unknown")
        }
        let broadcastTag = (pure.isBroadcast == true) ? L10n.text("type.broadcastTag") : ""
        let fraudTag = pure.fraudScore.map { "(fraud \(Int($0.rounded())))" } ?? ""
        return "ippure=\(kind)\(broadcastTag)\(fraudTag)"
    }

    private static func formatConsensusOverrideDetail(
        consensus: RiskConsensusResult,
        ptrHostname: String?,
        isBroadcast: Bool
    ) -> String {
        var evidence: [String] = []
        if let pc = consensus.proxyCheck {
            evidence.append(formatProxyCheckToken(pc))
        }
        if let pure = consensus.ipPure {
            evidence.append(formatIPPureToken(pure))
        }
        if let bb = consensus.blackboxIsProxy {
            evidence.append("blackbox=\(bb ? "Y" : "N")")
        }
        if let kind = consensus.primary?.asnKind {
            evidence.append("ip.net.coffee asn_kind=\(kind)")
        }
        if let ptr = ptrHostname {
            evidence.append("PTR=\(ptr)")
        }

        let primaryTag: String = {
            if let ct = consensus.primary?.companyType {
                return "company_type=\(ct)"
            }
            return "is_datacenter=true"
        }()
        let reasonSuffix = isBroadcast
            ? L10n.text("type.transfer", primaryTag)
            : L10n.text("type.consensus", primaryTag)

        return L10n.text("type.crossChecked", evidence.joined(separator: " · "), reasonSuffix)
    }

    private static func formatAllSourcesDetail(
        consensus: RiskConsensusResult,
        ptrHostname: String?
    ) -> String {
        var parts: [String] = []
        if let primary = consensus.primary {
            if let ct = primary.companyType { parts.append("company_type=\(ct)") }
            if let res = primary.isResidential { parts.append("isResidential=\(res)") }
            if let dc = primary.isDatacenter { parts.append("is_datacenter=\(dc)") }
            if let kind = primary.asnKind { parts.append("asn_kind=\(kind)") }
            if let dcName = primary.datacenterName, !dcName.isEmpty { parts.append("datacenter=\(dcName)") }
            if primary.isBroadcast == true { parts.append("isBroadcast=true") }
        }
        if let pc = consensus.proxyCheck {
            parts.append(formatProxyCheckToken(pc))
        }
        if let pure = consensus.ipPure {
            parts.append(formatIPPureToken(pure))
        }
        if let bb = consensus.blackboxIsProxy {
            parts.append("blackbox=\(bb ? "Y" : "N")")
        }
        if let ptr = ptrHostname {
            parts.append("PTR=\(ptr)")
        }
        return parts.joined(separator: " · ")
    }
}
