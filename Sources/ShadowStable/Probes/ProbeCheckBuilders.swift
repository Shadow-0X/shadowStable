import Foundation

// MARK: - Individual Check Builders (All 22 PROBE_SPEC Checks)

extension StabilityProbeService {
    // 1. ip.claude_exit
    internal func buildClaudeExitCheck(
        mainProbe: TraceProbeOutcome?,
        isRestrictedRegion: Bool
    ) -> CheckItemResult {
        if let mainProbe, mainProbe.trace == nil, let code = mainProbe.statusCode {
            let value = (200..<300).contains(code) ? L10n.text("exit.unknown") : "HTTP \(code)"
            return CheckItemResult(
                id: "ip.claude_exit", category: .ipIdentity, title: L10n.text("probe.ip.claude_exit.title"),
                status: .warn, value: value, detail: L10n.text("exit.malformed"),
                latencyMs: mainProbe.latencyMs
            )
        }
        guard let mainProbe, let trace = mainProbe.trace else {
            return CheckItemResult(
                id: "ip.claude_exit",
                category: .ipIdentity,
                title: L10n.text("probe.ip.claude_exit.title"),
                status: .fail,
                value: L10n.text("probe.unreachable"),
                detail: L10n.text("exit.failed", mainProbe?.errorDescription ?? L10n.text("probe.disconnected")),
                latencyMs: mainProbe?.latencyMs,
                failureReason: .unreachable
            )
        }

        let locPart = trace.loc ?? L10n.text("region.unknown")
        let coloPart = trace.colo ?? "-"
        let value = "\(trace.ip) · \(locPart) · \(coloPart)"

        if isRestrictedRegion {
            return CheckItemResult(
                id: "ip.claude_exit",
                category: .ipIdentity,
                title: L10n.text("probe.ip.claude_exit.title"),
                status: .fail,
                value: value,
                detail: L10n.text("exit.restricted", locPart, trace.tls ?? "-", trace.warp ?? "off"),
                latencyMs: mainProbe.latencyMs,
                failureReason: .restrictedRegion
            )
        }

        if trace.isIPv6 {
            return CheckItemResult(
                id: "ip.claude_exit",
                category: .ipIdentity,
                title: L10n.text("probe.ip.claude_exit.title"),
                status: .warn,
                value: value,
                detail: L10n.text("exit.ipv6", trace.tls ?? "-"),
                latencyMs: mainProbe.latencyMs
            )
        }

        return CheckItemResult(
            id: "ip.claude_exit",
            category: .ipIdentity,
            title: L10n.text("probe.ip.claude_exit.title"),
            status: trace.loc == nil ? .warn : .pass,
            value: value,
            detail: L10n.text("exit.source", trace.tls ?? "-", trace.http ?? "-", trace.warp ?? "off"),
            latencyMs: mainProbe.latencyMs
        )
    }

    // 2. ip.stability_baseline
    internal func buildStabilityBaselineCheck(
        primaryIP: String?,
        secondProbe: TraceProbeOutcome?,
        baselineIP: String?,
        additionalBaselineIPs: [String],
        allowedCountryCodes: [String],
        countryCode: String?,
        previousIP: String?,
        matchesBaseline: Bool?,
        matchesAllowedCountry: Bool?,
        ipChangedFromPrevious: Bool
    ) -> CheckItemResult {
        guard let primaryIP else {
            return CheckItemResult(
                id: "ip.stability_baseline",
                category: .ipIdentity,
                title: L10n.text("probe.ip.stability_baseline.title"),
                status: .warn,
                value: L10n.text("stability.unavailable"),
                detail: L10n.text("stability.noIP"),
                latencyMs: nil
            )
        }

        guard let second = secondProbe?.trace else {
            return CheckItemResult(
                id: "ip.stability_baseline", category: .ipIdentity, title: L10n.text("probe.ip.stability_baseline.title"),
                status: .warn, value: L10n.text("stability.incomplete"),
                detail: L10n.text("stability.noSecondIP"), latencyMs: secondProbe?.latencyMs
            )
        }

        // A new restricted route takes precedence over ordinary drift, even
        // when only the country changed or the retest returned IPv6.
        let secondIP = second.ip
        if let loc = second.loc, ProbeConstants.restrictedCountryCodes.contains(loc),
           secondIP != primaryIP || loc != countryCode {
            return CheckItemResult(
                id: "ip.stability_baseline", category: .ipIdentity, title: L10n.text("probe.ip.stability_baseline.title"),
                status: .fail, value: L10n.text("region.restricted", loc),
                detail: "\(secondIP) · " + L10n.text("exit.restricted", loc, second.tls ?? "-", second.warp ?? "off"),
                latencyMs: secondProbe?.latencyMs, failureReason: .restrictedRegion
            )
        }

        let allAllowedIPs = (baselineIP.map { [$0] } ?? []) + additionalBaselineIPs
        if secondIP != primaryIP {
            let outside = second.isIPv4 && !allAllowedIPs.isEmpty && !allAllowedIPs.contains(secondIP)
            return CheckItemResult(
                id: "ip.stability_baseline",
                category: .ipIdentity,
                title: L10n.text("probe.ip.stability_baseline.title"),
                status: .warn,
                value: outside ? L10n.text("stability.differs") : L10n.text("stability.drift"),
                detail: L10n.text("stability.driftHint", primaryIP, secondIP),
                latencyMs: secondProbe?.latencyMs
            )
        }

        if let loc = second.loc, let countryCode, loc != countryCode {
            let outside = !allowedCountryCodes.isEmpty && !allowedCountryCodes.contains(loc)
            return CheckItemResult(
                id: "ip.stability_baseline", category: .ipIdentity, title: L10n.text("probe.ip.stability_baseline.title"),
                status: .warn, value: outside ? L10n.text("region.outside", loc) : "\(countryCode) → \(loc)",
                detail: L10n.text("stability.regionChanged", countryCode, loc),
                latencyMs: secondProbe?.latencyMs
            )
        }

        if matchesBaseline == false, !allAllowedIPs.isEmpty {
            let allowDesc = allAllowedIPs.count == 1
                ? L10n.text("stability.baseline", allAllowedIPs[0])
                : L10n.text("stability.allowed", allAllowedIPs.joined(separator: L10n.text("list.separator")))
            return CheckItemResult(
                id: "ip.stability_baseline",
                category: .ipIdentity,
                title: L10n.text("probe.ip.stability_baseline.title"),
                status: .warn,
                value: L10n.text("stability.differs"),
                detail: L10n.text("stability.differsHint", primaryIP, allowDesc),
                latencyMs: secondProbe?.latencyMs
            )
        }

        if !allowedCountryCodes.isEmpty && (countryCode == nil || second.loc == nil || matchesAllowedCountry == nil) {
            return CheckItemResult(
                id: "ip.stability_baseline", category: .ipIdentity, title: L10n.text("probe.ip.stability_baseline.title"),
                status: .warn, value: L10n.text("region.unknown"), detail: L10n.text("stability.noRegion"), latencyMs: secondProbe?.latencyMs
            )
        }

        if matchesAllowedCountry == false, !allowedCountryCodes.isEmpty {
            return CheckItemResult(
                id: "ip.stability_baseline",
                category: .ipIdentity,
                title: L10n.text("probe.ip.stability_baseline.title"),
                status: .warn,
                value: L10n.text("stability.regional"),
                detail: L10n.text("stability.regionHint", countryCode ?? L10n.text("common.unknown"), allowedCountryCodes.joined(separator: "/")),
                latencyMs: secondProbe?.latencyMs
            )
        }

        if ipChangedFromPrevious, let previousIP {
            let backupHint = (matchesBaseline == true && baselineIP != primaryIP) ? L10n.text("stability.backupHint") : ""
            return CheckItemResult(
                id: "ip.stability_baseline",
                category: .ipIdentity,
                title: L10n.text("probe.ip.stability_baseline.title"),
                status: .warn,
                value: L10n.text("stability.changed"),
                detail: L10n.text("stability.changedHint", previousIP, primaryIP, backupHint),
                latencyMs: secondProbe?.latencyMs, evidence: .changedBetweenChecks
            )
        }

        var valueParts: [String] = []
        var detailParts: [String] = []
        if matchesBaseline == true {
            if let baselineIP, primaryIP == baselineIP {
                valueParts.append(L10n.text("stability.primary"))
                let backupSuffix = additionalBaselineIPs.isEmpty ? "" : L10n.text("stability.backups", additionalBaselineIPs.count)
                detailParts.append(L10n.text("stability.match", baselineIP, backupSuffix))
            } else {
                valueParts.append(L10n.text("stability.backup"))
                detailParts.append(L10n.text("stability.backupMatch", primaryIP))
            }
        } else if let previousIP {
            valueParts.append(L10n.text("stability.same"))
            detailParts.append(L10n.text("stability.sameHint", previousIP))
        } else {
            valueParts.append(L10n.text("stability.first"))
            detailParts.append(L10n.text("stability.noBaseline"))
        }

        if !allowedCountryCodes.isEmpty, let countryCode {
            detailParts.append(L10n.text("stability.regionMatch", countryCode, allowedCountryCodes.joined(separator: "/")))
        }

        valueParts.append(L10n.text("stability.stable"))
        detailParts.append(L10n.text("stability.retest", primaryIP))

        return CheckItemResult(
            id: "ip.stability_baseline",
            category: .ipIdentity,
            title: L10n.text("probe.ip.stability_baseline.title"),
            status: .pass,
            value: valueParts.joined(separator: " · "),
            detail: detailParts.joined(separator: L10n.text("list.details")),
            latencyMs: secondProbe?.latencyMs
        )
    }

    // 3. ip.split_consistency
    internal func buildSplitConsistencyCheck(
        traceResults: [TraceProbeOutcome],
        ipInfoData: IPInfoData?,
        primaryIP: String?
    ) -> CheckItemResult {
        let total = traceResults.count
        let reachable = traceResults.filter { $0.trace != nil }
        let avgLatency: Int? = {
            let values = reachable.compactMap(\.latencyMs)
            guard !values.isEmpty else { return nil }
            return values.reduce(0, +) / values.count
        }()

        let failedCore = traceResults.filter { $0.target.isCore && $0.trace == nil }
        let restrictedHits = reachable.filter { outcome in
            guard let loc = outcome.trace?.loc else { return false }
            return ProbeConstants.restrictedCountryCodes.contains(loc)
        }

        if !restrictedHits.isEmpty {
            let desc = restrictedHits.map { "\($0.target.host)=\($0.trace?.ip ?? "-")(\($0.trace?.loc ?? "?"))" }.joined(separator: ", ")
            return CheckItemResult(
                id: "ip.split_consistency",
                category: .ipIdentity,
                title: L10n.text("probe.ip.split_consistency.title"),
                status: .fail,
                value: L10n.text("split.restricted"),
                detail: L10n.text("split.restrictedHint", desc),
                latencyMs: avgLatency,
                failureReason: .restrictedRegion
            )
        }

        if !failedCore.isEmpty {
            let allResponded = failedCore.allSatisfy(\.respondedWithoutTrace)
            let details = failedCore.map { outcome -> String in
                if let err = outcome.errorDescription, !err.isEmpty {
                    return "\(outcome.target.host)(\(err))"
                }
                return outcome.target.host
            }.joined(separator: ", ")
            return CheckItemResult(
                id: "ip.split_consistency",
                category: .ipIdentity,
                title: L10n.text("probe.ip.split_consistency.title"),
                status: allResponded ? .warn : .fail,
                value: allResponded ? L10n.text("split.incomplete") : L10n.text("split.unavailable", reachable.count, total),
                detail: L10n.text("split.issue", details),
                latencyMs: avgLatency,
                failureReason: allResponded ? nil : .unreachable
            )
        }

        let uniqueIPs = Array(Set(reachable.compactMap { $0.trace?.ip })).sorted()
        if uniqueIPs.count >= 2 {
            let grouped = Dictionary(grouping: reachable, by: { $0.trace?.ip ?? "?" })
                .map { ip, list in "\(ip): \(list.map(\.target.host).joined(separator: ","))" }
                .sorted()
                .joined(separator: " | ")
            return CheckItemResult(
                id: "ip.split_consistency",
                category: .ipIdentity,
                title: L10n.text("probe.ip.split_consistency.title"),
                status: .warn,
                value: L10n.text("split.multiple", uniqueIPs.count),
                detail: grouped,
                latencyMs: avgLatency
            )
        }

        let failedOptional = traceResults.filter { !$0.target.isCore && $0.trace == nil }
        if !failedOptional.isEmpty {
            let names = failedOptional.map(\.target.host).joined(separator: ", ")
            return CheckItemResult(
                id: "ip.split_consistency",
                category: .ipIdentity,
                title: L10n.text("probe.ip.split_consistency.title"),
                status: .warn,
                value: L10n.text("split.same", reachable.count, total),
                detail: L10n.text("split.partial", uniqueIPs.first ?? "-", names),
                latencyMs: avgLatency
            )
        }

        let unifiedIP = uniqueIPs.first ?? primaryIP ?? "-"
        let coloSet = Set(reachable.compactMap { $0.trace?.colo })
        let locSet = Set(reachable.compactMap { $0.trace?.loc })
        var detail = L10n.text("split.all", unifiedIP)
        if !locSet.isEmpty || !coloSet.isEmpty {
            detail += L10n.text("split.locations", locSet.sorted().joined(separator: "/"), coloSet.sorted().joined(separator: "/"))
        }
        if let info = ipInfoData, let primaryIP, info.ip != primaryIP {
            detail += L10n.text("split.other", info.ip)
        }

        return CheckItemResult(
            id: "ip.split_consistency",
            category: .ipIdentity,
            title: L10n.text("probe.ip.split_consistency.title"),
            status: .pass,
            value: L10n.text("split.unified", reachable.count, total, unifiedIP),
            detail: detail,
            latencyMs: avgLatency
        )
    }

    // 4. ip.multi_service_anchors (OpenAI / ChatGPT + Google / Gemini)
    internal func buildMultiServiceAnchorsCheck(
        openAIResults: [TraceProbeOutcome],
        googleResults: [GoogleAnchorOutcome],
        claudeIP: String?,
        allowedCountryCodes: [String]
    ) -> CheckItemResult {
        let openAIReachable = openAIResults.filter { $0.trace != nil }
        let googleHealthy = googleResults.filter(\.isHealthy)
        let googleGeoBlocked = googleResults.filter(\.isGeoBlocked)

        let avgLatency: Int? = {
            let ms = openAIReachable.compactMap(\.latencyMs) + googleHealthy.compactMap(\.latencyMs)
            guard !ms.isEmpty else { return nil }
            return ms.reduce(0, +) / ms.count
        }()

        let restrictedOpenAI = openAIReachable.filter { outcome in
            guard let loc = outcome.trace?.loc else { return false }
            return ProbeConstants.restrictedCountryCodes.contains(loc)
        }

        let openAIDetail: String = {
            if openAIReachable.isEmpty {
                let errs = openAIResults.map { "\($0.target.host)(\($0.errorDescription ?? L10n.text("probe.failed")))" }.joined(separator: ", ")
                return L10n.text("anchors.openAIFailed", errs)
            }
            let ips = Array(Set(openAIReachable.compactMap { $0.trace?.ip })).sorted()
            let locs = Array(Set(openAIReachable.compactMap { $0.trace?.loc })).sorted()
            let colos = Array(Set(openAIReachable.compactMap { $0.trace?.colo })).sorted()
            let failedHosts = openAIResults.filter { $0.trace == nil }.map(\.target.host)
            var text = "OpenAI \(openAIReachable.count)/\(openAIResults.count): \(ips.joined(separator: ", "))"
            if !locs.isEmpty || !colos.isEmpty {
                text += " (\(locs.joined(separator: "/")) · \(colos.joined(separator: "/")))"
            }
            if !failedHosts.isEmpty {
                text += L10n.text("anchors.failed", failedHosts.joined(separator: ", "))
            }
            return text
        }()

        let googleDetail: String = {
            let summary = googleResults.map { item -> String in
                if item.isGeoBlocked {
                    return L10n.text("anchors.block", item.target.host)
                }
                if let code = item.statusCode, item.isHealthy {
                    return "\(item.target.host)(\(code))"
                }
                return "\(item.target.host)(\(item.errorDescription ?? L10n.text("probe.failed")))"
            }.joined(separator: L10n.text("list.separator"))
            return "Google/Gemini \(googleHealthy.count)/\(googleResults.count): \(summary)"
        }()

        let combinedDetail = L10n.text("probe.pair", openAIDetail, googleDetail)

        if !restrictedOpenAI.isEmpty {
            let desc = restrictedOpenAI.map { "\($0.target.host)=\($0.trace?.ip ?? "-")(\($0.trace?.loc ?? "?"))" }.joined(separator: ", ")
            return CheckItemResult(
                id: "ip.multi_service_anchors",
                category: .ipIdentity,
                title: L10n.text("probe.ip.multi_service_anchors.title"),
                status: .fail,
                value: L10n.text("anchors.openAIRestricted"),
                detail: L10n.text("anchors.restrictedHint", desc, combinedDetail),
                latencyMs: avgLatency,
                failureReason: .restrictedRegion
            )
        }

        if !googleGeoBlocked.isEmpty {
            let hosts = googleGeoBlocked.map(\.target.host).joined(separator: L10n.text("list.separator"))
            return CheckItemResult(
                id: "ip.multi_service_anchors",
                category: .ipIdentity,
                title: L10n.text("probe.ip.multi_service_anchors.title"),
                status: .fail,
                value: L10n.text("anchors.geminiRestricted"),
                detail: L10n.text("anchors.blocked", hosts, combinedDetail),
                latencyMs: avgLatency,
                failureReason: .restrictedRegion
            )
        }

        if openAIReachable.isEmpty && !openAIResults.contains(where: \.respondedWithoutTrace)
            && !googleResults.contains(where: { $0.statusCode != nil }) {
            return CheckItemResult(
                id: "ip.multi_service_anchors",
                category: .ipIdentity,
                title: L10n.text("probe.ip.multi_service_anchors.title"),
                status: .fail,
                value: L10n.text("anchors.none"),
                detail: combinedDetail,
                latencyMs: avgLatency,
                failureReason: .unreachable
            )
        }

        let openAIIPs = Array(Set(openAIReachable.compactMap { $0.trace?.ip })).sorted()
        let openAIDivergedFromClaude = (claudeIP != nil) && openAIIPs.contains { $0 != claudeIP }
        let openAIInternalSplit = openAIIPs.count >= 2
        let openAICountryNotAllowed = !allowedCountryCodes.isEmpty && openAIReachable.contains { outcome in
            guard let loc = outcome.trace?.loc else { return false }
            return !allowedCountryCodes.contains(loc)
        }

        if openAIDivergedFromClaude || openAIInternalSplit || openAICountryNotAllowed {
            let reasonValue: String
            if openAIInternalSplit {
                reasonValue = L10n.text("anchors.drift", openAIIPs.count)
            } else if openAIDivergedFromClaude {
                reasonValue = L10n.text("anchors.different")
            } else {
                reasonValue = L10n.text("anchors.outside")
            }
            return CheckItemResult(
                id: "ip.multi_service_anchors",
                category: .ipIdentity,
                title: L10n.text("probe.ip.multi_service_anchors.title"),
                status: .warn,
                value: reasonValue,
                detail: L10n.text("anchors.claude", claudeIP ?? "-", combinedDetail),
                latencyMs: avgLatency
            )
        }

        if claudeIP == nil || openAIReachable.contains(where: { $0.trace?.loc == nil }) || openAIResults.contains(where: \.respondedWithoutTrace) {
            return CheckItemResult(
                id: "ip.multi_service_anchors", category: .ipIdentity, title: L10n.text("probe.ip.multi_service_anchors.title"),
                status: .warn, value: L10n.text("geo.unknown"), detail: combinedDetail, latencyMs: avgLatency
            )
        }

        if openAIReachable.count < openAIResults.count || googleHealthy.count < googleResults.count {
            return CheckItemResult(
                id: "ip.multi_service_anchors",
                category: .ipIdentity,
                title: L10n.text("probe.ip.multi_service_anchors.title"),
                status: .warn,
                value: "OpenAI \(openAIReachable.count)/\(openAIResults.count) · Gemini \(googleHealthy.count)/\(googleResults.count)",
                detail: combinedDetail,
                latencyMs: avgLatency
            )
        }

        return CheckItemResult(
            id: "ip.multi_service_anchors",
            category: .ipIdentity,
            title: L10n.text("probe.ip.multi_service_anchors.title"),
            status: .pass,
            value: L10n.text("anchors.uniform", openAIReachable.count, openAIResults.count, googleHealthy.count, googleResults.count),
            detail: L10n.text("anchors.match", combinedDetail),
            latencyMs: avgLatency
        )
    }

    // 5. ip.geo_asn
    internal func buildGeoASNCheck(
        snapshot: IPSnapshot,
        ptrHostname: String?,
        riskResult: RiskFetchResult,
        matchedIPInfo: IPInfoData?
    ) -> CheckItemResult {
        guard snapshot.ipv4 != nil else {
            return CheckItemResult(
                id: "ip.geo_asn",
                category: .ipIdentity,
                title: L10n.text("probe.ip.geo_asn.title"),
                status: .warn,
                value: L10n.text("common.unknown"),
                detail: L10n.text("geo.noIP"),
                latencyMs: riskResult.latencyMs
            )
        }

        let location = snapshot.formattedLocation
        let asnOrg = [snapshot.asn, snapshot.org].compactMap { $0 }.joined(separator: " ")

        if location.isEmpty && asnOrg.isEmpty {
            return CheckItemResult(
                id: "ip.geo_asn",
                category: .ipIdentity,
                title: L10n.text("probe.ip.geo_asn.title"),
                status: .info,
                value: L10n.text("geo.pending"),
                detail: L10n.text("geo.failed"),
                latencyMs: riskResult.latencyMs
            )
        }

        let value = !location.isEmpty ? location : asnOrg
        var details: [String] = []
        if !asnOrg.isEmpty { details.append(asnOrg) }
        if let ptr = ptrHostname {
            details.append("PTR: \(ptr)")
        } else {
            details.append(L10n.text("geo.ptr"))
        }
        if matchedIPInfo != nil {
            details.append(L10n.text("geo.verified"))
        }

        return CheckItemResult(
            id: "ip.geo_asn",
            category: .ipIdentity,
            title: L10n.text("probe.ip.geo_asn.title"),
            status: .pass,
            value: value,
            detail: details.joined(separator: " · "),
            latencyMs: riskResult.latencyMs
        )
    }

    // 6. ip.cn_direct_ref
    internal func buildCNDirectRefCheck(
        cnDirect: CNDirectResult,
        claudeIP: String?
    ) -> CheckItemResult {
        guard let cnIP = cnDirect.ip else {
            return CheckItemResult(
                id: "ip.cn_direct_ref",
                category: .ipIdentity,
                title: L10n.text("probe.ip.cn_direct_ref.title"),
                status: .info,
                value: L10n.text("probe.temporary"),
                detail: L10n.text("china.none"),
                latencyMs: cnDirect.latencyMs
            )
        }

        let detail: String
        if let claudeIP, cnIP == claudeIP {
            detail = L10n.text("china.same", cnDirect.source ?? "-")
        } else {
            detail = L10n.text("china.separate", cnDirect.source ?? "-", cnIP)
        }

        return CheckItemResult(
            id: "ip.cn_direct_ref",
            category: .ipIdentity,
            title: L10n.text("probe.ip.cn_direct_ref.title"),
            status: .info,
            value: cnIP,
            detail: detail,
            latencyMs: cnDirect.latencyMs
        )
    }

    // 7. rep.region_support (Checks 8-10 built by RiskConsensusEvaluator)
    internal func buildRegionSupportCheck(
        primaryIP: String?,
        countryCode: String?,
        countryName: String?,
        isRestricted: Bool,
        allowedCountryCodes: [String],
        matchesAllowedCountry: Bool?
    ) -> CheckItemResult {
        guard primaryIP != nil else {
            return CheckItemResult(
                id: "rep.region_support",
                category: .reputation,
                title: L10n.text("probe.rep.region_support.title"),
                status: .warn,
                value: L10n.text("region.undetermined"),
                detail: L10n.text("region.noIP"),
                latencyMs: nil
            )
        }

        guard let cc = ProbeParsers.regionCode(countryCode) else {
            return CheckItemResult(
                id: "rep.region_support",
                category: .reputation,
                title: L10n.text("probe.rep.region_support.title"),
                status: .warn,
                value: L10n.text("region.unknown"),
                detail: L10n.text("region.noCode"),
                latencyMs: nil
            )
        }

        if isRestricted {
            return CheckItemResult(
                id: "rep.region_support",
                category: .reputation,
                title: L10n.text("probe.rep.region_support.title"),
                status: .fail,
                value: L10n.text("region.restricted", cc),
                detail: L10n.text("region.restrictedHint"),
                latencyMs: nil
            )
        }

        let namePart = countryName.map { $0 != cc ? L10n.text("region.name", $0) : "" } ?? ""
        if matchesAllowedCountry == false, !allowedCountryCodes.isEmpty {
            return CheckItemResult(
                id: "rep.region_support",
                category: .reputation,
                title: L10n.text("probe.rep.region_support.title"),
                status: .warn,
                value: L10n.text("region.outside", cc),
                detail: L10n.text("region.outsideHint", cc, namePart, allowedCountryCodes.joined(separator: "/")),
                latencyMs: nil
            )
        }

        let allowHint = allowedCountryCodes.isEmpty
            ? ""
            : L10n.text("region.allowed", allowedCountryCodes.joined(separator: "/"))
        return CheckItemResult(
            id: "rep.region_support",
            category: .reputation,
            title: L10n.text("probe.rep.region_support.title"),
            status: .pass,
            value: L10n.text("region.clear", cc),
            detail: L10n.text("region.clearHint", cc, namePart, allowHint),
            latencyMs: nil
        )
    }

    // 11. dns.txt_ecs_leak
    internal func buildDNSTXTECSCheck(
        parsed: DNSTXTECSParsed,
        geoMap: [String: GeoIPInfo],
        claudeCountryCode: String?,
        claudeIP: String?,
        latencyMs: Int
    ) -> CheckItemResult {
        guard let country = ProbeParsers.regionCode(claudeCountryCode), claudeIP != nil else {
            return CheckItemResult(
                id: "dns.txt_ecs_leak", category: .dnsAndLeak, title: L10n.text("probe.dns.txt_ecs_leak.title"),
                status: .warn, value: L10n.text("geo.noRegion"), detail: L10n.text("ecs.noComparison"), latencyMs: latencyMs
            )
        }
        let claudeIsCN = country == "CN"

        for ecsIP in parsed.leakedECSIPs {
            let geo = geoMap[ecsIP]
            if !claudeIsCN && (geo?.isMainlandChina == true) {
                return CheckItemResult(
                    id: "dns.txt_ecs_leak",
                    category: .dnsAndLeak,
                    title: L10n.text("probe.dns.txt_ecs_leak.title"),
                    status: .fail,
                    value: L10n.text("ecs.mainland"),
                    detail: L10n.text("ecs.detail", parsed.ecsRawValues.joined(separator: ", "), geo?.compactLabel ?? "CN"),
                    latencyMs: latencyMs
                )
            }
        }

        let cnResolvers = parsed.allResolverIPs.filter { ip in
            !claudeIsCN && (geoMap[ip]?.isMainlandChina == true)
        }
        if !cnResolvers.isEmpty {
            let desc = cnResolvers.map { "\($0) (\(geoMap[$0]?.compactLabel ?? "CN"))" }.joined(separator: ", ")
            return CheckItemResult(
                id: "dns.txt_ecs_leak",
                category: .dnsAndLeak,
                title: L10n.text("probe.dns.txt_ecs_leak.title"),
                status: .fail,
                value: L10n.text("ecs.dns"),
                detail: L10n.text("ecs.resolvers", desc),
                latencyMs: latencyMs
            )
        }

        let candidates = Set(parsed.allResolverIPs + parsed.leakedECSIPs)
        let missingGeo = candidates.filter { ProbeParsers.regionCode(geoMap[$0]?.countryCode) == nil }
        let incompleteDetail: String?
        if parsed.exceededLimit {
            incompleteDetail = L10n.text("ecs.limit")
        } else if parsed.hasInvalidTXT {
            incompleteDetail = L10n.text("ecs.invalidTXT")
        } else if !missingGeo.isEmpty {
            incompleteDetail = L10n.text("ecs.unknown", missingGeo.count)
        } else if parsed.myaddrIPs.isEmpty || (parsed.akahelpNSIPs.isEmpty && parsed.akahelpClientIPs.isEmpty) {
            incompleteDetail = L10n.text("ecs.partial")
        } else {
            incompleteDetail = nil
        }
        if let incompleteDetail {
            return CheckItemResult(
                id: "dns.txt_ecs_leak", category: .dnsAndLeak, title: L10n.text("probe.dns.txt_ecs_leak.title"),
                status: .warn, value: L10n.text("ecs.incomplete"),
                detail: incompleteDetail,
                latencyMs: latencyMs
            )
        }

        let mismatchedECS = parsed.leakedECSIPs.filter { ecsIP in
            guard let claudeIP else { return true }
            return !IPAddressValidator.sameSlash24(ecsIP, claudeIP)
        }
        if !mismatchedECS.isEmpty {
            let desc = mismatchedECS.map { "\($0) (\(geoMap[$0]?.compactLabel ?? L10n.text("common.unknown")))" }.joined(separator: ", ")
            return CheckItemResult(
                id: "dns.txt_ecs_leak",
                category: .dnsAndLeak,
                title: L10n.text("probe.dns.txt_ecs_leak.title"),
                status: .warn,
                value: L10n.text("ecs.nonzero"),
                detail: L10n.text("ecs.other", parsed.ecsRawValues.joined(separator: ", "), desc),
                latencyMs: latencyMs
            )
        }

        let resolverSummary = parsed.allResolverIPs.prefix(3).map { ip in
            if let geo = geoMap[ip] {
                return "\(ip) (\(geo.compactLabel))"
            }
            return ip
        }.joined(separator: " / ")

        let ecsSummary = parsed.ecsRawValues.isEmpty
            ? L10n.text("ecs.none")
            : "ecs=\(parsed.ecsRawValues.joined(separator: ","))"

        return CheckItemResult(
            id: "dns.txt_ecs_leak",
            category: .dnsAndLeak,
            title: L10n.text("probe.dns.txt_ecs_leak.title"),
            status: .pass,
            value: L10n.text("ecs.clear"),
            detail: "\(resolverSummary) · \(ecsSummary)",
            latencyMs: latencyMs
        )
    }

    // 12. dns.a_record_leak
    internal func buildDNSARecordLeakCheck(
        aRecordResult: ARecordDNSLeakOutcome,
        geoMap: [String: GeoIPInfo],
        claudeCountryCode: String?
    ) -> CheckItemResult {
        let inspected = Array(aRecordResult.servers.prefix(3))
        guard !inspected.isEmpty, let country = ProbeParsers.regionCode(claudeCountryCode) else {
            return CheckItemResult(
                id: "dns.a_record_leak", category: .dnsAndLeak, title: L10n.text("probe.dns.a_record_leak.title"),
                status: .warn, value: L10n.text("dns.incomplete"),
                detail: inspected.isEmpty ? L10n.text("dns.noServers") : L10n.text("dns.noRegion"),
                latencyMs: aRecordResult.latencyMs
            )
        }
        let claudeIsCN = country == "CN"
        let cnServers = inspected.filter { !claudeIsCN && (geoMap[$0]?.isMainlandChina == true) }
        if !cnServers.isEmpty {
            let desc = cnServers.map { "\($0) (\(geoMap[$0]?.compactLabel ?? "CN"))" }.joined(separator: ", ")
            return CheckItemResult(
                id: "dns.a_record_leak",
                category: .dnsAndLeak,
                title: L10n.text("probe.dns.a_record_leak.title"),
                status: .fail,
                value: L10n.text("dns.mainland"),
                detail: L10n.text("dns.resolvers", desc),
                latencyMs: aRecordResult.latencyMs
            )
        }

        let knownCount = inspected.filter { ProbeParsers.regionCode(geoMap[$0]?.countryCode) != nil }.count
        guard !aRecordResult.apiFailed, knownCount == aRecordResult.servers.count else {
            return CheckItemResult(
                id: "dns.a_record_leak", category: .dnsAndLeak, title: L10n.text("probe.dns.a_record_leak.title"),
                status: .warn, value: L10n.text("dns.incomplete"),
                detail: L10n.text("dns.partial", knownCount, aRecordResult.servers.count),
                latencyMs: aRecordResult.latencyMs
            )
        }

        let desc = inspected.map { ip in
            if let geo = geoMap[ip] {
                return "\(ip) (\(geo.compactLabel))"
            }
            return ip
        }.joined(separator: " / ")

        return CheckItemResult(
            id: "dns.a_record_leak",
            category: .dnsAndLeak,
            title: L10n.text("probe.dns.a_record_leak.title"),
            status: .pass,
            value: L10n.text("dns.clear"),
            detail: L10n.text("dns.count", aRecordResult.servers.count, desc),
            latencyMs: aRecordResult.latencyMs
        )
    }

    // 13. dns.ipv6_leak
    internal func buildIPv6LeakCheck(
        ipv6Literal: IPv6LiteralOutcome,
        digAAAAOutput: String?,
        localEnv: LocalEnvironmentSnapshot
    ) -> CheckItemResult {
        let aaaaRecords = (digAAAAOutput ?? "")
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { IPAddressValidator.isValidIPv6($0) }

        if let trace = ipv6Literal.trace {
            let loc = trace.loc ?? L10n.text("common.unknown")
            if ProbeConstants.restrictedCountryCodes.contains(loc) {
                return CheckItemResult(
                    id: "dns.ipv6_leak",
                    category: .dnsAndLeak,
                    title: L10n.text("probe.dns.ipv6_leak.title"),
                    status: .fail,
                    value: L10n.text("ipv6.restricted", loc),
                    detail: L10n.text("ipv6.restrictedHint", trace.ip, loc, trace.colo ?? "-"),
                    latencyMs: ipv6Literal.latencyMs
                )
            }
            return CheckItemResult(
                id: "dns.ipv6_leak",
                category: .dnsAndLeak,
                title: L10n.text("probe.dns.ipv6_leak.title"),
                status: .warn,
                value: L10n.text("ipv6.public", loc),
                detail: L10n.text("ipv6.publicHint", trace.ip, loc),
                latencyMs: ipv6Literal.latencyMs
            )
        }

        if !localEnv.publicIPv6Addresses.isEmpty || !aaaaRecords.isEmpty {
            var notes: [String] = []
            if !localEnv.publicIPv6Addresses.isEmpty {
                notes.append(L10n.text("ipv6.count", localEnv.publicIPv6Addresses.count))
            }
            if !aaaaRecords.isEmpty {
                notes.append(L10n.text("ipv6.aaaa", aaaaRecords.joined(separator: ", ")))
            }
            return CheckItemResult(
                id: "dns.ipv6_leak",
                category: .dnsAndLeak,
                title: L10n.text("probe.dns.ipv6_leak.title"),
                status: .warn,
                value: L10n.text("ipv6.possible"),
                detail: notes.joined(separator: L10n.text("list.details")),
                latencyMs: ipv6Literal.latencyMs
            )
        }

        guard let method = localEnv.ipv6ConfigMethod, localEnv.interfacesAvailable, digAAAAOutput != nil else {
            return CheckItemResult(
                id: "dns.ipv6_leak", category: .dnsAndLeak, title: L10n.text("probe.dns.ipv6_leak.title"),
                status: .warn, value: L10n.text("ipv6.incomplete"),
                detail: L10n.text("ipv6.missing"), latencyMs: ipv6Literal.latencyMs
            )
        }
        if method.caseInsensitiveCompare("Automatic") == .orderedSame {
            return CheckItemResult(
                id: "dns.ipv6_leak",
                category: .dnsAndLeak,
                title: L10n.text("probe.dns.ipv6_leak.title"),
                status: .info,
                value: L10n.text("ipv6.automatic"),
                detail: L10n.text("ipv6.automaticHint"),
                latencyMs: ipv6Literal.latencyMs
            )
        }

        return CheckItemResult(
            id: "dns.ipv6_leak",
            category: .dnsAndLeak,
            title: L10n.text("probe.dns.ipv6_leak.title"),
            status: .pass,
            value: L10n.text("ipv6.method", method),
            detail: L10n.text("ipv6.methodHint", method, ipv6Literal.latencyMs),
            latencyMs: ipv6Literal.latencyMs
        )
    }

    // 14. dns.udp_stun_leak
    internal func buildUDPSTUNCheck(
        stunResult: STUNQueryResult,
        claudeIP: String?,
        traceHost: String? = nil,
        geoMap: [String: GeoIPInfo]
    ) -> CheckItemResult {
        func item(_ status: CheckStatus, _ value: String, _ detail: String,
                  evidence: CheckItemResult.Evidence? = nil) -> CheckItemResult {
            CheckItemResult(
                id: "dns.udp_stun_leak", category: .dnsAndLeak, title: L10n.text("probe.dns.udp_stun_leak.title"),
                status: status, value: value, detail: detail, latencyMs: stunResult.latencyMs, evidence: evidence
            )
        }

        // The reference is the selected HTTPS trace, which may be a fallback host.
        // Neither a saved baseline nor an address returned by a risk database is a substitute.
        let reference = claudeIP.flatMap { ip -> String? in
            guard IPAddressValidator.isValidIPv4(ip), !IPAddressValidator.isPrivateOrReservedIPv4(ip) else { return nil }
            return traceHost.map { "\(ip) (\($0))" } ?? ip
        }
        guard let mappedIP = stunResult.publicIPv4 else {
            let reason: String
            if stunResult.failures == [.timeout] {
                reason = L10n.text("udp.timeout")
            } else if stunResult.failures == [.sendDenied] {
                reason = L10n.text("udp.denied")
            } else if let errors = stunResult.errorDescription {
                reason = L10n.text("udp.failed", errors)
            } else {
                reason = L10n.text("udp.incomplete")
            }
            guard let reference else {
                return item(.warn, L10n.text("udp.noPair", reason), L10n.text("udp.noPairHint"))
            }
            return item(.warn, reason, L10n.text("udp.missing", reference),
                        evidence: stunResult.failures == [.timeout] ? .stunTimeoutWithReference : nil)
        }
        guard let reference, let claudeIP else {
            return item(.warn, L10n.text("udp.noTrace"), L10n.text("udp.noTraceHint", mappedIP))
        }
        if mappedIP == claudeIP {
            return item(.pass, L10n.text("udp.same", mappedIP),
                        L10n.text("udp.sameHint", stunResult.serverUsed ?? "-", reference))
        }
        let geo = geoMap[mappedIP]
        if geo?.isRestrictedRegion == true {
            return item(.fail, L10n.text("udp.restricted"),
                        L10n.text("udp.restrictedHint", mappedIP, geo?.compactLabel ?? L10n.text("udp.restrictedRegion"), reference))
        }
        return item(.warn, L10n.text("udp.differs"),
                    L10n.text("udp.differsHint", mappedIP, geo?.compactLabel ?? L10n.text("region.unknown"), reference),
                    evidence: .udpMismatch)
    }

    // 15. claude.core_latency (Check 16 built by DependencyCheckEvaluator)
    internal func buildClaudeCoreLatencyCheck(traceResults: [TraceProbeOutcome]) -> CheckItemResult {
        let claudeAI = traceResults.first(where: { $0.target.host == "claude.ai" })
        let apiProbe = traceResults.first(where: { $0.target.host == ProbeConstants.claudeAPIHost })
        let siteProbe = traceResults.first(where: { $0.target.host == ProbeConstants.claudeWebsiteHost })

        let claudeOK = claudeAI?.trace != nil
        let apiOK = apiProbe?.trace != nil
        let wwwOK = siteProbe?.trace != nil

        func fmt(_ name: String, _ outcome: TraceProbeOutcome?) -> String {
            if outcome?.trace != nil, let ms = outcome?.latencyMs {
                return "\(name) \(ms)ms"
            }
            return L10n.text("latency.failed", name, outcome?.errorDescription ?? "-")
        }

        let detail = [
            fmt("claude.ai", claudeAI),
            fmt(ProbeConstants.claudeAPIHost, apiProbe),
            fmt(ProbeConstants.claudeWebsiteHost, siteProbe)
        ].joined(separator: " · ")

        if !claudeOK || !apiOK {
            let incomplete = [claudeAI, apiProbe].allSatisfy { $0?.trace != nil || $0?.respondedWithoutTrace == true }
            return CheckItemResult(
                id: "claude.core_latency",
                category: .claudeReachability,
                title: L10n.text("probe.claude.core_latency.title"),
                status: incomplete ? .warn : .fail,
                value: incomplete ? L10n.text("latency.incomplete") : L10n.text("latency.unavailable"),
                detail: detail,
                latencyMs: claudeAI?.latencyMs ?? apiProbe?.latencyMs,
                failureReason: incomplete ? nil : .unreachable
            )
        }

        if !wwwOK {
            return CheckItemResult(
                id: "claude.core_latency",
                category: .claudeReachability,
                title: L10n.text("probe.claude.core_latency.title"),
                status: .warn,
                value: L10n.text("latency.website"),
                detail: detail,
                latencyMs: claudeAI?.latencyMs
            )
        }

        let cMs = claudeAI?.latencyMs ?? 0
        let aMs = apiProbe?.latencyMs ?? 0
        return CheckItemResult(
            id: "claude.core_latency",
            category: .claudeReachability,
            title: L10n.text("probe.claude.core_latency.title"),
            status: .pass,
            value: "claude.ai \(cMs)ms · API \(aMs)ms",
            detail: detail,
            latencyMs: claudeAI?.latencyMs
        )
    }

    // 17. claude.official_status
    internal func buildOfficialStatusCheck(result: OfficialStatusFetchResult) -> CheckItemResult {
        guard let info = result.info else {
            return CheckItemResult(
                id: "claude.official_status",
                category: .claudeReachability,
                title: L10n.text("probe.claude.official_status.title"),
                status: .info,
                value: L10n.text("probe.unavailable"),
                detail: L10n.text("service.noStatus"),
                latencyMs: result.latencyMs
            )
        }

        let extraComp = info.degradedComponents.isEmpty
            ? ""
            : L10n.text("service.affected", info.degradedComponents.joined(separator: L10n.text("list.separator")))

        switch info.indicator {
        case "none":
            return CheckItemResult(
                id: "claude.official_status",
                category: .claudeReachability,
                title: L10n.text("probe.claude.official_status.title"),
                status: .pass,
                value: L10n.text("service.good"),
                detail: L10n.text("service.source", info.source, info.description),
                latencyMs: result.latencyMs
            )
        case "minor", "maintenance":
            return CheckItemResult(
                id: "claude.official_status",
                category: .claudeReachability,
                title: L10n.text("probe.claude.official_status.title"),
                status: .info,
                value: L10n.text("service.minor", info.indicator),
                detail: L10n.text("service.minorHint", info.description, extraComp),
                latencyMs: result.latencyMs
            )
        case "major", "critical":
            return CheckItemResult(
                id: "claude.official_status",
                category: .claudeReachability,
                title: L10n.text("probe.claude.official_status.title"),
                status: .warn,
                value: L10n.text("service.major", info.indicator),
                detail: L10n.text("service.majorHint", info.description, extraComp),
                latencyMs: result.latencyMs
            )
        default:
            return CheckItemResult(
                id: "claude.official_status",
                category: .claudeReachability,
                title: L10n.text("probe.claude.official_status.title"),
                status: .info,
                value: info.indicator,
                detail: L10n.text("service.detail", info.source, info.description, extraComp),
                latencyMs: result.latencyMs
            )
        }
    }

    // 18. local.system_proxy
    internal func buildSystemProxyCheck(proxy: SystemProxySnapshot) -> CheckItemResult {
        if !proxy.systemSettingsAvailable && !proxy.hasAnyEnabled {
            return CheckItemResult(
                id: "local.system_proxy", category: .localEnv, title: L10n.text("probe.local.system_proxy.title"),
                status: .warn, value: L10n.text("proxy.unknown"), detail: L10n.text("proxy.unavailable"), latencyMs: nil
            )
        }
        if !proxy.hasAnyEnabled {
            return CheckItemResult(
                id: "local.system_proxy",
                category: .localEnv,
                title: L10n.text("probe.local.system_proxy.title"),
                status: .pass,
                value: L10n.text("proxy.off"),
                detail: L10n.text("proxy.offHint"),
                latencyMs: nil
            )
        }

        let active = proxy.activeDescriptions.joined(separator: L10n.text("list.separator"))
        return CheckItemResult(
            id: "local.system_proxy",
            category: .localEnv,
            title: L10n.text("probe.local.system_proxy.title"),
            status: .warn,
            value: L10n.text("proxy.enabled"),
            detail: L10n.text("proxy.enabledHint", active),
            latencyMs: nil
        )
    }

    // 19. local.proxy_processes
    internal func buildProxyProcessesCheck(conflicts: ProxyConflictReport, complete: Bool = true) -> CheckItemResult {
        if !complete && !conflicts.hasConflict {
            return CheckItemResult(
                id: "local.proxy_processes", category: .localEnv, title: L10n.text("probe.local.proxy_processes.title"),
                status: .warn, value: L10n.text("proxy.incomplete"), detail: L10n.text("proxy.noAccess"), latencyMs: nil
            )
        }
        if !conflicts.hasConflict {
            return CheckItemResult(
                id: "local.proxy_processes",
                category: .localEnv,
                title: L10n.text("probe.local.proxy_processes.title"),
                status: .pass,
                value: L10n.text("proxy.clear"),
                detail: L10n.text("proxy.clearHint"),
                latencyMs: nil
            )
        }

        var parts: [String] = []
        if !conflicts.conflictingProcesses.isEmpty {
            parts.append(L10n.text("proxy.processes", conflicts.conflictingProcesses.joined(separator: L10n.text("list.separator"))))
        }
        if !conflicts.activeTUNs.isEmpty {
            parts.append(L10n.text("proxy.tuns", conflicts.activeTUNs.count))
        }

        return CheckItemResult(
            id: "local.proxy_processes",
            category: .localEnv,
            title: L10n.text("probe.local.proxy_processes.title"),
            status: .warn,
            value: L10n.text("proxy.found"),
            detail: L10n.text("proxy.foundHint", parts.joined(separator: L10n.text("list.details"))),
            latencyMs: nil
        )
    }

    // 20. local.process_sockets (Read-Only Darwin libproc Socket Audit)
    internal func buildProcessSocketAuditCheck(audit: ProcessSocketAuditReport) -> CheckItemResult {
        if audit.incompleteProcessCount > 0 && !audit.hasSecurityWarning {
            return CheckItemResult(
                id: "local.process_sockets", category: .localEnv, title: L10n.text("probe.local.process_sockets.title"),
                status: .warn, value: L10n.text("sockets.incomplete"),
                detail: L10n.text("sockets.partial", audit.incompleteProcessCount), latencyMs: nil
            )
        }
        if audit.inspectedProcessCount == 0 {
            return CheckItemResult(
                id: "local.process_sockets",
                category: .localEnv,
                title: L10n.text("probe.local.process_sockets.title"),
                status: .pass,
                value: L10n.text("sockets.idle"),
                detail: L10n.text("sockets.idleHint"),
                latencyMs: nil
            )
        }

        if audit.hasSecurityWarning {
            var warningLabels: [String] = []
            if !audit.localProxyConnections.isEmpty {
                warningLabels.append(L10n.text("sockets.proxy", audit.localProxyConnections.count))
            }
            if !audit.publicIPv6Connections.isEmpty {
                warningLabels.append(L10n.text("sockets.ipv6", audit.publicIPv6Connections.count))
            }
            if audit.incompleteProcessCount > 0 { warningLabels.append(L10n.text("sockets.some")) }
            return CheckItemResult(
                id: "local.process_sockets",
                category: .localEnv,
                title: L10n.text("probe.local.process_sockets.title"),
                status: .warn,
                value: warningLabels.joined(separator: " · "),
                detail: L10n.text("sockets.review", audit.inspectedProcessCount),
                latencyMs: nil
            )
        }

        var breakdown: [String] = []
        if audit.fakeIPCount > 0 {
            breakdown.append(L10n.text("sockets.fake", audit.fakeIPCount))
        }
        if !audit.directPublicIPv4Connections.isEmpty {
            breakdown.append(L10n.text("sockets.public", audit.directPublicIPv4Connections.count))
        }
        if audit.lanOrLoopbackNormalCount > 0 {
            breakdown.append(L10n.text("sockets.lan", audit.lanOrLoopbackNormalCount))
        }
        let breakdownText = breakdown.isEmpty ? L10n.text("sockets.none") : breakdown.joined(separator: L10n.text("list.separator"))

        return CheckItemResult(
            id: "local.process_sockets",
            category: .localEnv,
            title: L10n.text("probe.local.process_sockets.title"),
            status: .pass,
            value: L10n.text("sockets.count", audit.inspectedApps.count, audit.totalActiveSockets),
            detail: L10n.text("sockets.checked", audit.inspectedProcessCount, breakdownText),
            latencyMs: nil
        )
    }

    // 21. local.gateway_dns
    internal func buildGatewayDNSCheck(
        localEnv: LocalEnvironmentSnapshot,
        digClaudeAOutput: String,
        digLatencyMs: Int
    ) -> CheckItemResult {
        guard localEnv.primaryInterface != nil, localEnv.defaultRouter != nil else {
            return CheckItemResult(
                id: "local.gateway_dns",
                category: .localEnv,
                title: L10n.text("probe.local.gateway_dns.title"),
                status: .warn,
                value: L10n.text("gateway.unknown"),
                detail: L10n.text("gateway.missing"),
                latencyMs: digLatencyMs
            )
        }

        let resolvedAs = IPAddressValidator.extractAllIPv4s(from: digClaudeAOutput)
        let fakeIPNote: String
        if let first = resolvedAs.first {
            if IPAddressValidator.isFakeIPv4(first) {
                fakeIPNote = L10n.text("gateway.fake", first)
            } else {
                fakeIPNote = L10n.text("gateway.direct", first)
            }
        } else {
            fakeIPNote = L10n.text("gateway.noA")
        }

        let mainlandHits = localEnv.dnsServers.filter { ProbeConstants.mainlandPublicDNS.contains($0) }
        let dnsListText = L10n.text("gateway.servers", localEnv.dnsServers.count)
        let complete = !resolvedAs.isEmpty && !localEnv.dnsServers.isEmpty

        if !mainlandHits.isEmpty {
            return CheckItemResult(
                id: "local.gateway_dns",
                category: .localEnv,
                title: L10n.text("probe.local.gateway_dns.title"),
                status: .warn,
                value: L10n.text("gateway.mainland"),
                detail: L10n.text("gateway.mainlandHint", dnsListText, fakeIPNote),
                latencyMs: digLatencyMs
            )
        }

        return CheckItemResult(
            id: "local.gateway_dns",
            category: .localEnv,
            title: L10n.text("probe.local.gateway_dns.title"),
            status: complete ? .pass : .warn,
            value: complete ? L10n.text("gateway.found") : L10n.text("gateway.incomplete"),
            detail: L10n.text("gateway.dns", dnsListText, fakeIPNote),
            latencyMs: digLatencyMs
        )
    }

    // 22. local.timezone_locale
    internal func buildTimezoneLocaleCheck(
        localEnv: LocalEnvironmentSnapshot,
        exitTimezoneID: String?
    ) -> CheckItemResult {
        let localOffset = ProbeParsers.formatUTCOffset(seconds: localEnv.localTimeZoneOffsetSeconds)
        let langsText = localEnv.preferredLanguages.isEmpty ? L10n.text("common.unknown") : localEnv.preferredLanguages.joined(separator: ", ")

        var detailParts: [String] = [L10n.text("zone.languages", langsText)]
        if let exitTimezoneID, let exitTZ = TimeZone(identifier: exitTimezoneID) {
            let exitOffsetSeconds = exitTZ.secondsFromGMT()
            let exitOffset = ProbeParsers.formatUTCOffset(seconds: exitOffsetSeconds)
            let diffSeconds = abs(localEnv.localTimeZoneOffsetSeconds - exitOffsetSeconds)
            if diffSeconds == 0 {
                detailParts.append(L10n.text("zone.same", exitTimezoneID, exitOffset))
            } else {
                let diffHours = Double(diffSeconds) / 3600.0
                let diffText = diffHours.truncatingRemainder(dividingBy: 1) == 0
                    ? L10n.text("zone.hours", Int(diffHours))
                    : L10n.text("zone.hours", String(format: "%.1f", locale: L10n.locale, diffHours))
                detailParts.append(L10n.text("zone.difference", exitTimezoneID, exitOffset, diffText))
            }
        } else {
            detailParts.append(L10n.text("zone.unknown"))
        }

        // Strictly `.info` per PROBE_SPEC 4.3 (never `.warn` or `.fail`)!
        return CheckItemResult(
            id: "local.timezone_locale",
            category: .localEnv,
            title: L10n.text("probe.local.timezone_locale.title"),
            status: .info,
            value: "\(localEnv.localTimeZoneIdentifier) (\(localOffset))",
            detail: detailParts.joined(separator: " · "),
            latencyMs: nil
        )
    }
}
