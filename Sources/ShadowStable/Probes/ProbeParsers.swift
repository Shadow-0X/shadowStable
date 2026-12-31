import Foundation

// MARK: - Parsed Probe Structures

public struct CloudflareTrace: Sendable, Equatable {
    public let ip: String
    public let loc: String?
    public let colo: String?
    public let warp: String?
    public let tls: String?
    public let http: String?
    public let rawFields: [String: String]

    public var isIPv4: Bool {
        IPAddressValidator.isValidIPv4(ip)
    }

    public var isIPv6: Bool {
        IPAddressValidator.isValidIPv6(ip)
    }

    public static func parse(_ text: String) -> CloudflareTrace? {
        var fields: [String: String] = [:]
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            guard let eqIndex = line.firstIndex(of: "=") else { return nil }
            let key = String(line[..<eqIndex]).trimmingCharacters(in: .whitespaces).lowercased()
            let value = String(line[line.index(after: eqIndex)...]).trimmingCharacters(in: .whitespaces)
            guard !key.isEmpty else { return nil }
            // Conflicting values make the whole response ambiguous, regardless of line order.
            if let previous = fields[key], previous != value { return nil }
            fields[key] = value
        }
        guard let ip = fields["ip"], !ip.isEmpty,
              IPAddressValidator.isPublicIP(ip), !ip.contains("%"), !ip.utf8.contains(0) else {
            return nil
        }
        let loc = ProbeParsers.regionCode(fields["loc"])
        let colo = fields["colo"]?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return CloudflareTrace(
            ip: ip,
            loc: loc,
            colo: (colo?.isEmpty ?? true) ? nil : colo,
            warp: fields["warp"],
            tls: fields["tls"],
            http: fields["http"],
            rawFields: fields
        )
    }
}

/// Risk, reputation, and geolocation metadata from `ip.net.coffee/api/iprisk`, `proxycheck.io`, etc.
/// IMPORTANT: Never contains or exposes an egress IP override; the `/24`-cached JSON `ip` field
/// from `/api/iprisk` is intentionally excluded from egress identity.
public struct IPRiskInfo: Sendable, Equatable {
    public let cidr: String?
    public let trustScore: Double?
    public let isDatacenter: Bool?
    public let isResidential: Bool?
    public let isVPN: Bool?
    public let isProxy: Bool?
    public let isTor: Bool?
    public let isCrawler: Bool?
    public let isAbuser: Bool?
    public let isMobile: Bool?
    public let companyType: String?
    public let companyName: String?
    public let abuserScore: String?
    public let datacenterName: String?
    public let asnKind: String?
    public let isBroadcast: Bool?
    public let rpkiStatus: String?
    public let proxyCheckSubnetDevices: Int?
    public let asn: String?
    public let asOrganization: String?
    public let country: String?
    public let countryCode: String?
    public let region: String?
    public let city: String?
    public let timezone: String?
    public let rdns: String?
    public let source: String

    public init(
        cidr: String? = nil,
        trustScore: Double? = nil,
        isDatacenter: Bool? = nil,
        isResidential: Bool? = nil,
        isVPN: Bool? = nil,
        isProxy: Bool? = nil,
        isTor: Bool? = nil,
        isCrawler: Bool? = nil,
        isAbuser: Bool? = nil,
        isMobile: Bool? = nil,
        companyType: String? = nil,
        companyName: String? = nil,
        abuserScore: String? = nil,
        datacenterName: String? = nil,
        asnKind: String? = nil,
        isBroadcast: Bool? = nil,
        rpkiStatus: String? = nil,
        proxyCheckSubnetDevices: Int? = nil,
        asn: String? = nil,
        asOrganization: String? = nil,
        country: String? = nil,
        countryCode: String? = nil,
        region: String? = nil,
        city: String? = nil,
        timezone: String? = nil,
        rdns: String? = nil,
        source: String
    ) {
        self.cidr = cidr
        self.trustScore = trustScore.flatMap(ProbeParsers.validScore)
        self.isDatacenter = isDatacenter
        self.isResidential = isResidential
        self.isVPN = isVPN
        self.isProxy = isProxy
        self.isTor = isTor
        self.isCrawler = isCrawler
        self.isAbuser = isAbuser
        self.isMobile = isMobile
        self.companyType = companyType
        self.companyName = companyName
        self.abuserScore = abuserScore
        self.datacenterName = datacenterName
        self.asnKind = asnKind
        self.isBroadcast = isBroadcast
        self.rpkiStatus = rpkiStatus
        self.proxyCheckSubnetDevices = proxyCheckSubnetDevices
        self.asn = asn
        self.asOrganization = asOrganization
        self.country = country
        self.countryCode = ProbeParsers.regionCode(countryCode)
        self.region = region
        self.city = city
        self.timezone = timezone
        self.rdns = rdns
        self.source = source
    }
}

/// Secondary corroboration & broadcast-range metadata from `https://my.ippure.com/v1/info`.
/// IMPORTANT: Strictly auxiliary corroboration ONLY — never single-handedly downgrades or vetoes
/// a clean IP, and MUST match `primaryEgressIPv4` before being trusted.
public struct IPPureInfo: Sendable, Equatable {
    public let ip: String
    public let isResidential: Bool?
    public let isBroadcast: Bool?
    public let fraudScore: Double?

    public init(
        ip: String,
        isResidential: Bool? = nil,
        isBroadcast: Bool? = nil,
        fraudScore: Double? = nil
    ) {
        self.ip = ip
        self.isResidential = isResidential
        self.isBroadcast = isBroadcast
        self.fraudScore = fraudScore.flatMap(ProbeParsers.validScore)
    }
}

/// Aggregated multi-database risk consensus payload assembled in Stage 2.
public struct RiskConsensusResult: Sendable, Equatable {
    public let primary: IPRiskInfo?
    public let proxyCheck: IPRiskInfo?
    public let ipPure: IPPureInfo?
    public let blackboxIsProxy: Bool?

    public init(
        primary: IPRiskInfo? = nil,
        proxyCheck: IPRiskInfo? = nil,
        ipPure: IPPureInfo? = nil,
        blackboxIsProxy: Bool? = nil
    ) {
        self.primary = primary
        self.proxyCheck = proxyCheck
        self.ipPure = ipPure
        self.blackboxIsProxy = blackboxIsProxy
    }

    /// Primary source when available, otherwise `proxycheck.io` fallback metadata.
    public var effectiveRisk: IPRiskInfo? {
        primary ?? proxyCheck
    }

    /// Whether secondary cross-verification sources contributed data.
    public var hasCrossCheckSources: Bool {
        proxyCheck != nil || ipPure != nil || blackboxIsProxy != nil
    }
}

public struct IPInfoData: Sendable, Equatable {
    public let ip: String
    public let city: String?
    public let region: String?
    public let country: String?
    public let asn: String?
    public let orgName: String?
    public let timezone: String?
}

public struct GeoIPInfo: Sendable, Equatable {
    public let country: String?
    public let countryCode: String?
    public let region: String?
    public let city: String?
    public let isp: String?
    public let asn: String?
    public let timezone: String?

    public var isMainlandChina: Bool {
        countryCode?.uppercased() == "CN"
    }

    public var isRestrictedRegion: Bool {
        guard let cc = countryCode?.uppercased() else { return false }
        return ProbeConstants.restrictedCountryCodes.contains(cc)
    }

    public var compactLabel: String {
        var parts: [String] = []
        if let cc = countryCode?.uppercased(), !cc.isEmpty {
            parts.append(cc)
        } else if let country, !country.isEmpty {
            parts.append(country)
        }
        if let isp, !isp.isEmpty {
            parts.append(isp)
        }
        return parts.isEmpty ? L10n.text("common.unknown") : parts.joined(separator: " · ")
    }
}

public struct OfficialStatusInfo: Sendable, Equatable {
    public let indicator: String
    public let description: String
    public let degradedComponents: [String]
    public let source: String
}

public struct DNSLeakResultPayload: Sendable, Equatable {
    public let token: String?
    public let dnsServers: [String]
}

public struct DNSTXTECSParsed: Sendable, Equatable {
    public let myaddrIPs: [String]
    public let akahelpNSIPs: [String]
    public let akahelpClientIPs: [String]
    public let ecsRawValues: [String]
    /// Non-zero public IP prefixes leaked via EDNS Client Subnet (e.g. `192.0.2.0` from `192.0.2.0/24/24`).
    public let leakedECSIPs: [String]
    /// Deduplicated public resolver IPs (IPv4 or IPv6) from both `myaddr` and `akahelp`.
    public let allResolverIPs: [String]
    public let hasInvalidTXT: Bool
    public let exceededLimit: Bool
    static let candidateLimit = 8
}

public struct ActiveTUNInterface: Sendable, Equatable {
    public let name: String
    public let ipv4: String
}

public struct ProxyConflictReport: Sendable, Equatable {
    public let conflictingProcesses: [String]
    public let activeTUNs: [ActiveTUNInterface]

    public var hasConflict: Bool {
        !conflictingProcesses.isEmpty || !activeTUNs.isEmpty
    }
}

// MARK: - Pure Parsers

public enum ProbeParsers {
    static func validScore(_ score: Double) -> Double? {
        score.isFinite && (0...100).contains(score) ? score : nil
    }

    private static let regionCodes = Set(Locale.Region.isoRegions.map(\.identifier))
    static func regionCode(_ raw: String?) -> String? {
        guard let code = raw?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
              code.utf8.count == 2, code != "ZZ", code != "XX", regionCodes.contains(code) else { return nil }
        return code
    }

    private static func hasConflictingCountryCodes(_ obj: [String: Any]) -> Bool {
        guard let snake = obj["country_code"], !(snake is NSNull),
              let camel = obj["countryCode"], !(camel is NSNull) else { return false }
        guard let code = regionCode(snake as? String) else { return true }
        return code != regionCode(camel as? String)
    }

    // Some endpoints omit the address. If echoed, it must match the requested IP.
    private static func matchesIP(_ obj: [String: Any], expectedIP: String?) -> Bool {
        guard let expectedIP, let raw = obj["ip"] else { return true }
        return nonEmptyString(raw) == expectedIP
    }

    /// Parses `GET https://ip.net.coffee/api/iprisk/{ip}`.
    /// Explicitly discards the JSON `"ip"` field (which is `/24`-cached) so it can never overwrite egress IP.
    public static func parseNetCoffeeRisk(_ data: Data) -> IPRiskInfo? {
        parseNetCoffeeRisk(data, expectedIP: nil)
    }

    static func parseNetCoffeeRisk(_ data: Data, expectedIP: String?) -> IPRiskInfo? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              matchesIP(obj, expectedIP: expectedIP) else {
            return nil
        }
        let trustScore = scoreValue(obj["trust_score"])
        let flags = ["is_datacenter", "isResidential", "is_vpn", "is_proxy", "is_tor", "is_crawler", "is_abuser"]
        guard trustScore != nil || flags.contains(where: { boolValue(obj[$0]) != nil }) else { return nil }
        let asn = normalizeASN(obj["asn"])
        let conflictingRegion = hasConflictingCountryCodes(obj)
        let countryCode = conflictingRegion ? nil : nonEmptyString(obj["countryCode"])
        let country = conflictingRegion ? nil : nonEmptyString(obj["country"])

        return IPRiskInfo(
            cidr: nonEmptyString(obj["cidr"]),
            trustScore: trustScore,
            isDatacenter: boolValue(obj["is_datacenter"]),
            isResidential: boolValue(obj["isResidential"]),
            isVPN: boolValue(obj["is_vpn"]),
            isProxy: boolValue(obj["is_proxy"]),
            isTor: boolValue(obj["is_tor"]),
            isCrawler: boolValue(obj["is_crawler"]),
            isAbuser: boolValue(obj["is_abuser"]),
            isMobile: boolValue(obj["is_mobile"]),
            companyType: nonEmptyString(obj["company_type"])?.lowercased(),
            companyName: nonEmptyString(obj["company_name"]),
            abuserScore: nonEmptyString(obj["abuser_score"]),
            datacenterName: nonEmptyString(obj["datacenter_name"]),
            asnKind: nonEmptyString(obj["asn_kind"])?.lowercased(),
            isBroadcast: boolValue(obj["isBroadcast"]) ?? boolValue(obj["is_broadcast"]),
            rpkiStatus: nonEmptyString(obj["rpki_status"])?.lowercased(),
            proxyCheckSubnetDevices: nil,
            asn: asn,
            asOrganization: nonEmptyString(obj["asOrganization"]) ?? nonEmptyString(obj["company_name"]),
            country: country,
            countryCode: countryCode,
            region: nonEmptyString(obj["region"]),
            city: nonEmptyString(obj["city"]),
            timezone: nonEmptyString(obj["timezone"]),
            rdns: nonEmptyString(obj["rdns"]),
            source: "ip.net.coffee/api/iprisk"
        )
    }

    /// Parses fallback / cross-check `GET https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1`.
    public static func isProxyCheckRateLimited(_ data: Data) -> Bool {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let status = nonEmptyString(root["status"])?.lowercased() else {
            return false
        }
        return status == "denied"
    }

    public static func parseProxyCheck(_ data: Data, requestedIP: String) -> IPRiskInfo? {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }
        let status = nonEmptyString(root["status"])?.lowercased()
        guard status == "ok" || status == "warning" else {
            return nil
        }

        guard let info = root[requestedIP] as? [String: Any],
              matchesIP(info, expectedIP: requestedIP) else { return nil }

        let risk = scoreValue(info["risk"])
        let trustScore = risk.map { 100.0 - $0 }
        let isProxy: Bool?
        switch nonEmptyString(info["proxy"])?.lowercased() {
        case "yes": isProxy = true
        case "no": isProxy = false
        default: isProxy = nil
        }
        guard risk != nil || isProxy != nil else { return nil }
        let typeRaw = nonEmptyString(info["type"])?.lowercased()
        let isVPN = typeRaw.map { $0 == "vpn" }
        let isResidential = typeRaw.map { $0 == "residential" }
        // IMPORTANT: "business" is NOT a datacenter; keep companyType="business", isDatacenter=false, isResidential=false.
        let isDatacenter = typeRaw.map {
            $0 == "hosting" || $0 == "datacenter" || $0 == "compromised server"
        }
        let devicesDict = info["devices"] as? [String: Any]
        let subnetDevices = intValue(devicesDict?["subnet"])

        return IPRiskInfo(
            cidr: nonEmptyString(info["range"]),
            trustScore: trustScore,
            isDatacenter: isDatacenter,
            isResidential: isResidential,
            isVPN: isVPN,
            isProxy: isProxy,
            isTor: nil,
            isCrawler: nil,
            isAbuser: nil,
            isMobile: typeRaw.map { $0 == "wireless" || $0 == "mobile" },
            companyType: typeRaw,
            companyName: nonEmptyString(info["provider"]),
            abuserScore: risk.map { "risk \(Int($0.rounded()))/100" },
            datacenterName: nil,
            asnKind: nil,
            isBroadcast: nil,
            rpkiStatus: nil,
            proxyCheckSubnetDevices: subnetDevices,
            asn: normalizeASN(info["asn"]),
            asOrganization: nonEmptyString(info["organisation"]) ?? nonEmptyString(info["provider"]),
            country: nonEmptyString(info["country"]),
            countryCode: nonEmptyString(info["isocode"]),
            region: nonEmptyString(info["region"]),
            city: nonEmptyString(info["city"]),
            timezone: nonEmptyString(info["timezone"]),
            rdns: nil,
            source: "proxycheck.io"
        )
    }

    /// Parses auxiliary corroboration `GET https://my.ippure.com/v1/info`.
    /// Returns `nil` whenever `json.ip != expectedIP` (prevents split-routing mismatch pollution).
    public static func parseIPPure(_ data: Data, expectedIP: String) -> IPPureInfo? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let ip = nonEmptyString(obj["ip"]),
              ip == expectedIP.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return nil
        }
        let isResidential = boolValue(obj["isResidential"]) ?? boolValue(obj["is_residential"])
        let isBroadcast = boolValue(obj["isBroadcast"]) ?? boolValue(obj["is_broadcast"])
        let fraudScore = scoreValue(obj["fraudScore"] ?? obj["fraud_score"])
        guard isResidential != nil || isBroadcast != nil || fraudScore != nil else {
            return nil
        }
        return IPPureInfo(
            ip: ip,
            isResidential: isResidential,
            isBroadcast: isBroadcast,
            fraudScore: fraudScore
        )
    }

    /// Parses `GET https://blackbox.ipinfo.app/lookup/{ip}` (`"Y"` -> `true`, `"N"` -> `false`).
    public static func parseBlackboxLookup(_ text: String) -> Bool? {
        switch text.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() {
        case "Y":
            return true
        case "N":
            return false
        default:
            return nil
        }
    }

    /// Parses `GET https://ipinfo.io/json`.
    public static func parseIPInfo(_ data: Data) -> IPInfoData? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let ip = nonEmptyString(obj["ip"]),
              IPAddressValidator.isValidIPv4(ip) || IPAddressValidator.isValidIPv6(ip) else {
            return nil
        }
        var asn: String?
        var orgName: String?
        if let rawOrg = nonEmptyString(obj["org"]) {
            if rawOrg.hasPrefix("AS"), let spaceIdx = rawOrg.firstIndex(of: " ") {
                asn = String(rawOrg[..<spaceIdx])
                let remainder = String(rawOrg[rawOrg.index(after: spaceIdx)...]).trimmingCharacters(in: .whitespaces)
                orgName = remainder.isEmpty ? nil : remainder
            } else {
                orgName = rawOrg
            }
        }
        return IPInfoData(
            ip: ip,
            city: nonEmptyString(obj["city"]),
            region: nonEmptyString(obj["region"]),
            country: regionCode(nonEmptyString(obj["country"])),
            asn: asn,
            orgName: orgName,
            timezone: nonEmptyString(obj["timezone"])
        )
    }

    /// Parses `GET https://ip.net.coffee/api/geoip/{ip}`.
    public static func parseGeoIPSingle(_ data: Data) -> GeoIPInfo? {
        parseGeoIPSingle(data, expectedIP: nil)
    }

    static func parseGeoIPSingle(_ data: Data, expectedIP: String?) -> GeoIPInfo? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              matchesIP(obj, expectedIP: expectedIP) else {
            return nil
        }
        return geoIPFromNetCoffeeDict(obj)
    }

    /// Parses `GET https://ip.net.coffee/api/geoip-batch?ips=...`.
    public static func parseGeoIPBatch(_ data: Data) -> [String: GeoIPInfo] {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return [:]
        }
        var result: [String: GeoIPInfo] = [:]
        for (ip, value) in root {
            if let dict = value as? [String: Any], matchesIP(dict, expectedIP: ip), let geo = geoIPFromNetCoffeeDict(dict) {
                result[ip] = geo
            }
        }
        return result
    }

    /// Parses fallback `GET https://ipwho.is/{ip}`.
    public static func parseIPWhoIs(_ data: Data) -> GeoIPInfo? {
        parseIPWhoIs(data, expectedIP: nil)
    }

    static func parseIPWhoIs(_ data: Data, expectedIP: String?) -> GeoIPInfo? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              matchesIP(obj, expectedIP: expectedIP), !hasConflictingCountryCodes(obj) else {
            return nil
        }
        if let success = boolValue(obj["success"]), !success {
            return nil
        }
        let conn = obj["connection"] as? [String: Any]
        let tzDict = obj["timezone"] as? [String: Any]
        let cc = regionCode(nonEmptyString(obj["country_code"]))
        let country = nonEmptyString(obj["country"])
        guard cc != nil || country != nil else { return nil }
        return GeoIPInfo(
            country: country,
            countryCode: cc,
            region: nonEmptyString(obj["region"]),
            city: nonEmptyString(obj["city"]),
            isp: nonEmptyString(conn?["isp"]) ?? nonEmptyString(conn?["org"]),
            asn: normalizeASN(conn?["asn"]),
            timezone: nonEmptyString(tzDict?["id"])
        )
    }

    /// Parses fallback `GET https://api.ip.sb/geoip/{ip}`.
    public static func parseIPSB(_ data: Data) -> GeoIPInfo? {
        parseIPSB(data, expectedIP: nil)
    }

    static func parseIPSB(_ data: Data, expectedIP: String?) -> GeoIPInfo? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              matchesIP(obj, expectedIP: expectedIP), !hasConflictingCountryCodes(obj) else {
            return nil
        }
        let cc = regionCode(nonEmptyString(obj["country_code"]))
        let country = nonEmptyString(obj["country"])
        guard cc != nil || country != nil else { return nil }
        return GeoIPInfo(
            country: country,
            countryCode: cc,
            region: nonEmptyString(obj["region"]),
            city: nonEmptyString(obj["city"]),
            isp: nonEmptyString(obj["isp"]) ?? nonEmptyString(obj["organization"]),
            asn: normalizeASN(obj["asn"]),
            timezone: nonEmptyString(obj["timezone"])
        )
    }

    /// Parses `GET https://status.claude.com/api/v2/status.json`.
    public static func parseStatusClaude(_ data: Data) -> OfficialStatusInfo? {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let statusObj = root["status"] as? [String: Any],
              let indicator = nonEmptyString(statusObj["indicator"])?.lowercased() else {
            return nil
        }
        let description = nonEmptyString(statusObj["description"]) ?? indicator
        return OfficialStatusInfo(
            indicator: indicator,
            description: description,
            degradedComponents: [],
            source: "status.claude.com"
        )
    }

    private static func localizedServiceStatus(_ code: String) -> String {
        switch code {
        case "none", "operational": L10n.text("service.good")
        case "minor": L10n.text("service.disruption")
        case "degraded_performance": L10n.text("service.degraded")
        case "partial_outage": L10n.text("service.partial")
        case "major", "major_outage": L10n.text("service.outage")
        case "critical": L10n.text("service.critical")
        case "maintenance", "under_maintenance": L10n.text("service.maintenance")
        default: code
        }
    }

    /// Parses fallback `GET https://ip.net.coffee/claude/status.json`.
    public static func parseNetCoffeeStatus(_ data: Data) -> OfficialStatusInfo? {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let indicator = nonEmptyString(root["overall_indicator"])?.lowercased() else {
            return nil
        }
        // This endpoint supplies Chinese prose alongside stable status codes.
        // Render the code in the UI language, keeping unknown codes verbatim.
        let overall = localizedServiceStatus(indicator)
        var degraded: [String] = []
        if let components = root["components"] as? [[String: Any]] {
            for comp in components {
                let status = nonEmptyString(comp["status"])?.lowercased() ?? "operational"
                if status != "operational", let name = nonEmptyString(comp["name"]) {
                    degraded.append("\(name): \(localizedServiceStatus(status))")
                }
            }
        }
        return OfficialStatusInfo(
            indicator: indicator,
            description: overall,
            degradedComponents: degraded,
            source: "ip.net.coffee/claude/status.json"
        )
    }

    /// Parses `GET https://ip.net.coffee/api/dns/result/{token}`.
    public static func parseDNSLeakResult(_ data: Data) -> DNSLeakResultPayload? {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }
        let token = nonEmptyString(root["token"])
        let rawServers = (root["dns_servers"] as? [String]) ?? []
        var seen = Set<String>()
        var validServers: [String] = []
        for server in rawServers {
            let trimmed = server.trimmingCharacters(in: .whitespacesAndNewlines)
            if IPAddressValidator.isPublicIP(trimmed), seen.insert(trimmed).inserted {
                validServers.append(trimmed)
            }
        }
        return DNSLeakResultPayload(token: token, dnsServers: validServers)
    }

    /// Parses outputs from `dig +short TXT o-o.myaddr.l.google.com` and `dig +short TXT whoami.ds.akahelp.net`.
    /// Handles both IPv4 and IPv6 public resolver addresses and detects non-zero ECS subnet leaks.
    public static func parseDNSTXTECS(myaddrOutput: String, akahelpOutput: String) -> DNSTXTECSParsed {
        let limit = DNSTXTECSParsed.candidateLimit
        var myaddrIPs: [String] = []
        var akahelpNSIPs: [String] = []
        var akahelpClientIPs: [String] = []
        var ecsRawValues: [String] = []
        var leakedECSIPs: [String] = []
        var hasInvalidTXT = false
        var exceededLimit = false

        func recordResolvers(_ ips: ArraySlice<String>, in addresses: inout [String]) {
            // Validate the entire record before committing any address to the lookup budget.
            guard ips.allSatisfy({ !$0.contains("%") && !$0.utf8.contains(0) && IPAddressValidator.isPublicIP($0) }) else {
                hasInvalidTXT = true
                return
            }
            for ip in ips where !addresses.contains(ip) {
                guard addresses.count < limit else { exceededLimit = true; return }
                addresses.append(ip)
            }
        }

        func recordECS(_ value: String) {
            guard !ecsRawValues.contains(value) else { return }
            guard ecsRawValues.count < limit else { exceededLimit = true; return }
            switch parseECS(value) {
            case .invalid:
                hasInvalidTXT = true
                return
            case .anonymous:
                break
            case .publicSubnet(let ip):
                if !leakedECSIPs.contains(ip) { leakedECSIPs.append(ip) }
            }
            ecsRawValues.append(value)
        }

        // Enumerate one record at a time so a long answer does not create a second array of all lines.
        myaddrOutput.enumerateLines { line, stop in
            guard !Task.isCancelled else { stop = true; return }
            guard let tokens = tokenizeTXTLine(line) else { hasInvalidTXT = true; return }
            if tokens.count == 1, tokens[0].lowercased().hasPrefix("edns0-client-subnet") {
                let parts = tokens[0].split(maxSplits: 2, whereSeparator: \.isWhitespace)
                guard parts.count == 2, parts[0].lowercased() == "edns0-client-subnet" else {
                    hasInvalidTXT = true
                    return
                }
                recordECS(String(parts[1]))
            } else {
                recordResolvers(tokens[...], in: &myaddrIPs)
            }
        }

        akahelpOutput.enumerateLines { line, stop in
            guard !Task.isCancelled else { stop = true; return }
            guard let tokens = tokenizeTXTLine(line) else { hasInvalidTXT = true; return }
            guard let key = tokens.first?.lowercased(), ["ns", "ip", "ecs"].contains(key) else { return }
            guard tokens.count == 2 else { hasInvalidTXT = true; return }
            switch key {
            case "ns": recordResolvers(tokens.dropFirst(), in: &akahelpNSIPs)
            case "ip": recordResolvers(tokens.dropFirst(), in: &akahelpClientIPs)
            default: recordECS(tokens[1])
            }
        }

        // Share one lookup budget across both TXT sources. A resolver flood must not displace ECS.
        var candidates = Set(leakedECSIPs)
        var allResolvers: [String] = []
        for ip in myaddrIPs + akahelpNSIPs + akahelpClientIPs where !allResolvers.contains(ip) {
            guard candidates.contains(ip) || candidates.count < limit else { exceededLimit = true; continue }
            candidates.insert(ip)
            allResolvers.append(ip)
        }

        return DNSTXTECSParsed(
            myaddrIPs: myaddrIPs.filter(candidates.contains),
            akahelpNSIPs: akahelpNSIPs.filter(candidates.contains),
            akahelpClientIPs: akahelpClientIPs.filter(candidates.contains),
            ecsRawValues: ecsRawValues,
            leakedECSIPs: leakedECSIPs,
            allResolverIPs: allResolvers,
            hasInvalidTXT: hasInvalidTXT,
            exceededLimit: exceededLimit
        )
    }

    /// Parses output of `dig +short -x {ip}` into a normalized PTR hostname (without trailing dot).
    public static func parsePTRHostname(_ output: String) -> String? {
        for rawLine in output.split(whereSeparator: \.isNewline) {
            var line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix(";") { continue }
            if line.hasSuffix(".") {
                line.removeLast()
            }
            if !line.isEmpty, line.contains(".") {
                return line
            }
        }
        return nil
    }

    /// Returns `true` if a PTR hostname contains known cloud/datacenter/VPS substrings.
    public static func hasDatacenterPTRKeyword(_ ptr: String) -> Bool {
        let lower = ptr.lowercased()
        return ProbeConstants.datacenterPTRKeywords.contains { lower.contains($0) }
    }

    /// Formats localized trust-score semantic label matching `PROBE_SPEC.md`.
    public static func trustScoreLabel(score: Double, isRestricted: Bool) -> String {
        if isRestricted {
            return L10n.text("tier.restricted")
        }
        guard validScore(score) != nil else { return L10n.text("trust.unknown") }
        let rounded = Int(score.rounded())
        let tier: String
        switch score {
        case 95...:
            tier = L10n.text("tier.excellent")
        case 80..<95:
            tier = L10n.text("tier.clean")
        case 50..<80:
            tier = L10n.text("tier.good")
        case 25..<50:
            tier = L10n.text("tier.neutral")
        default:
            tier = L10n.text("tier.suspicious")
        }
        return "\(tier) (\(rounded)/100)"
    }

    /// Returns `true` if a Google / Gemini / AI Studio HTTP response indicates geo-blocking.
    public static func isGoogleGeoBlocked(statusCode: Int, locationHeader: String?) -> Bool {
        if statusCode == 451 { return true }
        guard [301, 302, 303, 307, 308].contains(statusCode),
              let locationHeader, let target = URLComponents(string: locationHeader),
              target.scheme == nil || target.scheme?.lowercased() == "https" else { return false }
        let host = target.host?.lowercased()
        if let host {
            guard host == "ai.google.dev" || ProbeConstants.googleAnchorTargets.contains(where: { $0.host == host })
                else { return false }
        } else if target.scheme != nil {
            return false
        }
        // Only the actual redirect destination counts. A login URL can quote
        // a blocked path in its query, and unsupported browsers have their own page.
        let path = target.path.lowercased()
        guard let destination = path.split(separator: "/").last else { return false }
        switch destination {
        case "available-regions", "region-not-supported", "unsupported-region", "not-available-in-your-region":
            return true
        case "unsupported":
            return (host == nil || host == "gemini.google.com" || host == "aistudio.google.com")
                && (path == "/unsupported" || path == "/unsupported/")
        default:
            return false
        }
    }

    /// Formats a `TimeZone` offset such as `"UTC+8"` or `"UTC-8"` or `"UTC+5:30"`.
    public static func formatUTCOffset(seconds: Int) -> String {
        let sign = seconds >= 0 ? "+" : "-"
        let absSeconds = abs(seconds)
        let hours = absSeconds / 3600
        let minutes = (absSeconds % 3600) / 60
        if minutes == 0 {
            return "UTC\(sign)\(hours)"
        }
        return String(format: "UTC%@%d:%02d", sign, hours, minutes)
    }

    // MARK: - Private Parsing Helpers

    private enum ECSValue {
        case invalid, anonymous, publicSubnet(String)
    }

    private static func parseECS(_ value: String) -> ECSValue {
        // Google returns address/source, Akamai may also include /scope. Scope zero
        // affects caching only. It does not hide a non-zero source prefix.
        let parts = value.split(separator: "/", maxSplits: 3, omittingEmptySubsequences: false)
        guard (2...3).contains(parts.count), !value.utf8.contains(0), !value.contains("%"),
              !value.contains(where: \.isWhitespace) else { return .invalid }
        let ip = String(parts[0])
        let width: Int
        if IPAddressValidator.isValidIPv4(ip) { width = 32 }
        else if IPAddressValidator.isValidIPv6(ip) { width = 128 }
        else { return .invalid }

        func validLength(_ field: Substring) -> Bool {
            guard (1...3).contains(field.utf8.count), field.utf8.allSatisfy({ (48...57).contains($0) }),
                  let length = Int(field) else { return false }
            return length <= width
        }
        guard parts.dropFirst().allSatisfy(validLength) else { return .invalid }
        if Int(parts[1]) == 0 || ip.allSatisfy({ $0 == "0" || $0 == "." || $0 == ":" }) {
            return .anonymous
        }
        return IPAddressValidator.isPublicIP(ip) ? .publicSubnet(ip) : .invalid
    }

    private static func tokenizeTXTLine(_ line: String) -> [String]? {
        var tokens: [String] = []
        var rest = line[...]
        while let start = rest.firstIndex(where: { !$0.isWhitespace }) {
            rest = rest[start...]
            if rest.first == "\"" {
                rest = rest.dropFirst()
                guard let end = rest.firstIndex(of: "\"") else { return nil }
                tokens.append(String(rest[..<end]))
                rest = rest[rest.index(after: end)...]
                guard rest.first?.isWhitespace != false else { return nil }
            } else {
                let end = rest.firstIndex(where: \.isWhitespace) ?? rest.endIndex
                tokens.append(String(rest[..<end]))
                rest = rest[end...]
            }
        }
        return tokens
    }

    private static func geoIPFromNetCoffeeDict(_ dict: [String: Any]) -> GeoIPInfo? {
        guard !hasConflictingCountryCodes(dict) else { return nil }
        let cc = regionCode(nonEmptyString(dict["country_code"]))
            ?? regionCode(nonEmptyString(dict["countryCode"]))
        let country = nonEmptyString(dict["country"])
        guard cc != nil || country != nil else { return nil }
        return GeoIPInfo(
            country: country,
            countryCode: cc,
            region: nonEmptyString(dict["region"]),
            city: nonEmptyString(dict["city"]),
            isp: nonEmptyString(dict["isp"]) ?? nonEmptyString(dict["org"]),
            asn: normalizeASN(dict["asn"]),
            timezone: nonEmptyString(dict["timezone"])
        )
    }

    private static func nonEmptyString(_ raw: Any?) -> String? {
        guard let str = raw as? String else { return nil }
        let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func boolValue(_ raw: Any?) -> Bool? {
        if let b = raw as? Bool { return b }
        if let n = raw as? NSNumber {
            // Avoid accidentally converting non-boolean ints unless 0/1
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                return n.boolValue
            }
        }
        return nil
    }

    private static func scoreValue(_ raw: Any?) -> Double? {
        if let n = raw as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() {
            return validScore(n.doubleValue)
        }
        return nonEmptyString(raw).flatMap(Double.init).flatMap(validScore)
    }

    private static func intValue(_ raw: Any?) -> Int? {
        if let n = raw as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() {
            return UInt32(n.stringValue).map(Int.init)
        }
        return nonEmptyString(raw).flatMap(UInt32.init).map(Int.init)
    }

    private static func normalizeASN(_ raw: Any?) -> String? {
        let token = nonEmptyString(raw)?.uppercased()
        let value: Int?
        if let token, token.hasPrefix("AS") {
            value = intValue(String(token.dropFirst(2)))
        } else {
            value = intValue(raw)
        }
        guard let value, value > 0 else { return nil }
        return "AS\(value)"
    }
}

// MARK: - Local Proxy Process Conflict Detector

public enum ProcessConflictDetector {
    /// Inspects `/bin/ps -eo pid=,comm=` output and active IPv4 `utun` interfaces.
    /// Uses strict exact-name matching (never fuzzy substring matching) and ignores idle
    /// `clash-verge-service` helpers as well as system link-local-only `utun*` interfaces.
    public static func detect(
        psOutput: String,
        activeTUNs: [ActiveTUNInterface]
    ) -> ProxyConflictReport {
        var matched: [String] = []
        var seenLower = Set<String>()

        for rawLine in psOutput.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }

            // Strip leading PID token (e.g. "12345 /Library/PrivilegedHelperTools/.../clash-verge-service")
            let commandPath: String
            if let firstSpace = trimmed.firstIndex(where: \.isWhitespace) {
                let firstToken = String(trimmed[..<firstSpace])
                if Int(firstToken) != nil {
                    commandPath = String(trimmed[firstSpace...]).trimmingCharacters(in: .whitespaces)
                } else {
                    commandPath = trimmed
                }
            } else {
                commandPath = trimmed
            }
            guard !commandPath.isEmpty else { continue }

            let basename = URL(fileURLWithPath: commandPath).lastPathComponent
            let lowerBasename = basename.lowercased()
            let lowerFullPath = commandPath.lowercased()

            // Explicit exclusion list (idle helpers and self)
            if ProbeConstants.excludedProcessNames.contains(lowerBasename) {
                continue
            }
            if lowerFullPath.contains("/clash-verge-service")
                || lowerFullPath.contains("clash-verge-rev.service.bundle") {
                continue
            }

            // Also extract `.app` bundle name if running from `/.../SomeApp.app/Contents/MacOS/...`
            let appBundleName = extractAppBundleName(from: commandPath)?.lowercased()
            if let appBundleName, ProbeConstants.excludedProcessNames.contains(appBundleName) {
                continue
            }

            // Match against exact known proxy/VPN executable names or app bundle names
            if ProbeConstants.conflictingProxyProcessNames.contains(lowerBasename) {
                if seenLower.insert(lowerBasename).inserted {
                    matched.append(basename)
                }
                continue
            }
            if let appBundleName, ProbeConstants.conflictingProxyProcessNames.contains(appBundleName) {
                if seenLower.insert(appBundleName).inserted {
                    matched.append(basename)
                }
                continue
            }

            // Conditional mesh/tunnel daemons (Tailscale / WireGuard):
            // Flag ONLY when an active IPv4 TUN interface is actually up (ignore idle background daemons).
            if ProbeConstants.conditionalTunnelProcessNames.contains(lowerBasename) {
                if !activeTUNs.isEmpty {
                    if seenLower.insert(lowerBasename).inserted {
                        matched.append(basename)
                    }
                }
            }
        }

        return ProxyConflictReport(
            conflictingProcesses: matched,
            activeTUNs: activeTUNs
        )
    }

    private static func extractAppBundleName(from path: String) -> String? {
        let components = path.split(separator: "/")
        for component in components.reversed() {
            if component.lowercased().hasSuffix(".app") {
                return String(component.dropLast(4))
            }
        }
        return nil
    }
}

// MARK: - Overall Readiness Verdict Evaluator

public enum VerdictEvaluator {
    // Several checks use the same set of traces. A transport error can fail
    // all of them without establishing an IP change or a leak.
    static func onlyCoreOutage(_ checks: [CheckItemResult]) -> Bool {
        var coreUnavailable = false
        for check in checks where check.status == .fail {
            guard check.failureReason == .unreachable else { return false }
            switch check.id {
            case "ip.claude_exit", "ip.split_consistency", "claude.core_latency": coreUnavailable = true
            case "ip.multi_service_anchors": continue
            default: return false
            }
        }
        return coreUnavailable
    }

    /// Computes the overall verdict and localized summary strictly following `PROBE_SPEC.md` Section 5.1.
    /// Invariant: `.info` items NEVER downgrade `.ready` to `.caution` or `.blocked`.
    public static func evaluate(
        checks: [CheckItemResult],
        snapshot: IPSnapshot,
        matchesBaseline: Bool?,
        ipChangedFromPrevious: Bool
    ) -> (verdict: OverallVerdict, summary: String) {
        let failChecks = checks.filter { $0.status == .fail }
        let warnChecks = checks.filter { $0.status == .warn }
        let passCount = checks.filter { $0.status == .pass }.count
        let infoCount = checks.filter { $0.status == .info }.count

        let verdict: OverallVerdict
        if !failChecks.isEmpty {
            verdict = .blocked
        } else if !warnChecks.isEmpty || matchesBaseline == false || ipChangedFromPrevious {
            verdict = .caution
        } else {
            verdict = .ready
        }

        let ipPart: String
        if let ip = snapshot.ipv4 {
            var meta: [String] = []
            if let country = snapshot.country { meta.append(country) }
            if let colo = snapshot.cloudflareColo { meta.append(colo) }
            ipPart = meta.isEmpty ? ip : "\(ip) (\(meta.joined(separator: " · ")))"
        } else {
            ipPart = L10n.text("summary.unreachable")
        }

        let summary: String
        switch verdict {
        case .ready:
            summary = L10n.text("summary.ready", ipPart, passCount, infoCount)
        case .caution:
            let highlights = warnChecks.prefix(2).map(\.alertTitle).joined(separator: L10n.text("list.separator"))
            if !highlights.isEmpty {
                summary = L10n.text("summary.warning", ipPart, warnChecks.count, highlights)
            } else if matchesBaseline == false {
                summary = L10n.text("summary.mismatch", ipPart)
            } else {
                summary = L10n.text("summary.change", ipPart)
            }
        case .blocked:
            if onlyCoreOutage(failChecks) {
                summary = L10n.text(failChecks.contains { $0.id == "ip.claude_exit" }
                    ? "ui.menu.exitUnverified" : "reason.coreUnavailable")
            } else {
                let highlights = failChecks.prefix(2).map(\.alertTitle).joined(separator: L10n.text("list.separator"))
                summary = L10n.text("summary.blocked", failChecks.count, highlights)
            }
        }

        return (verdict, summary)
    }
}
