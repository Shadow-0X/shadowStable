import Foundation
import Testing
import os
@testable import ShadowStable

@Suite("ShadowStable Probe Engine Tests")
struct ProbeTests {
    private static let ignoredStripe = expectedTranslation(
        "核心 6/6 · Stripe 0/2（日常模式）", "核心 6/6 · Stripe 0/2（日常模式）",
        "Основные узлы 6/6 · Stripe 0/2 (без оплаты)", "Core 6/6 · Stripe 0/2 (daily use)"
    )

    // MARK: - 1. Endpoint Safety Invariants

    @Test("Verified endpoint lists enforce PROBE_SPEC safety exclusions and counts")
    func endpointSafetyInvariants() {
        #expect(ProbeConstants.quickIPEndpoints.map(\.label) == [
            "1.1.1.1/cdn-cgi/trace",
            "1.0.0.1/cdn-cgi/trace",
            "claude.ai/cdn-cgi/trace",
            "ipv4.icanhazip.com"
        ])

        #expect(ProbeConstants.claudeTraceTargets.count == 9)
        #expect(ProbeConstants.claudeTraceTargets.first?.host == "claude.ai")

        #expect(ProbeConstants.openAITraceTargets.map(\.host) == [
            "chatgpt.com", "api.openai.com", "auth.openai.com"
        ])
        #expect(ProbeConstants.googleAnchorTargets.map(\.host) == [
            "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com"
        ])

        #expect(ProbeConstants.claudeDependencyTargets.count == 8)
        let depHosts = Set(ProbeConstants.claudeDependencyTargets.map(\.host))
        // Strictly exclude known global NXDOMAIN hosts
        #expect(!depHosts.contains(ProbeConstants.claudeAPIHost.replacingOccurrences(of: "api.", with: "statsig.")))
        #expect(!depHosts.contains("a-cdn.claude.ai"))
        #expect(depHosts.contains("statsigapi.net"))
        #expect(depHosts.contains("api.statsig.com"))
        #expect(depHosts.contains("js.stripe.com"))
        #expect(depHosts.contains("api.stripe.com"))
        #expect(depHosts.contains("o1158394.ingest.sentry.io"))
        #expect(depHosts.contains("api.intercom.io"))
        #expect(depHosts.contains("api.segment.io"))
        #expect(depHosts.contains("cdn.usefathom.com"))

        // Restricted regions (10 codes)
        #expect(ProbeConstants.restrictedCountryCodes == [
            "CN", "HK", "MO", "RU", "KP", "IR", "SY", "CU", "BY", "VE"
        ])

        // Verify StabilityProbeService conforms cleanly to QuickIPProbing, StabilityProbing, Sendable
        let service = StabilityProbeService()
        let _: any QuickIPProbing = service
        let _: any StabilityProbing = service
        let _: any Sendable = service
    }

    // MARK: - 2. IP Validation & Classification

    @Test("IPAddressValidator validates IPv4/IPv6, private ranges, Fake-IP, and public unicast IPv6")
    func ipValidationAndClassification() {
        #expect(IPAddressValidator.isValidIPv4("192.0.2.69"))
        #expect(!IPAddressValidator.isValidIPv4("999.1.1.1"))
        #expect(!IPAddressValidator.isValidIPv4("2606:4700:4700::1111"))
        #expect(!IPAddressValidator.isValidIPv4("not-an-ip"))

        #expect(IPAddressValidator.isValidIPv6("2606:4700:4700::1111"))
        #expect(IPAddressValidator.isValidIPv6("2001:db8:1::1"))
        #expect(!IPAddressValidator.isValidIPv6("192.0.2.69"))

        // Private / Fake-IP / CGNAT / Loopback
        #expect(!IPAddressValidator.isPrivateOrReservedIPv4("192.0.2.69"))
        #expect(IPAddressValidator.isPrivateOrReservedIPv4("192.168.1.1"))
        #expect(IPAddressValidator.isPrivateOrReservedIPv4("10.0.0.1"))
        #expect(IPAddressValidator.isPrivateOrReservedIPv4("172.16.0.1"))
        #expect(IPAddressValidator.isPrivateOrReservedIPv4("198.18.0.81"))
        #expect(IPAddressValidator.isPrivateOrReservedIPv4("198.19.255.1"))
        #expect(IPAddressValidator.isPrivateOrReservedIPv4("100.64.0.1"))
        #expect(IPAddressValidator.isPrivateOrReservedIPv4("127.0.0.1"))
        #expect(IPAddressValidator.isPrivateOrReservedIPv4("0.0.0.0"))

        #expect(IPAddressValidator.isFakeIPv4("198.18.0.81"))
        #expect(IPAddressValidator.isFakeIPv4("198.19.12.34"))
        #expect(!IPAddressValidator.isFakeIPv4("192.0.2.69"))

        // Public unicast IPv6 (2000::/3) vs link-local (fe80::)
        #expect(IPAddressValidator.isPublicUnicastIPv6("2606:4700:4700::1111"))
        #expect(IPAddressValidator.isPublicUnicastIPv6("2001:db8:1::1"))
        #expect(!IPAddressValidator.isPublicUnicastIPv6("fe80::1"))
        #expect(!IPAddressValidator.isPublicUnicastIPv6("fe80::aede:48ff:fe00:1122%en0"))
        #expect(!IPAddressValidator.isPublicUnicastIPv6("::1"))
        #expect(!IPAddressValidator.isPublicUnicastIPv6("fc00::1"))

        // Extraction from Chinese IP echo output
        let ipipSample = "当前 IP：192.0.2.69  来自于：美国 加利福尼亚州 圣何塞  example-isp.net"
        #expect(IPAddressValidator.extractFirstIPv4(from: ipipSample) == "192.0.2.69")

        #expect(IPAddressValidator.sameSlash24("192.0.2.69", "192.0.2.15"))
        #expect(!IPAddressValidator.sameSlash24("192.0.2.69", "198.51.100.128"))

        // IPv4-mapped IPv6 unwrapping (dual-stack Chromium/Electron sockets)
        #expect(IPAddressValidator.unwrapIPv4MappedIPv6("::ffff:198.18.0.81") == "198.18.0.81")
        #expect(IPAddressValidator.unwrapIPv4MappedIPv6("::ffff:c612:51") == "198.18.0.81")
        #expect(IPAddressValidator.unwrapIPv4MappedIPv6("::ffff:127.0.0.1") == "127.0.0.1")
        #expect(IPAddressValidator.unwrapIPv4MappedIPv6("2606:4700:4700::1111") == "2606:4700:4700::1111")
        #expect(IPAddressValidator.unwrapIPv4MappedIPv6("192.0.2.69") == "192.0.2.69")
    }

    // MARK: - 3. Cloudflare Trace Parser

    @Test("CloudflareTrace parses IPv4/IPv6 trace responses and rejects invalid payloads")
    func cloudflareTraceParsing() throws {
        let sample = """
        fl=466f168
        h=claude.ai
        ip=192.0.2.69
        ts=1795559680.123
        visit_scheme=https
        colo=SJC
        http=http/2
        loc=us
        tls=TLSv1.3
        warp=off
        """
        let parsed = try #require(CloudflareTrace.parse(sample))
        #expect(parsed.ip == "192.0.2.69")
        #expect(parsed.isIPv4)
        #expect(!parsed.isIPv6)
        #expect(parsed.loc == "US")
        #expect(parsed.colo == "SJC")
        #expect(parsed.tls == "TLSv1.3")
        #expect(parsed.warp == "off")

        let ipv6Sample = "h=2606:4700:4700::1111\r\nip=2001:db8:2::1\r\nloc=CN\r\ncolo=HKG\r\n"
        let parsedV6 = try #require(CloudflareTrace.parse(ipv6Sample))
        #expect(parsedV6.isIPv6)
        #expect(!parsedV6.isIPv4)
        #expect(parsedV6.loc == "CN")

        #expect(CloudflareTrace.parse("fl=123\ncolo=SJC\n") == nil)
        #expect(CloudflareTrace.parse("ip=not-valid\n") == nil)
    }

    // MARK: - 4. /api/iprisk /24 CIDR Trap & Risk/Geo Parsers

    @Test("parseNetCoffeeRisk parses live payload and NEVER overwrites egress IP with /24-cached ip field")
    func netCoffeeRiskCIDRTrap() throws {
        let actualEgressIP = "192.0.2.69"
        let json = Data(#"""
        {
          "ip": "192.0.2.15",
          "cidr": "192.0.2.0/24",
          "is_datacenter": false,
          "isResidential": true,
          "isBroadcast": null,
          "is_vpn": false,
          "is_proxy": false,
          "is_tor": false,
          "is_crawler": false,
          "is_abuser": false,
          "is_mobile": false,
          "company_type": "isp",
          "company_name": "Example Telecom, Inc.",
          "abuser_score": "0 (Very Low)",
          "datacenter_name": "",
          "asn": 64501,
          "asOrganization": "Example Telecom, Inc.",
          "country": "United States",
          "countryCode": "us",
          "region": "New York",
          "city": "New York",
          "timezone": "America/Los_Angeles",
          "rdns": "",
          "trust_score": 100
        }
        """#.utf8)

        let risk = try #require(ProbeParsers.parseNetCoffeeRisk(json))
        #expect(risk.cidr == "192.0.2.0/24")
        #expect(risk.trustScore == 100.0)
        #expect(risk.asn == "AS64501")
        #expect(risk.asOrganization == "Example Telecom, Inc.")
        #expect(risk.countryCode == "US")
        #expect(risk.isResidential == true)
        #expect(risk.isDatacenter == false)
        #expect(risk.isVPN == false)
        #expect(risk.isProxy == false)
        #expect(risk.isTor == false)
        #expect(risk.isAbuser == false)
        #expect(risk.companyType == "isp")

        // Verify building IPSnapshot keeps actual egress IP (192.0.2.69), never 192.0.2.15
        let snapshot = IPSnapshot(
            ipv4: actualEgressIP,
            asn: risk.asn,
            org: risk.asOrganization,
            country: risk.country,
            region: risk.region,
            city: risk.city,
            timezone: risk.timezone,
            cloudflareColo: "SJC",
            riskScore: risk.trustScore,
            riskLabel: ProbeParsers.trustScoreLabel(score: risk.trustScore ?? 0, isRestricted: false)
        )
        #expect(snapshot.ipv4 == "192.0.2.69")
        #expect(snapshot.ipv4 != "192.0.2.15")
        #expect(snapshot.riskLabel == expectedTranslation("极度纯净 (100/100)", "極度純淨 (100/100)", "Отлично (100/100)", "Excellent (100/100)"))
    }

    @Test("Fallback risk & geo parsers decode proxycheck.io, ipinfo.io, geoip-batch, ipwho.is, and status APIs")
    func fallbackRiskGeoAndStatusParsers() throws {
        // proxycheck.io clean
        let proxyCheckClean = Data(#"""
        {
          "status": "ok",
          "192.0.2.69": {
            "asn": "AS64501",
            "range": "192.0.2.0/20",
            "provider": "Example Telecom, Inc.",
            "organisation": "Example Telecom, Inc",
            "country": "United States",
            "isocode": "US",
            "region": "New York",
            "timezone": "America/New_York",
            "city": "New York",
            "proxy": "no",
            "type": "Residential",
            "risk": 0
          }
        }
        """#.utf8)
        let pc = try #require(ProbeParsers.parseProxyCheck(proxyCheckClean, requestedIP: "192.0.2.69"))
        #expect(pc.trustScore == 100.0)
        #expect(pc.isProxy == false)
        #expect(pc.isResidential == true)
        #expect(pc.asn == "AS64501")

        // proxycheck.io VPN/risky
        let proxyCheckRisky = Data(#"""
        {
          "status": "ok",
          "203.0.113.5": {
            "asn": "AS16509",
            "country": "United States",
            "isocode": "US",
            "proxy": "yes",
            "type": "VPN",
            "risk": 66
          }
        }
        """#.utf8)
        let pcRisky = try #require(ProbeParsers.parseProxyCheck(proxyCheckRisky, requestedIP: "203.0.113.5"))
        #expect(pcRisky.trustScore == 34.0)
        #expect(pcRisky.isProxy == true)
        #expect(pcRisky.isVPN == true)

        // ipinfo.io
        let ipinfoJSON = Data(#"""
        {
          "ip": "192.0.2.69",
          "city": "San Jose",
          "region": "California",
          "country": "US",
          "org": "AS64501 Example Telecom, Inc.",
          "timezone": "America/Los_Angeles"
        }
        """#.utf8)
        let ipinfo = try #require(ProbeParsers.parseIPInfo(ipinfoJSON))
        #expect(ipinfo.ip == "192.0.2.69")
        #expect(ipinfo.city == "San Jose")
        #expect(ipinfo.region == "California")
        #expect(ipinfo.asn == "AS64501")
        #expect(ipinfo.orgName == "Example Telecom, Inc.")
        #expect(ipinfo.timezone == "America/Los_Angeles")

        // geoip-batch
        let batchJSON = Data(#"""
        {
          "198.51.100.11": {"country": "United States", "region": "California", "city": "San Jose", "isp": "Cloudflare", "country_code": "us"},
          "114.114.114.114": {"country": "China", "region": "Jiangsu", "city": "Nanjing", "isp": "ChinaNet", "country_code": "cn"}
        }
        """#.utf8)
        let batch = ProbeParsers.parseGeoIPBatch(batchJSON)
        #expect(batch["198.51.100.11"]?.isMainlandChina == false)
        #expect(batch["114.114.114.114"]?.isMainlandChina == true)

        // status.claude.com
        let claudeStatusJSON = Data(#"""
        {
          "page": {"id": "tymt9n04zgry", "name": "Claude"},
          "status": {"indicator": "minor", "description": "Partially Degraded Service"}
        }
        """#.utf8)
        let st1 = try #require(ProbeParsers.parseStatusClaude(claudeStatusJSON))
        #expect(st1.indicator == "minor")
        #expect(st1.description == "Partially Degraded Service")

        // ip.net.coffee/claude/status.json fallback
        let ncStatusJSON = Data(#"""
        {
          "overall": "轻微故障",
          "overall_indicator": "minor",
          "components": [
            {"name": "claude.ai", "status": "degraded_performance", "status_cn": "性能下降"},
            {"name": "Claude Code", "status": "operational", "status_cn": "正常运行"}
          ]
        }
        """#.utf8)
        let st2 = try #require(ProbeParsers.parseNetCoffeeStatus(ncStatusJSON))
        #expect(st2.indicator == "minor")
        #expect(st2.degradedComponents == [expectedTranslation("claude.ai: 性能下降", "claude.ai: 性能下降", "claude.ai: Снижение производительности", "claude.ai: Degraded performance")])
    }

    // MARK: - 5. RFC 5389 STUN Packet Encoder & Decoder

    @Test("STUNPacket builds valid 20-byte Binding Request and decodes XOR-MAPPED-ADDRESS and MAPPED-ADDRESS")
    func stunPacketCodec() throws {
        let txID: [UInt8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C]
        let req = STUNPacket.buildBindingRequest(transactionID: txID)
        #expect(req.count == 20)
        #expect(Array(req[0..<2]) == [0x00, 0x01]) // Binding Request
        #expect(Array(req[2..<4]) == [0x00, 0x00]) // Length 0
        #expect(Array(req[4..<8]) == [0x21, 0x12, 0xA4, 0x42]) // Magic Cookie
        #expect(Array(req[8..<20]) == txID)

        // Build Binding Success Response with XOR-MAPPED-ADDRESS for 192.0.2.69:54321
        let targetIP: UInt32 = (192 << 24) | (0 << 16) | (2 << 8) | 69
        let targetPort: UInt16 = 54321
        let xorIP = targetIP ^ STUNPacket.magicCookie
        let xorPort = targetPort ^ UInt16((STUNPacket.magicCookie >> 16) & 0xFFFF)

        var xorResp = Data([
            0x01, 0x01, // Binding Success Response
            0x00, 0x0C, // Message length = 12 bytes (4 attr header + 8 attr body)
            0x21, 0x12, 0xA4, 0x42 // Magic Cookie
        ])
        xorResp.append(contentsOf: txID)
        xorResp.append(contentsOf: [
            0x00, 0x20, // XOR-MAPPED-ADDRESS
            0x00, 0x08, // Attr length = 8
            0x00, 0x01, // Reserved + IPv4 family
            UInt8((xorPort >> 8) & 0xFF), UInt8(xorPort & 0xFF),
            UInt8((xorIP >> 24) & 0xFF), UInt8((xorIP >> 16) & 0xFF),
            UInt8((xorIP >> 8) & 0xFF), UInt8(xorIP & 0xFF)
        ])

        let decodedXOR = try #require(STUNPacket.parseBindingResponse(xorResp, expectedTransactionID: txID))
        #expect(decodedXOR.ip == "192.0.2.69")
        #expect(decodedXOR.port == 54321)
        #expect(decodedXOR.isXOR == true)

        // Wrong transaction ID must be rejected
        let wrongTxID: [UInt8] = Array(repeating: 0xFF, count: 12)
        #expect(STUNPacket.parseBindingResponse(xorResp, expectedTransactionID: wrongTxID) == nil)

        // Fallback MAPPED-ADDRESS (0x0001) without XOR
        var mappedResp = Data([
            0x01, 0x01,
            0x00, 0x0C,
            0x21, 0x12, 0xA4, 0x42
        ])
        mappedResp.append(contentsOf: txID)
        mappedResp.append(contentsOf: [
            0x00, 0x01, // MAPPED-ADDRESS
            0x00, 0x08,
            0x00, 0x01,
            0x04, 0xD2, // port 1234
            192, 0, 2, 69
        ])
        let decodedMapped = try #require(STUNPacket.parseBindingResponse(mappedResp, expectedTransactionID: txID))
        #expect(decodedMapped.ip == "192.0.2.69")
        #expect(decodedMapped.port == 1234)
        #expect(decodedMapped.isXOR == false)

        // Truncated packet must return nil safely
        #expect(STUNPacket.parseBindingResponse(Data([0x01, 0x01, 0x00, 0x0C]), expectedTransactionID: txID) == nil)
    }

    // MARK: - 6. DNS TXT & ECS Leak Parser

    @Test("parseDNSTXTECS handles IPv4/IPv6 resolvers, anonymized ECS 0.0.0.0/24/24, and real CN ECS leaks")
    func dnsTXTECSParser() {
        // Clean Mac live sample (Cloudflare IPv6 on myaddr + Cloudflare IPv4 & zeroed ECS on akahelp)
        let cleanMyaddr = "\"2001:db8:1::1\"\n"
        let cleanAkahelp = """
        "ip" "198.51.100.21"
        "ns" "198.51.100.21"
        "ecs" "0.0.0.0/24/24"
        """
        let clean = ProbeParsers.parseDNSTXTECS(myaddrOutput: cleanMyaddr, akahelpOutput: cleanAkahelp)
        #expect(clean.myaddrIPs == ["2001:db8:1::1"])
        #expect(clean.akahelpNSIPs == ["198.51.100.21"])
        #expect(clean.akahelpClientIPs == ["198.51.100.21"])
        #expect(clean.ecsRawValues == ["0.0.0.0/24/24"])
        #expect(clean.leakedECSIPs.isEmpty)
        #expect(clean.allResolverIPs == ["2001:db8:1::1", "198.51.100.21"])

        // Leaked CN broadband ECS sample (simulated ECS leak case)
        let leakedMyaddr = """
        "198.51.100.11"
        "edns0-client-subnet 198.51.100.128/24"
        """
        let leakedAkahelp = """
        "ns" "223.5.5.5"
        "ecs" "198.51.100.128/24/24"
        """
        let leaked = ProbeParsers.parseDNSTXTECS(myaddrOutput: leakedMyaddr, akahelpOutput: leakedAkahelp)
        #expect(leaked.allResolverIPs.contains("223.5.5.5"))
        #expect(leaked.leakedECSIPs == ["198.51.100.128"])
    }

    @Test("A malformed TXT record cannot contribute an address or suppress independent records")
    func atomicTXTRecords() {
        let validControl = ProbeParsers.parseDNSTXTECS(
            myaddrOutput: "\"198.51.100.53\"\n\"edns0-client-subnet 203.0.113.0/24\"",
            akahelpOutput: #""ns" "198.51.100.54""#
        )
        #expect(!validControl.hasInvalidTXT)
        #expect(validControl.allResolverIPs == ["198.51.100.53", "198.51.100.54"])
        #expect(validControl.leakedECSIPs == ["203.0.113.0"])

        for line in [#""223.5.5.0" "edns0-client-subnet 8.8.8.0/24""#,
                     #""edns0-client-subnet 8.8.8.0/24" "223.5.5.0""#,
                     #""223.5.5.0" "invalid""#, #""invalid" "223.5.5.0""#] {
            for myaddr in [
                line + "\n\"198.51.100.53\"\n\"edns0-client-subnet 203.0.113.0/24\"",
                "\"198.51.100.53\"\n\"edns0-client-subnet 203.0.113.0/24\"\n" + line
            ] {
                let parsed = ProbeParsers.parseDNSTXTECS(
                    myaddrOutput: myaddr,
                    akahelpOutput: #""ns" "198.51.100.54""#
                )
                #expect(parsed.hasInvalidTXT)
                #expect(parsed.allResolverIPs == ["198.51.100.53", "198.51.100.54"])
                #expect(parsed.leakedECSIPs == ["203.0.113.0"])
            }
        }
    }

    @Test("Conflicting country aliases cannot supply a fallback region or erase separate risk evidence")
    func conflictingRegionAliases() throws {
        for (snake, camel) in [("US", "CN"), ("CN", "US")] {
            let conflict = Data(#"{"country_code":"\#(snake)","countryCode":"\#(camel)","country":"China","is_tor":true}"#.utf8)
            #expect(ProbeParsers.parseIPWhoIs(conflict) == nil)
            #expect(ProbeParsers.parseIPSB(conflict) == nil)
            let risk = try #require(ProbeParsers.parseNetCoffeeRisk(conflict))
            #expect(risk.countryCode == nil)
            #expect(risk.country == nil)
            #expect(risk.isTor == true)
        }
        let consistent = Data(#"{"country_code":"us","countryCode":"US","country":"United States","is_tor":false,"trust_score":95}"#.utf8)
        #expect(ProbeParsers.parseIPWhoIs(consistent)?.countryCode == "US")
        #expect(ProbeParsers.parseIPSB(consistent)?.countryCode == "US")
        let validRisk = try #require(ProbeParsers.parseNetCoffeeRisk(consistent))
        #expect(validRisk.countryCode == "US")
        #expect(validRisk.country == "United States")
        #expect(validRisk.isTor == false)
    }

    @Test("ECS source and optional scope lengths are checked against the address family")
    func ecsPrefixValidation() {
        let v4 = "223.5.5.0"
        let v6 = "2001:db8:1::"
        for value in [v4, "\(v4)/", "\(v4)//24", "\(v4)/bad", "\(v4)/-1", "\(v4)/+1", "\(v4)/33",
                      "\(v4)/24/", "\(v4)/24/33", "\(v4)/24/bad", "\(v4)/24/24/0", "\(v4)/24 extra",
                      "\(v6)/129", "\(v6)/64/129", "\(v6)%en0/64", "\(v6)\0junk/64", "::/bad", "0.0.0.0/33"] {
            for parsed in [
                ProbeParsers.parseDNSTXTECS(myaddrOutput: "\"edns0-client-subnet \(value)\"", akahelpOutput: ""),
                ProbeParsers.parseDNSTXTECS(myaddrOutput: "", akahelpOutput: "\"ecs\" \"\(value)\"")
            ] {
                #expect(parsed.hasInvalidTXT, "\(value)")
                #expect(parsed.leakedECSIPs.isEmpty, "\(value)")
            }
        }
        for value in ["\(v4)/0", "\(v4)/0/0", "0.0.0.0/24/24", "::/0", "0:0:0:0:0:0:0:0/48", "\(v6)/0"] {
            let parsed = ProbeParsers.parseDNSTXTECS(myaddrOutput: "", akahelpOutput: "\"ecs\" \"\(value)\"")
            #expect(!parsed.hasInvalidTXT)
            #expect(parsed.leakedECSIPs.isEmpty)
        }
        for (ip, suffix) in [(v4, "/24/0"), (v4, "/32/32"), (v6, "/64"), (v6, "/128/128")] {
            let parsed = ProbeParsers.parseDNSTXTECS(myaddrOutput: "", akahelpOutput: "\"ecs\" \"\(ip)\(suffix)\"")
            #expect(parsed.leakedECSIPs == [ip])
        }
        for line in ["\"ecs\"", "\"ecs\" \"\(v4)/24", "\"ecs\" \"\(v4)/24\" \"extra\""] {
            let parsed = ProbeParsers.parseDNSTXTECS(myaddrOutput: "", akahelpOutput: line)
            #expect(parsed.hasInvalidTXT)
            #expect(parsed.leakedECSIPs.isEmpty)
        }
    }

    // MARK: - 7. Local Proxy Process Conflict Filter (Zero False Alarms)

    @Test("ProcessConflictDetector ignores idle clash-verge-service and unrelated apps with similar substrings, but catches active proxies")
    func localProxyProcessFilter() {
        let cleanMacPS = """
        10050 /Applications/ShadowNotes.app/Contents/MacOS/ShadowNotes
        10100 /Applications/ExampleHelper.app/Contents/MacOS/example-helper
        10200 /Users/example/Library/Application Support/Claude/claude-code/claude.app/Contents/MacOS/claude
        10300 /Library/PrivilegedHelperTools/io.github.clash-verge-rev.clash-verge-rev.service.bundle/Contents/MacOS/clash-verge-service
        90001 /Applications/shadowStable.app/Contents/MacOS/shadowStable
        """

        let cleanReport = ProcessConflictDetector.detect(psOutput: cleanMacPS, activeTUNs: [])
        #expect(!cleanReport.hasConflict)
        #expect(cleanReport.conflictingProcesses.isEmpty)
        #expect(cleanReport.activeTUNs.isEmpty)

        // Now simulate accidentally running Clash Verge + FlClash + active utun
        let dirtyMacPS = cleanMacPS + "\n" + """
        80111 /Applications/Clash Verge.app/Contents/MacOS/clash-verge
        80112 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo
        80200 /Applications/FlClash.app/Contents/MacOS/FlClash
        80201 /usr/local/bin/sing-box
        """
        let activeTUN = [ActiveTUNInterface(name: "utun8", ipv4: "198.18.0.1")]
        let dirtyReport = ProcessConflictDetector.detect(psOutput: dirtyMacPS, activeTUNs: activeTUN)
        #expect(dirtyReport.hasConflict)
        #expect(dirtyReport.conflictingProcesses.contains("clash-verge"))
        #expect(dirtyReport.conflictingProcesses.contains("verge-mihomo"))
        #expect(dirtyReport.conflictingProcesses.contains("FlClash"))
        #expect(dirtyReport.conflictingProcesses.contains("sing-box"))
        #expect(!dirtyReport.conflictingProcesses.contains("clash-verge-service"))
        #expect(!dirtyReport.conflictingProcesses.contains("ShadowNotes"))
        #expect(dirtyReport.activeTUNs == activeTUN)

        // Idle Tailscale / WireGuard daemon with NO active IPv4 TUN must NOT false-warn
        let idleTailscalePS = cleanMacPS + "\n80300 /usr/local/bin/tailscaled\n80301 /opt/homebrew/bin/wireguard-go\n"
        let idleTailscaleReport = ProcessConflictDetector.detect(psOutput: idleTailscalePS, activeTUNs: [])
        #expect(!idleTailscaleReport.hasConflict)
        #expect(idleTailscaleReport.conflictingProcesses.isEmpty)

        // Active Tailscale WITH an active IPv4 TUN MUST be flagged
        let activeTailscaleReport = ProcessConflictDetector.detect(
            psOutput: idleTailscalePS,
            activeTUNs: [ActiveTUNInterface(name: "utun9", ipv4: "100.64.0.2")]
        )
        #expect(activeTailscaleReport.hasConflict)
        #expect(activeTailscaleReport.conflictingProcesses.contains("tailscaled"))
        #expect(activeTailscaleReport.conflictingProcesses.contains("wireguard-go"))
    }

    // MARK: - 8. Overall Verdict Evaluator Invariants

    @Test("VerdictEvaluator scores clean Mac with .info hints as .ready, .warn as .caution, and .fail as .blocked")
    func verdictEvaluatorRules() {
        let cleanSnapshot = IPSnapshot(
            ipv4: "192.0.2.69",
            asn: "AS64501",
            org: "Example Telecom, Inc.",
            country: "United States",
            region: "California",
            city: "San Jose",
            timezone: "America/Los_Angeles",
            cloudflareColo: "SJC",
            ipType: "ISP / 住宅属性",
            riskScore: 100,
            riskLabel: "极度纯净 (100/100)"
        )

        // Clean Mac: pass + 3 info (CN direct ref, official status minor, different local timezone) -> MUST be .ready!
        let cleanChecks: [CheckItemResult] = [
            CheckItemResult(id: "ip.claude_exit", category: .ipIdentity, title: "Claude 出口 IP", status: .pass, value: "192.0.2.69"),
            CheckItemResult(id: "ip.cn_direct_ref", category: .ipIdentity, title: "国内站点分流参考", status: .info, value: "192.0.2.69"),
            CheckItemResult(id: "claude.official_status", category: .claudeReachability, title: "Claude 服务状态", status: .info, value: "minor"),
            CheckItemResult(id: "local.timezone_locale", category: .localEnv, title: "本机时区与语言参考", status: .info, value: "Asia/Tokyo (UTC+9)")
        ]

        let readyResult = VerdictEvaluator.evaluate(
            checks: cleanChecks,
            snapshot: cleanSnapshot,
            matchesBaseline: true,
            ipChangedFromPrevious: false
        )
        #expect(readyResult.verdict == .ready)
        #expect(readyResult.summary.contains("192.0.2.69"))
        #expect(readyResult.summary.contains(expectedTranslation(
            "通过 1 项 · 参考 3 项", "通過 1 項 · 參考 3 項", "Пройдено 1 · Справочно 3", "1 passed · 3 informational"
        )))

        // Caution on warn (e.g., local proxy active)
        let warnChecks = cleanChecks + [
            CheckItemResult(id: "local.proxy_processes", category: .localEnv, title: "本地代理软件冲突检查", status: .warn, value: "clash-verge")
        ]
        let cautionResult = VerdictEvaluator.evaluate(
            checks: warnChecks,
            snapshot: cleanSnapshot,
            matchesBaseline: true,
            ipChangedFromPrevious: false
        )
        #expect(cautionResult.verdict == .caution)

        // Caution even if checks only have pass/info when baseline mismatches
        let baselineMismatchResult = VerdictEvaluator.evaluate(
            checks: cleanChecks,
            snapshot: cleanSnapshot,
            matchesBaseline: false,
            ipChangedFromPrevious: false
        )
        #expect(baselineMismatchResult.verdict == .caution)

        // Blocked on any fail (e.g., restricted region or CN DNS leak)
        let failChecks = warnChecks + [
            CheckItemResult(id: "dns.txt_ecs_leak", category: .dnsAndLeak, title: "非 A 记录 DNS 与 ECS 泄露", status: .fail, value: "CN DNS 泄漏")
        ]
        let blockedResult = VerdictEvaluator.evaluate(
            checks: failChecks,
            snapshot: cleanSnapshot,
            matchesBaseline: true,
            ipChangedFromPrevious: false
        )
        #expect(blockedResult.verdict == .blocked)
    }

    // MARK: - 8b. Multi-Service Geo-Block & Process Socket Audit Classifiers

    @Test("Google geo-block detector and ProcessSocketAuditor classify Fake-IP, dual-stack, local proxy, and public IPv6 cleanly")
    func googleGeoBlockAndSocketAuditor() {
        #expect(!ProbeParsers.isGoogleGeoBlocked(statusCode: 200, locationHeader: nil))
        #expect(!ProbeParsers.isGoogleGeoBlocked(statusCode: 302, locationHeader: "https://aistudio.google.com/welcome"))
        #expect(!ProbeParsers.isGoogleGeoBlocked(statusCode: 404, locationHeader: nil))
        #expect(ProbeParsers.isGoogleGeoBlocked(statusCode: 451, locationHeader: nil))
        #expect(ProbeParsers.isGoogleGeoBlocked(statusCode: 302, locationHeader: "https://aistudio.google.com/available-regions"))
        #expect(ProbeParsers.isGoogleGeoBlocked(statusCode: 302, locationHeader: "https://gemini.google.com/unsupported"))
        #expect(ProbeParsers.isGoogleGeoBlocked(statusCode: 307, locationHeader: "/region-not-supported/"))
        #expect(ProbeParsers.isGoogleGeoBlocked(statusCode: 303, locationHeader: "https://ai.google.dev/gemini-api/docs/available-regions?hl=en"))
        #expect(!ProbeParsers.isGoogleGeoBlocked(statusCode: 200, locationHeader: "/available-regions"))
        for destination in [
            "https://gemini.google.com/unsupported-browser", "/unsupported-device",
            "/service-not-available", "/login?next=/unsupported", "/welcome#available-regions",
            "/docs/available-regions/help", "https://gemini.google.com.invalid/region-not-supported"
        ] {
            #expect(!ProbeParsers.isGoogleGeoBlocked(statusCode: 302, locationHeader: destination), "\(destination)")
        }

        // Clean transparent soft-router traffic: Fake-IP, dual-stack IPv4-mapped Fake-IP, normal loopback IPC, LAN, and public IPv4 via gateway
        let cleanConnections: [ProcessSocketConnection] = [
            ProcessSocketConnection(appName: "Claude", pid: 1001, protocolName: "TCP", remoteIP: "198.18.0.81", remotePort: 443, isIPv6: false),
            ProcessSocketConnection(appName: "Claude", pid: 1001, protocolName: "TCP", remoteIP: "::ffff:198.18.0.82", remotePort: 443, isIPv6: true),
            ProcessSocketConnection(appName: "Claude", pid: 1001, protocolName: "TCP", remoteIP: "127.0.0.1", remotePort: 54321, isIPv6: false),
            ProcessSocketConnection(appName: "ChatGPT", pid: 2001, protocolName: "TCP", remoteIP: "192.168.1.1", remotePort: 53, isIPv6: false),
            ProcessSocketConnection(appName: "ChatGPT", pid: 2001, protocolName: "UDP", remoteIP: "203.0.113.206", remotePort: 443, isIPv6: false)
        ]
        let cleanAudit = ProcessSocketAuditor.evaluate(
            inspectedApps: ["Claude", "ChatGPT"],
            inspectedProcessCount: 2,
            connections: cleanConnections
        )
        #expect(!cleanAudit.hasSecurityWarning)
        #expect(cleanAudit.fakeIPCount == 2) // includes unwrapped ::ffff:198.18.0.82!
        #expect(cleanAudit.lanOrLoopbackNormalCount == 2)
        #expect(cleanAudit.directPublicIPv4Connections.count == 1)
        #expect(cleanAudit.localProxyConnections.isEmpty)
        #expect(cleanAudit.publicIPv6Connections.isEmpty)

        // Risky sockets: hidden local proxy port (7890) + dual-stack local proxy (1080) + live public unicast IPv6
        let dirtyConnections = cleanConnections + [
            ProcessSocketConnection(appName: "Claude", pid: 1001, protocolName: "TCP", remoteIP: "127.0.0.1", remotePort: 7890, isIPv6: false),
            ProcessSocketConnection(appName: "ChatGPT", pid: 2001, protocolName: "TCP", remoteIP: "::ffff:127.0.0.1", remotePort: 1080, isIPv6: true),
            ProcessSocketConnection(appName: "Claude", pid: 1001, protocolName: "TCP", remoteIP: "2606:4700:4700::1111", remotePort: 443, isIPv6: true)
        ]
        let dirtyAudit = ProcessSocketAuditor.evaluate(
            inspectedApps: ["Claude", "ChatGPT"],
            inspectedProcessCount: 2,
            connections: dirtyConnections
        )
        #expect(dirtyAudit.hasSecurityWarning)
        #expect(dirtyAudit.localProxyConnections.count == 2)
        #expect(dirtyAudit.publicIPv6Connections.count == 1)
    }

    // MARK: - 8c. Multi-Database Risk Consensus, Cache & Layered Stripe Dependencies

    @Test("Broadcast residential mislabel is overridden to .pass by multi-DB consensus & trust score median guard works")
    func multiDBConsensusBroadcastResidential() async throws {
        let netCoffeeJSON = Data(#"""
        {
          "ip": "198.51.100.1",
          "cidr": "198.51.100.0/24",
          "is_datacenter": true,
          "isResidential": false,
          "isBroadcast": null,
          "is_vpn": false,
          "is_proxy": false,
          "is_tor": false,
          "is_crawler": false,
          "is_abuser": false,
          "is_mobile": false,
          "company_type": "hosting",
          "company_name": "netname",
          "abuser_score": "0 (Very Low)",
          "datacenter_name": "",
          "asn": 64502,
          "asOrganization": "Example Fiber Networks",
          "country": "United States",
          "countryCode": "US",
          "region": "Oregon",
          "city": "Example City",
          "timezone": "America/Los_Angeles",
          "rdns": "",
          "asn_kind": "residential",
          "rpki_status": "valid",
          "trust_score": 83
        }
        """#.utf8)

        let proxyCheckJSON = Data(#"""
        {
          "status": "ok",
          "198.51.100.181": {
            "asn": "AS64502",
            "range": "198.51.100.0/24",
            "provider": "Example Fiber Networks",
            "organisation": "Example Residential Fiber",
            "country": "United States",
            "isocode": "US",
            "proxy": "no",
            "type": "Residential",
            "risk": 0,
            "devices": { "address": 0, "subnet": 1 }
          }
        }
        """#.utf8)

        let ipPureJSON = Data(#"""
        {
          "ip": "198.51.100.181",
          "isResidential": true,
          "isBroadcast": true,
          "fraudScore": 6
        }
        """#.utf8)

        let primary = try #require(ProbeParsers.parseNetCoffeeRisk(netCoffeeJSON))
        #expect(primary.asnKind == "residential")
        #expect(primary.rpkiStatus == "valid")
        #expect(primary.isDatacenter == true)
        #expect(primary.isResidential == false)
        #expect(RiskConsensusEvaluator.needsCrossVerification(primary) == true)

        let proxyCheck = try #require(ProbeParsers.parseProxyCheck(proxyCheckJSON, requestedIP: "198.51.100.181"))
        #expect(proxyCheck.isResidential == true)
        #expect(proxyCheck.isDatacenter == false)
        #expect(proxyCheck.isProxy == false)
        #expect(proxyCheck.proxyCheckSubnetDevices == 1)

        let ipPure = try #require(ProbeParsers.parseIPPure(ipPureJSON, expectedIP: "198.51.100.181"))
        #expect(ipPure.isResidential == true)
        #expect(ipPure.isBroadcast == true)
        #expect(ipPure.fraudScore == 6.0)
        #expect(ProbeParsers.parseBlackboxLookup("N\n") == false)
        #expect(ProbeParsers.parseBlackboxLookup("Y") == true)

        let consensus = RiskConsensusResult(
            primary: primary,
            proxyCheck: proxyCheck,
            ipPure: ipPure,
            blackboxIsProxy: false
        )

        let ipTypeResult = RiskConsensusEvaluator.evaluateIPType(consensus: consensus, ptrHostname: nil)
        #expect(ipTypeResult.status == .pass)
        #expect(ipTypeResult.value == expectedTranslation("住宅属性 · 广播段（多库复核）", "住宅屬性 · 廣播段（多庫複核）", "Домашняя сеть · Анонсируемый блок (сверено)", "Residential · Broadcast range (cross-checked)"))
        #expect(ipTypeResult.detail.contains("proxycheck=Residential(risk 0)"))
        #expect(ipTypeResult.detail.contains(expectedTranslation("ippure=住宅/广播(fraud 6)", "ippure=住宅/廣播(fraud 6)", "ippure=Домашняя сеть/анонсируемый блок(fraud 6)", "ippure=Residential/broadcast(fraud 6)")))
        #expect(ipTypeResult.detail.contains("ip.net.coffee asn_kind=residential"))

        let trustEval = RiskConsensusEvaluator.evaluateTrustScore(
            consensus: consensus,
            isRestricted: false,
            countryCode: "US",
            latencyMs: 900
        )
        #expect(trustEval.effectiveScore == 83.0)
        #expect(trustEval.check.status == .pass)
        #expect(trustEval.check.detail.contains("ip.net.coffee 83"))
        #expect(trustEval.check.detail.contains("proxycheck 100(risk 0)"))
        #expect(trustEval.check.detail.contains("ippure 94(fraud 6)"))

        // Median score protection: primary mislabeled in 50..<70 while proxyCheck (risk<=15, proxy=no) & ipPure (fraud<=25) clean
        let primaryMidLow = IPRiskInfo(
            trustScore: 62,
            isDatacenter: true,
            isResidential: false,
            isVPN: false,
            isProxy: false,
            isTor: false,
            isAbuser: false,
            companyType: "hosting",
            asnKind: "residential",
            source: "ip.net.coffee/api/iprisk"
        )
        let midConsensus = RiskConsensusResult(primary: primaryMidLow, proxyCheck: proxyCheck, ipPure: ipPure)
        let medianTrust = RiskConsensusEvaluator.evaluateTrustScore(
            consensus: midConsensus,
            isRestricted: false,
            countryCode: "US",
            latencyMs: 500
        )
        // Median of [62, 94, 100] == 94 -> .pass
        #expect(medianTrust.effectiveScore == 94.0)
        #expect(medianTrust.check.status == .pass)

        // Verify SecondaryRiskCache 30-min TTL hit and expiry
        let cache = SecondaryRiskCache(ttlSeconds: 1800)
        let t0 = Date(timeIntervalSince1970: 1_765_000_000)
        await cache.storeProxyCheck(proxyCheck, for: "198.51.100.181", now: t0)
        await cache.storeIPPure(ipPure, for: "198.51.100.181", now: t0)
        #expect(await cache.proxyCheck(for: "198.51.100.181", now: t0.addingTimeInterval(600)) == proxyCheck)
        #expect(await cache.ipPure(for: "198.51.100.181", now: t0.addingTimeInterval(600)) == ipPure)
        #expect(await cache.proxyCheck(for: "198.51.100.181", now: t0.addingTimeInterval(1801)) == nil)
        #expect(await cache.ipPure(for: "198.51.100.181", now: t0.addingTimeInterval(1801)) == nil)
    }

    @Test("Business line with isResidential=true or proxycheck=Business never false-warns as datacenter")
    func businessLineNoFalseDatacenterWarn() throws {
        let proxyCheckBusinessJSON = Data(#"""
        {
          "status": "ok",
          "203.0.113.169": {
            "asn": "AS12345",
            "country": "United States",
            "isocode": "US",
            "proxy": "no",
            "type": "Business",
            "risk": 0
          }
        }
        """#.utf8)

        let pcBusiness = try #require(ProbeParsers.parseProxyCheck(proxyCheckBusinessJSON, requestedIP: "203.0.113.169"))
        #expect(pcBusiness.companyType == "business")
        #expect(pcBusiness.isDatacenter == false)
        #expect(pcBusiness.isResidential == false)
        #expect(pcBusiness.isProxy == false)

        // Scenario A: primary reports business + isResidential=true (with or without proxycheck=Business) -> .pass
        let primaryBusinessRes = IPRiskInfo(
            trustScore: 92,
            isDatacenter: false,
            isResidential: true,
            isVPN: false,
            isProxy: false,
            isTor: false,
            isAbuser: false,
            companyType: "business",
            source: "ip.net.coffee/api/iprisk"
        )
        let resA = RiskConsensusEvaluator.evaluateIPType(
            consensus: RiskConsensusResult(primary: primaryBusinessRes, proxyCheck: pcBusiness),
            ptrHostname: nil
        )
        #expect(resA.status == .pass)

        // Scenario B: primary failed and fell back to proxycheck=Business -> .info ("商业专线 (Business)"), never .warn
        let resB = RiskConsensusEvaluator.evaluateIPType(
            consensus: RiskConsensusResult(primary: nil, proxyCheck: pcBusiness),
            ptrHostname: nil
        )
        #expect(resB.status == .info)
        #expect(resB.value == expectedTranslation("商业专线 (Business)", "商業專線 (Business)", "Корпоративная линия (Business)", "Business line"))
    }

    @Test("Clean ISP regression: clean AS64501 is NEVER downgraded or warned by ippure(fraud=48, isResidential=false)")
    func cleanAS64501RegressionIPPureCannotVeto() throws {
        let primaryClean = IPRiskInfo(
            cidr: "192.0.2.0/24",
            trustScore: 100,
            isDatacenter: false,
            isResidential: true,
            isVPN: false,
            isProxy: false,
            isTor: false,
            isCrawler: false,
            isAbuser: false,
            companyType: "isp",
            companyName: "Example Telecom, Inc.",
            asnKind: "backbone",
            rpkiStatus: "invalid",
            asn: "AS64501",
            asOrganization: "Example Telecom, Inc.",
            countryCode: "US",
            source: "ip.net.coffee/api/iprisk"
        )

        // Clean primary does not even trigger cross-verification in Stage 2
        #expect(RiskConsensusEvaluator.needsCrossVerification(primaryClean) == false)

        // IPPure mismatched IP must be rejected cleanly by parser
        let wrongIPPureJSON = Data(#"{"ip": "198.51.100.181", "isResidential": true, "isBroadcast": true, "fraudScore": 6}"#.utf8)
        #expect(ProbeParsers.parseIPPure(wrongIPPureJSON, expectedIP: "192.0.2.69") == nil)

        // Even if ippure returns fraudScore=48 & isResidential=false for 192.0.2.69, it MUST NOT downgrade or warn!
        let harshIPPure = IPPureInfo(
            ip: "192.0.2.69",
            isResidential: false,
            isBroadcast: false,
            fraudScore: 48
        )
        let consensus = RiskConsensusResult(primary: primaryClean, proxyCheck: nil, ipPure: harshIPPure)

        let ipType = RiskConsensusEvaluator.evaluateIPType(consensus: consensus, ptrHostname: nil)
        #expect(ipType.status == .pass)
        #expect(ipType.value == expectedTranslation("ISP / 住宅属性", "ISP / 住宅屬性", "Провайдер / домашняя сеть", "ISP / residential"))

        let trust = RiskConsensusEvaluator.evaluateTrustScore(
            consensus: consensus,
            isRestricted: false,
            countryCode: "US",
            latencyMs: 700
        )
        #expect(trust.effectiveScore == 100.0)
        #expect(trust.check.status == .pass)
    }

    @Test("Genuine VPS / cloud datacenters ALWAYS trigger .warn via datacenter_name, proxycheck=Hosting, asn_kind=hosting, or cloud PTR")
    func realDatacenterAndVPSAlwaysWarn() throws {
        let cleanProxyCheckRes = IPRiskInfo(
            trustScore: 100,
            isDatacenter: false,
            isResidential: true,
            isProxy: false,
            companyType: "residential",
            source: "proxycheck.io"
        )
        let cleanIPPureRes = IPPureInfo(ip: "203.0.113.10", isResidential: true, isBroadcast: false, fraudScore: 5)

        // 1. Non-empty datacenter_name -> hard signal -> .warn even if external sources look residential
        let namedDC = IPRiskInfo(
            trustScore: 75,
            isDatacenter: true,
            isResidential: false,
            isVPN: false,
            isProxy: false,
            companyType: "hosting",
            datacenterName: "DigitalOcean, LLC",
            asnKind: "hosting",
            source: "ip.net.coffee/api/iprisk"
        )
        let resNamed = RiskConsensusEvaluator.evaluateIPType(
            consensus: RiskConsensusResult(primary: namedDC, proxyCheck: cleanProxyCheckRes, ipPure: cleanIPPureRes),
            ptrHostname: nil
        )
        #expect(resNamed.status == .warn)
        #expect(resNamed.value == expectedTranslation("机房 / 数据中心 IP", "機房 / 資料中心 IP", "Хостинг / ЦОД", "Hosting / data center IP"))

        // 2. proxycheck returns Hosting -> .warn
        let pcHostingJSON = Data(#"""
        {
          "status": "ok",
          "203.0.113.20": {
            "asn": "AS14061",
            "proxy": "no",
            "type": "Hosting",
            "risk": 20
          }
        }
        """#.utf8)
        let pcHosting = try #require(ProbeParsers.parseProxyCheck(pcHostingJSON, requestedIP: "203.0.113.20"))
        #expect(pcHosting.isDatacenter == true)
        let resPCHosting = RiskConsensusEvaluator.evaluateIPType(
            consensus: RiskConsensusResult(
                primary: IPRiskInfo(
                    trustScore: 78,
                    isDatacenter: true,
                    isResidential: false,
                    companyType: "hosting",
                    asnKind: "residential",
                    source: "ip.net.coffee/api/iprisk"
                ),
                proxyCheck: pcHosting,
                ipPure: cleanIPPureRes
            ),
            ptrHostname: nil
        )
        #expect(resPCHosting.status == .warn)

        // 3. PTR contains amazonaws -> hard signal -> .warn even when primary lacks hosting flag
        let resPTR = RiskConsensusEvaluator.evaluateIPType(
            consensus: RiskConsensusResult(
                primary: IPRiskInfo(
                    trustScore: 90,
                    isDatacenter: false,
                    isResidential: true,
                    companyType: "isp",
                    source: "ip.net.coffee/api/iprisk"
                ),
                proxyCheck: cleanProxyCheckRes,
                ipPure: cleanIPPureRes
            ),
            ptrHostname: "ec2-54-200-1-2.us-west-2.compute.amazonaws.com"
        )
        #expect(resPTR.status == .warn)

        // 4. Single-source hosting without external residential consensus -> .warn
        let resUnconfirmed = RiskConsensusEvaluator.evaluateIPType(
            consensus: RiskConsensusResult(
                primary: IPRiskInfo(
                    trustScore: 72,
                    isDatacenter: true,
                    isResidential: false,
                    companyType: "hosting",
                    source: "ip.net.coffee/api/iprisk"
                ),
                proxyCheck: nil,
                ipPure: nil
            ),
            ptrHostname: nil
        )
        #expect(resUnconfirmed.status == .warn)
    }

    @Test("claude.dependencies separates Core (6/6) vs Stripe payment domains and honors ignoreStripeDependencyWarning safely")
    func stripeDependencyLayeringAndDailyChatToggle() {
        func makeOutcomes(failedHosts: Set<String>) -> [StabilityProbeService.DependencyProbeOutcome] {
            ProbeConstants.claudeDependencyTargets.enumerated().map { idx, target in
                let failed = failedHosts.contains(target.host)
                return StabilityProbeService.DependencyProbeOutcome(
                    index: idx,
                    target: target,
                    isHealthy: !failed,
                    statusCode: failed ? nil : 200,
                    latencyMs: failed ? 6000 : 420,
                    errorDescription: failed ? "TLS 握手中断/EOF (-1200)" : nil
                )
            }
        }

        // 1. All 8/8 healthy -> .pass with layered detail
        let allPass = DependencyCheckEvaluator.evaluate(
            results: makeOutcomes(failedHosts: []),
            ignoreStripeDependencyWarning: false
        )
        #expect(allPass.status == .pass)
        #expect(allPass.value == expectedTranslation("核心 6/6 · Stripe 2/2", "核心 6/6 · Stripe 2/2", "Основные узлы 6/6 · Stripe 2/2", "Core 6/6 · Stripe 2/2"))
        #expect(allPass.detail.contains(expectedTranslation("核心认证/遥测 (6/6)", "核心認證/遙測 (6/6)", "Авторизация и телеметрия (6/6)", "Authentication and telemetry (6/6)")))
        #expect(allPass.detail.contains(expectedTranslation("支付域 Stripe (2/2)", "支付域 Stripe (2/2)", "Платежи Stripe (2/2)", "Stripe payments (2/2)")))

        // 2. Stripe-only blocked + default toggle OFF -> .warn (never hides real blocking)
        let stripeOnlyOutcomes = makeOutcomes(failedHosts: ["js.stripe.com", "api.stripe.com"])
        let stripeWarnDefault = DependencyCheckEvaluator.evaluate(
            results: stripeOnlyOutcomes,
            ignoreStripeDependencyWarning: false
        )
        #expect(stripeWarnDefault.status == .warn)
        #expect(stripeWarnDefault.detail.contains(expectedTranslation("核心认证/遥测 (6/6)", "核心認證/遙測 (6/6)", "Авторизация и телеметрия (6/6)", "Authentication and telemetry (6/6)")))
        #expect(stripeWarnDefault.detail.contains(expectedTranslation("支付域 Stripe (0/2)", "支付域 Stripe (0/2)", "Платежи Stripe (0/2)", "Stripe payments (0/2)")))

        // 3. Stripe-only blocked + toggle ON -> .info with exact expected value (keeps OverallVerdict .ready)
        let stripeIgnored = DependencyCheckEvaluator.evaluate(
            results: stripeOnlyOutcomes,
            ignoreStripeDependencyWarning: true
        )
        #expect(stripeIgnored.status == .info)
        #expect(stripeIgnored.value == Self.ignoredStripe)
        #expect(stripeIgnored.detail.contains("js.stripe.com"))
        #expect(stripeIgnored.detail.contains("api.stripe.com"))

        let verdictWithIgnoredStripe = VerdictEvaluator.evaluate(
            checks: [stripeIgnored],
            snapshot: IPSnapshot(ipv4: "198.51.100.181", country: "United States", cloudflareColo: "SEA"),
            matchesBaseline: true,
            ipChangedFromPrevious: false
        )
        #expect(verdictWithIgnoredStripe.verdict == .ready)

        // 4. Core domain failure + toggle ON -> MUST stay .warn (never masked by Stripe toggle!)
        let coreAndStripeFailed = makeOutcomes(failedHosts: ["statsigapi.net", "js.stripe.com", "api.stripe.com"])
        let coreFailResult = DependencyCheckEvaluator.evaluate(
            results: coreAndStripeFailed,
            ignoreStripeDependencyWarning: true
        )
        #expect(coreFailResult.status == .warn)
        #expect(coreFailResult.detail.contains(expectedTranslation("核心认证/遥测 (5/6)", "核心認證/遙測 (5/6)", "Авторизация и телеметрия (5/6)", "Authentication and telemetry (5/6)")))

        // 5. All 8/8 failed + toggle ON -> .fail
        let allHosts = Set(ProbeConstants.claudeDependencyTargets.map(\.host))
        let allFailResult = DependencyCheckEvaluator.evaluate(
            results: makeOutcomes(failedHosts: allHosts),
            ignoreStripeDependencyWarning: true
        )
        #expect(allFailResult.status == .fail)

        // Payment failures alone depend on the user's mode. An independent warning stays visible.
        for daily in [false, true] {
            func evaluate(_ failed: Set<String>) -> CheckItemResult {
                DependencyCheckEvaluator.evaluate(results: makeOutcomes(failedHosts: failed),
                                                  ignoreStripeDependencyWarning: daily)
            }
            func verdict(_ checks: [CheckItemResult]) -> OverallVerdict {
                VerdictEvaluator.evaluate(checks: checks, snapshot: IPSnapshot(ipv4: "192.0.2.10"),
                                          matchesBaseline: true, ipChangedFromPrevious: false).verdict
            }
            let one = evaluate(["js.stripe.com"])
            let both = evaluate(["js.stripe.com", "api.stripe.com"])
            #expect(one.value.contains("Stripe 1/2") && one.detail.contains("js.stripe.com"))
            #expect(both.value.contains("Stripe 0/2") && both.detail.contains("api.stripe.com"))
            for check in [one, both] {
                #expect(check.status == (daily ? .info : .warn))
                #expect(verdict([check]) == (daily ? .ready : .caution))
            }
            let missingUDP = StabilityProbeService().buildUDPSTUNCheck(
                stunResult: .failed([.timeout]), claudeIP: "192.0.2.10", geoMap: [:])
            #expect(verdict([both, missingUDP]) == .caution)
            let core = evaluate(["statsigapi.net"])
            let mixed = evaluate(["statsigapi.net", "js.stripe.com"])
            #expect(core.value.contains("5/6") && core.value.contains("Stripe 2/2"))
            #expect(mixed.value.contains("5/6") && mixed.value.contains("Stripe 1/2"))
            for check in [core, mixed] {
                #expect(check.status == .warn && verdict([check]) == .caution)
            }
            let outage = evaluate(allHosts)
            #expect(outage.status == .fail && verdict([outage]) == .blocked)
        }
    }

    // MARK: - 8b. SecondaryRiskCache Rate-Limit Cooldown & Offline Full-Check Orchestration

    @Test("SecondaryRiskCache honors 429/denied rate-limit cooldown and clears it on expiry or valid store")
    func secondaryRiskCacheRateLimitCooldown() async {
        let cache = SecondaryRiskCache(ttlSeconds: 1800)
        let t0 = Date(timeIntervalSince1970: 2_000_000)

        #expect(await cache.isProxyCheckRateLimited(now: t0) == false)
        await cache.recordProxyCheckRateLimited(cooldownSeconds: 1800, now: t0)
        #expect(await cache.isProxyCheckRateLimited(now: t0.addingTimeInterval(600)) == true)
        #expect(await cache.isProxyCheckRateLimited(now: t0.addingTimeInterval(1801)) == false)

        let deniedJSON = Data(#"{"status":"denied","message":"Daily limit reached"}"#.utf8)
        #expect(ProbeParsers.isProxyCheckRateLimited(deniedJSON) == true)
        let okJSON = Data(#"{"status":"ok"}"#.utf8)
        #expect(ProbeParsers.isProxyCheckRateLimited(okJSON) == false)
    }

    static func offlineInputs(
        ip: String, complete: Bool, myaddr: String = #""198.51.100.53""#, akahelp: String = #""ns" "198.51.100.53""#
    ) -> StabilityProbeService.ProbeInputs {
        .init(
            dig: { args, _ in
                let text: String
                switch args.suffix(2).first {
                case "TXT": text = args.last == "whoami.ds.akahelp.net" ? akahelp : myaddr
                case "A": text = "198.18.0.42"
                default: text = ""
                }
                return SubprocessOutput(stdout: text, stderr: "", exitCode: complete ? 0 : 1, timedOut: false, durationMs: 1)
            },
            stun: {
                STUNQueryResult(mappedIP: complete ? ip : nil, mappedPort: nil, serverUsed: nil, latencyMs: 2, failures: [])
            },
            environment: {
                LocalEnvironmentSnapshot(
                    systemProxy: .collect(settings: [:], environment: [:]),
                    primaryInterface: "en0", primaryService: nil, defaultRouter: "192.168.45.1",
                    dnsServers: ["192.168.45.1"], dnsDomainName: nil, ipv6ConfigMethod: "LinkLocal",
                    hasGlobalIPv6State: false, publicIPv6Addresses: [],
                    proxyConflicts: ProxyConflictReport(conflictingProcesses: [], activeTUNs: []),
                    localTimeZoneIdentifier: "UTC", localTimeZoneOffsetSeconds: 0, preferredLanguages: []
                )
            },
            socketAudit: { _ in
                var report = ProcessSocketAuditor.evaluate(inspectedApps: ["Fixture"], inspectedProcessCount: 1, connections: [])
                if !complete { report.incompleteProcessCount = 1 }
                return report
            }
        )
    }

    private static func offlineService(
        ip: String, complete: Bool, transport: MockProbeURLProtocol.Type,
        cache: SecondaryRiskCache = SecondaryRiskCache(), inputs: StabilityProbeService.ProbeInputs? = nil
    ) -> StabilityProbeService {
        StabilityProbeService(
            secondaryRiskCache: cache,
            sessionConfigurationProvider: {
                let cfg = URLSessionConfiguration.ephemeral
                cfg.protocolClasses = [transport]
                return cfg
            },
            secondProbeDelaySeconds: 0,
            dnsLeakPollDelaySeconds: 0,
            inputs: inputs ?? offlineInputs(ip: ip, complete: complete)
        )
    }

    @Test("Targeted retries use only failed built-in core hosts and the missing flag source")
    func targetedRetryRequests() async throws {
        typealias Transport = MockWarningURLProtocol
        defer { Transport.reset() }
        let ip = "192.0.2.10"
        let service = Self.offlineService(ip: ip, complete: false, transport: Transport.self)
        let failed = ["api.intercom.io", "api.segment.io"]
        let outcomes = ProbeConstants.claudeDependencyTargets.enumerated().map { i, target in
            StabilityProbeService.DependencyProbeOutcome(index: i, target: target,
                isHealthy: !target.isPayment && !failed.contains(target.host))
        }
        let item = DependencyCheckEvaluator.evaluate(results: outcomes, ignoreStripeDependencyWarning: true)
        #expect(item.failedCoreHosts == failed)
        Transport.setHandler { request, _ in
            (request.url?.host == "api.segment.io" ? 503 : 200, [:], Data())
        }
        let first = try #require(await service.recheckWarning(item, ipv4: ip, ignoreStripe: true))
        #expect(Transport.requests.count == 2)
        #expect(Transport.requests.allSatisfy { $0.httpMethod == "HEAD" })
        #expect(Transport.requests.compactMap(\.url?.host).sorted() == failed)
        #expect(first.failedCoreHosts == ["api.segment.io"] && first.status == .warn)
        #expect(first.value.contains("5/6") && first.value.contains("0/2"))
        Transport.setHandler { _, _ in (200, [:], Data()) }
        let daily = try #require(await service.recheckWarning(item, ipv4: ip, ignoreStripe: true))
        let payments = try #require(await service.recheckWarning(item, ipv4: ip, ignoreStripe: false))
        #expect(daily.status == .info && daily.evidence == .paymentOnly)
        #expect(payments.status == .warn && payments.evidence == .paymentOnly)
        #expect(daily.value.contains("6/6") && daily.value.contains("0/2"))
        #expect(await service.recheckWarning(payments, ipv4: ip, ignoreStripe: false) == nil)
        var invalid = item
        invalid.dependencyReadings?["other.invalid"] = item.dependencyReadings?["api.intercom.io"]
        #expect(await service.recheckWarning(invalid, ipv4: ip, ignoreStripe: true) == nil)
        #expect(Transport.requests.count == 4)

        let flags = RiskConsensusEvaluator.evaluateSecurityFlags(consensus: RiskConsensusResult())
        let cases: [(String, SecurityFlagResult, CheckStatus)] = [
            (#"{"is_vpn":false,"is_proxy":false,"is_tor":false,"is_crawler":false,"is_abuser":false}"#, .clear, .pass),
            (#"{"is_vpn":true}"#, .matched([.vpn]), .warn),
            (#"{"is_tor":true}"#, .matched([.tor]), .fail),
            (#"{"trust_score":100}"#, .incomplete, .warn),
            (#"{"ip":"203.0.113.9","is_abuser":true}"#, .incomplete, .warn),
            ("timeout", .incomplete, .warn)
        ]
        for (json, result, status) in cases {
            Transport.setHandler { _, _ in
                if json == "timeout" { throw URLError(.timedOut) }
                return (200, [:], Data(json.utf8))
            }
            let review = try #require(await service.recheckWarning(flags, ipv4: ip, ignoreStripe: false))
            #expect(review.securityFlags == result && review.status == status)
            #expect(Transport.requests.map(\.url?.absoluteString) == ["https://ip.net.coffee/api/iprisk/\(ip)"])
        }
        #expect(await service.recheckWarning(flags, ipv4: "host.invalid/other", ignoreStripe: false) == nil)
        #expect(Transport.requests.count == 1)
    }

    @Test("Full reports distinguish restricted exit, split and service traces from an IPv4 outage")
    func regionAndDisconnectEvidence() async throws {
        defer { MockEvidenceURLProtocol.reset() }
        let ipv6 = "2001:db8::25"
        let ipv4 = "203.0.113.25"
        let riskOnly = AppSettings(autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false)
        let outageOnly = AppSettings(
            autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false,
            killOnBlockedVerdict: false, killOnNetworkUnreachable: true
        )
        let cases: [(ip: String?, restrictedHosts: Set<String>, restrictedChecks: [String])] = [
            (ipv6, ["claude.ai"], ["ip.claude_exit", "ip.split_consistency"]),
            (ipv6, [ProbeConstants.claudeAPIHost], ["ip.split_consistency"]),
            (ipv6, ["chatgpt.com"], ["ip.multi_service_anchors"]),
            (ipv6, ["gemini.google.com"], ["ip.multi_service_anchors"]),
            (ipv6, [], []),
            (ipv4, ["claude.ai"], ["ip.claude_exit", "ip.split_consistency"]),
            (nil, [], [])
        ]
        for (ip, restrictedHosts, restrictedChecks) in cases {
            MockEvidenceURLProtocol.setHandler { request, _ in
                guard let ip, let url = request.url, url.absoluteString != ProbeConstants.ipv6LiteralTraceURL else {
                    throw URLError(.cannotConnectToHost)
                }
                let restricted = restrictedHosts.contains(url.host ?? "")
                if url.path == "/cdn-cgi/trace" {
                    let loc = restricted ? "CN" : "US"
                    return (200, [:], Data("ip=\(ip)\nloc=\(loc)\n".utf8))
                }
                return (restricted ? 451 : 200, [:], Data())
            }
            let service = Self.offlineService(ip: ipv4, complete: false, transport: MockEvidenceURLProtocol.self)
            let report = await service.runFullCheck(trigger: .manualClick, context: FullCheckPolicyContext())
            #expect(report.snapshot.ipv4 == (ip == ipv4 ? ipv4 : nil))
            #expect(report.snapshot.mainSiteIPv4Verified == (ip == ipv4))
            #expect(report.snapshot.ipv6 == (ip == ipv6 ? ipv6 : nil))
            let checks = try JSONDecoder().decode([CheckItemResult].self, from: JSONEncoder().encode(report.checks))
            #expect(checks == report.checks)
            #expect(checks.filter { $0.failureReason == .restrictedRegion }.map(\.id) == restrictedChecks)
            if ip == nil {
                #expect(checks.first { $0.id == "ip.claude_exit" }?.failureReason == .unreachable)
            }
            #expect(GuardPolicyEvaluator.isPureOfflineDisconnect(report) == (ip == nil))
            let risk = GuardPolicyEvaluator.triggerReason(for: report, settings: riskOnly)
            let outage = GuardPolicyEvaluator.triggerReason(for: report, settings: outageOnly)
            #expect((risk != nil) == !restrictedChecks.isEmpty)
            #expect((outage != nil) == (ip == nil))
        }
    }

    @Test("Main-site retests independently identify restricted routes, new drift and allowed backups")
    func mainSiteRetestEvidence() async throws {
        defer { MockRetestURLProtocol.reset() }
        let primary = "203.0.113.25"
        let backup = "198.51.100.27"
        let outside = "192.0.2.60"
        let settings = AppSettings(
            baselineIP: primary, additionalBaselineIPs: [backup], allowedCountryCodes: ["US", "CA"],
            autoKillOnAnomalyEnabled: true, killOnNetworkUnreachable: true
        )
        let cases: [(ip: String, code: String, risk: Bool, mismatch: Bool)] = [
            (primary, "CN", true, true), (outside, "HK", true, true),
            (primary, "DE", false, true), (outside, "US", false, true),
            (backup, "CA", false, false), (primary, "CA", false, false),
            ("2001:db8::25", "IR", true, false)
        ]
        for (ip, code, risk, mismatch) in cases {
            let calls = OSAllocatedUnfairLock(initialState: 0)
            MockRetestURLProtocol.setHandler { request, _ in
                guard let url = request.url, url.absoluteString != ProbeConstants.ipv6LiteralTraceURL else {
                    throw URLError(.cannotConnectToHost)
                }
                if url.path == "/cdn-cgi/trace" {
                    if url.host == "claude.ai", calls.withLock({ $0 += 1; return $0 }) == 2 {
                        return (200, [:], Data("ip=\(ip)\nloc=\(code)\n".utf8))
                    }
                    return (200, [:], Data("ip=\(primary)\nloc=US\n".utf8))
                }
                if url.host == "gemini.google.com" {
                    return (302, ["Location": "https://gemini.google.com/unsupported-browser"], Data())
                }
                return (200, [:], Data())
            }
            let service = Self.offlineService(ip: primary, complete: false, transport: MockRetestURLProtocol.self)
            let report = await service.runFullCheck(
                trigger: .manualClick, context: FullCheckPolicyContext(settings: settings, previousIP: primary)
            )
            let retest = try #require(report.checks.first { $0.id == "ip.stability_baseline" })
            #expect(report.snapshot.ipv4 == primary)
            #expect(report.snapshot.countryCode == "US")
            #expect(report.snapshot.mainSiteRetestCountryCode == code)
            #expect(report.snapshot.mainSiteRetestIPv4 == (ip.contains(":") ? nil : ip))
            #expect(retest.status == (risk ? .fail : .warn))
            #expect((retest.failureReason == .restrictedRegion) == risk)
            #expect(report.overallVerdict == (risk ? .blocked : .caution))
            let reasons = GuardPolicyEvaluator.triggerReasons(for: report, settings: settings)
            #expect((reasons.risk != nil) == risk)
            #expect((reasons.baseline != nil) == mismatch)
            #expect(reasons.disconnect == nil)
            if mismatch {
                #expect(reasons.detectedIP == ip)
                #expect(reasons.baseline?.contains(ip) == true)
            }
            if !risk {
                #expect(report.automaticDiagnosticNote()?.contains(ip == primary ? code : ip) == true)
            }
            var riskOnly = settings
            riskOnly.killOnBaselineMismatch = false
            riskOnly.killOnNetworkUnreachable = false
            #expect((GuardPolicyEvaluator.triggerReason(for: report, settings: riskOnly) != nil) == risk)
        }
    }

    @Test("Completed HTTP errors and bad Trace bodies are reachable, a broken transfer is not")
    func completedTraceResponses() async throws {
        defer { MockHTTPStatusURLProtocol.reset() }
        let settings = AppSettings(
            autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false,
            killOnBlockedVerdict: false, killOnNetworkUnreachable: true
        )
        for code in [200, 403, 429, 503] {
            MockHTTPStatusURLProtocol.setHandler { request, _ in
                if request.url?.path == "/cdn-cgi/trace" {
                    return (code, [:], Data("Service unavailable".utf8))
                }
                return (200, [:], Data())
            }
            let service = Self.offlineService(ip: "203.0.113.25", complete: false, transport: MockHTTPStatusURLProtocol.self)
            let report = await service.runFullCheck(trigger: .manualClick, context: FullCheckPolicyContext())
            #expect(report.snapshot.ipv4 == nil)
            let exit = try #require(report.checks.first { $0.id == "ip.claude_exit" })
            #expect(exit.status == .warn)
            if code != 200 { #expect(exit.value == "HTTP \(code)") }
            #expect(!report.checks.contains { $0.failureReason == .unreachable })
            #expect(!GuardPolicyEvaluator.isPureOfflineDisconnect(report))
            #expect(GuardPolicyEvaluator.triggerReason(for: report, settings: settings) == nil)
        }
        let interrupted = Self.offlineService(ip: "203.0.113.25", complete: false, transport: MockInterruptedTraceURLProtocol.self)
        let report = await interrupted.runFullCheck(trigger: .manualClick, context: FullCheckPolicyContext())
        #expect(report.checks.first { $0.id == "ip.claude_exit" }?.failureReason == .unreachable)
        #expect(GuardPolicyEvaluator.isPureOfflineDisconnect(report))
        #expect(GuardPolicyEvaluator.triggerReason(for: report, settings: settings) != nil)
    }

    @Test("Conflicting Trace values cannot establish an exit, drift, restricted region or outage")
    func ambiguousTraceEvidence() async {
        defer { MockConflictURLProtocol.reset() }
        let ip = "192.0.2.44"
        let settings = AppSettings(baselineIP: ip, autoKillOnAnomalyEnabled: true, killOnNetworkUnreachable: true)
        #expect(CloudflareTrace.parse("ip=\(ip)\nip=\(ip)\nloc=US\nloc=US")?.ip == ip)
        for body in ["ip=\(ip)\nloc=US\nloc=CN", "ip=\(ip)\nloc=CN\nloc=US",
                     "ip=\(ip)\nloc=US\nLOC=CN", "ip=\(ip)\nLOC=CN\nloc=US",
                     "ip=\(ip)\nip=203.0.113.77\nloc=US", "ip=203.0.113.77\nip=\(ip)\nloc=US",
                     "ip=\(ip)\nloc"] {
            MockConflictURLProtocol.setHandler { request, _ in
                guard request.url?.host != "ipv4.icanhazip.com" else { throw URLError(.timedOut) }
                return (200, [:], request.url?.path == "/cdn-cgi/trace" ? Data(body.utf8) : Data())
            }
            let service = Self.offlineService(ip: ip, complete: false, transport: MockConflictURLProtocol.self)
            #expect(await service.fetchQuickIPOutcome(guardEnabled: true) == .invalidResponse)
            #expect(await service.fetchClaudeTraceQuickIP() == nil)
            let report = await service.runFullCheck(trigger: .manualClick, baselineIP: ip, previousIP: ip)
            #expect(report.snapshot.ipv4 == nil)
            #expect(report.snapshot.countryCode == nil)
            #expect(report.checks.first { $0.id == "ip.claude_exit" }?.status == .warn)
            #expect(!GuardPolicyEvaluator.isPureOfflineDisconnect(report))
            #expect(GuardPolicyEvaluator.triggerReason(for: report, settings: settings) == nil)
        }
        MockConflictURLProtocol.setHandler { request, _ in
            let body = request.url?.host == "1.0.0.1" ? "ip=\(ip)\nloc=US" : "ip=\(ip)\nloc=US\nloc=CN"
            return (200, [:], Data(body.utf8))
        }
        let service = Self.offlineService(ip: ip, complete: false, transport: MockConflictURLProtocol.self)
        let fallback = await service.fetchQuickIPOutcome(guardEnabled: true)
        #expect(fallback.result?.source == "1.0.0.1/cdn-cgi/trace")
    }

    @Test("Partial bodies cannot establish drift or outage in quick, direct or full checks")
    func partialProbeEvidence() async {
        defer { MockPartialURLProtocol.reset() }
        let ip = "192.0.2.44"
        let drift = "203.0.113.77"
        let settings = AppSettings(baselineIP: ip, autoKillOnAnomalyEnabled: true, killOnNetworkUnreachable: true)
        let range = ["content-range": "bytes 0-15/30"]
        let truncated = ["Content-Length": "60"]
        let cases: [(Int, [String: String], Bool)] = [
            (206, range, true), (206, [:], false), (200, range, false),
            (200, truncated, true), (200, truncated, false)
        ]
        for (status, headers, backup) in cases {
            MockPartialURLProtocol.setHandler { request, _ in
                if backup, request.url?.path == "/cdn-cgi/trace",
                   request.url?.host != "1.1.1.1", request.url?.host != "claude.ai" {
                    return (200, [:], Data("ip=\(ip)\nloc=US\n".utf8))
                }
                let body = request.url?.host == "ipv4.icanhazip.com" ? drift : "ip=\(drift)\n"
                return (status, headers, Data(body.utf8))
            }
            let service = Self.offlineService(ip: ip, complete: false, transport: MockPartialURLProtocol.self)
            for guardEnabled in [false, true] {
                let quick = await service.fetchQuickIPOutcome(guardEnabled: guardEnabled)
                if backup { #expect(quick.result?.ipv4 == ip) }
                else { #expect(quick == .invalidResponse) }
            }
            #expect(await service.fetchClaudeTraceQuickIP() == nil)
            let report = await service.runFullCheck(trigger: .manualClick, baselineIP: ip, previousIP: ip)
            #expect(report.snapshot.ipv4 == (backup ? ip : nil))
            #expect(report.snapshot.mainSiteRetestIPv4 == nil)
            #expect(!GuardPolicyEvaluator.isPureOfflineDisconnect(report))
            #expect(GuardPolicyEvaluator.triggerReason(for: report, settings: settings) == nil)
        }
        MockPartialURLProtocol.setHandler { _, _ in (200, [:], Data("ip=\(drift)\n".utf8)) }
        let service = Self.offlineService(ip: ip, complete: false, transport: MockPartialURLProtocol.self)
        #expect(await service.fetchGuardQuickIP()?.ipv4 == drift)
        #expect(await service.fetchClaudeTraceQuickIP()?.ipv4 == drift)
        let report = await service.runFullCheck(trigger: .manualClick, baselineIP: ip, previousIP: ip)
        #expect(GuardPolicyEvaluator.triggerReasons(for: report, settings: settings).baseline != nil)
    }

    @Test("Only inconsistent GeoIP entries need a retry and only independent confirmation can establish a leak")
    func ambiguousGeoEvidence() async throws {
        defer { MockAmbiguousGeoURLProtocol.reset() }
        let ip = "192.0.2.44"
        let settings = AppSettings(autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false)
        let inputs = Self.offlineInputs(
            ip: ip, complete: true, akahelp: "\"ns\" \"198.51.100.53\"\n\"ecs\" \"223.5.5.0/24\""
        )
        for (first, second, confirmed) in [("CN", "US", false), ("US", "CN", false), ("CN", "US", true)] {
            let conflict = #"{"country_code":"\#(first)","countryCode":"\#(second)","country":"China"}"#
            let batch = #"{"223.5.5.0":\#(conflict),"198.51.100.53":{"country_code":"us","countryCode":"US"}}"#
            #expect(ProbeParsers.parseGeoIPSingle(Data(conflict.utf8)) == nil)
            #expect(ProbeParsers.parseGeoIPBatch(Data(batch.utf8))["223.5.5.0"] == nil)
            MockAmbiguousGeoURLProtocol.setHandler { request, _ in
                switch request.url?.path {
                case "/cdn-cgi/trace": return (200, [:], Data("ip=\(ip)\nloc=US".utf8))
                case "/api/geoip-batch": return (200, [:], Data(batch.utf8))
                case "/api/geoip/223.5.5.0": return (200, [:], Data(conflict.utf8))
                case "/223.5.5.0":
                    return (200, [:], Data((confirmed ? #"{"country_code":"CN"}"# : conflict).utf8))
                default: return (200, [:], Data())
                }
            }
            let service = Self.offlineService(ip: ip, complete: true, transport: MockAmbiguousGeoURLProtocol.self, inputs: inputs)
            let report = await service.runFullCheck(trigger: .manualClick, baselineIP: ip, previousIP: ip)
            let check = try #require(report.checks.first { $0.id == "dns.txt_ecs_leak" })
            #expect(check.status == (confirmed ? .fail : .warn))
            #expect((GuardPolicyEvaluator.triggerReason(for: report, settings: settings) != nil) == confirmed)
            let paths = MockAmbiguousGeoURLProtocol.requests.compactMap { $0.url?.path }
            #expect(paths.filter { $0.hasSuffix("/223.5.5.0") } == ["/api/geoip/223.5.5.0", "/223.5.5.0"])
            #expect(!paths.contains { $0.hasSuffix("/198.51.100.53") })
        }
    }

    @Test("Only validated ECS addresses can trigger a leak, even with incomplete resolver evidence")
    func ecsPolicyEvidence() async throws {
        defer { MockECSURLProtocol.reset() }
        let ip = "192.0.2.44"
        let settings = AppSettings(autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false)
        for (suffix, expected) in [("24", CheckStatus.fail), ("bad", .warn), ("0", .pass), ("0/0", .pass)] {
            MockECSURLProtocol.setHandler { request, _ in
                if request.url?.path == "/cdn-cgi/trace" { return (200, [:], Data("ip=\(ip)\nloc=US".utf8)) }
                if request.url?.path == "/api/geoip-batch" {
                    return (200, [:], Data(#"{"223.5.5.0":{"country_code":"CN"},"198.51.100.53":{"country_code":"US"}}"#.utf8))
                }
                return (200, [:], Data())
            }
            let inputs = Self.offlineInputs(
                ip: ip, complete: true, akahelp: "\"ns\" \"198.51.100.53\"\n\"ecs\" \"223.5.5.0/\(suffix)\""
            )
            let service = Self.offlineService(ip: ip, complete: true, transport: MockECSURLProtocol.self, inputs: inputs)
            let report = await service.runFullCheck(trigger: .manualClick, baselineIP: ip, previousIP: ip)
            let check = try #require(report.checks.first { $0.id == "dns.txt_ecs_leak" })
            #expect(check.status == expected)
            if suffix == "bad" { #expect(check.detail == L10n.text("ecs.invalidTXT")) }
            let requested = MockECSURLProtocol.requests.contains { $0.url?.query?.contains("223.5.5.0") == true }
            #expect(requested == (expected == .fail))
            #expect((GuardPolicyEvaluator.triggerReason(for: report, settings: settings) != nil) == (expected == .fail))
        }
    }

    @Test("TXT work is bounded, excess evidence never passes, and cancellation releases outstanding lookups")
    func boundedTXTLookups() async throws {
        defer { MockGeoURLProtocol.reset() }
        let ip = "192.0.2.44"
        let limit = DNSTXTECSParsed.candidateLimit
        let parallel = StabilityProbeService.maxConcurrentGeoLookups
        func fixture(_ count: Int) -> StabilityProbeService {
            let lines = (0..<count).map { "\"2001:db8::\(String($0 + 1, radix: 16))\"" }.joined(separator: "\n")
            let inputs = Self.offlineInputs(
                ip: ip, complete: true, myaddr: lines, akahelp: count == 0 ? "" : #""ns" "2001:db8::1""#
            )
            MockGeoURLProtocol.setHandler { request, _ in
                if request.url?.path == "/cdn-cgi/trace" { return (200, [:], Data("ip=\(ip)\nloc=US".utf8)) }
                return (200, [:], Data())
            }
            return Self.offlineService(ip: ip, complete: true, transport: MockGeoURLProtocol.self, inputs: inputs)
        }
        for count in [0, 32, 256] {
            let service = fixture(count)
            let report = await service.runFullCheck(trigger: .manualClick, baselineIP: ip, previousIP: ip)
            let check = try #require(report.checks.first { $0.id == "dns.txt_ecs_leak" })
            #expect(check.status == .warn)
            if count > limit { #expect(check.detail == L10n.text("ecs.limit")) }
            let requests = MockGeoURLProtocol.requests.filter { MockGeoURLProtocol.isFallback($0) }
            #expect(requests.count == min(limit, count) * 2)
        }

        // Even with known locations for all retained candidates, only a positive can be conclusive.
        let service = fixture(256)
        let many = (1...32).map { "\"198.51.100.\($0)\"" }.joined(separator: "\n")
        let aka = #""ns" "198.51.100.1""#
        let clean = ProbeParsers.parseDNSTXTECS(myaddrOutput: many, akahelpOutput: aka)
        let us = try #require(ProbeParsers.parseGeoIPSingle(Data(#"{"country_code":"US"}"#.utf8)))
        var geo = Dictionary(uniqueKeysWithValues: clean.allResolverIPs.map { ($0, us) })
        let incomplete = service.buildDNSTXTECSCheck(
            parsed: clean, geoMap: geo, claudeCountryCode: "US", claudeIP: ip, latencyMs: 1
        )
        #expect(incomplete.status == .warn)
        let leaked = ProbeParsers.parseDNSTXTECS(myaddrOutput: many, akahelpOutput: aka + "\n\"ecs\" \"223.5.5.0/24\"")
        #expect(Set(leaked.allResolverIPs + leaked.leakedECSIPs).count == limit)
        geo["223.5.5.0"] = ProbeParsers.parseGeoIPSingle(Data(#"{"country_code":"CN"}"#.utf8))
        let positive = service.buildDNSTXTECSCheck(
            parsed: leaked, geoMap: geo, claudeCountryCode: "US", claudeIP: ip, latencyMs: 1
        )
        #expect(positive.status == .fail)

        MockGeoURLProtocol.state.withLock { $0 = .init(hold: true) }
        defer { MockGeoURLProtocol.state.withLock { $0 = .init() } }
        let check = Task { await service.runFullCheck(trigger: .manualClick, baselineIP: ip, previousIP: ip) }
        defer { check.cancel() }
        try await MockGeoURLProtocol.wait { $0.started >= parallel }
        #expect(await service.fetchGuardQuickIP()?.ipv4 == ip)
        check.cancel()
        #expect(await check.value.checks.isEmpty)
        try await MockGeoURLProtocol.wait { $0.stopped == $0.started }
        #expect(MockGeoURLProtocol.state.withLock { $0.started } == parallel)
    }

    @Test("Offline URLProtocol end-to-end StabilityProbeService verifies concurrent fallback, 429 blackbox switch, and all 22 checks")
    func offlineMockedFullCheckOrchestration() async throws {
        defer {
            MockProbeURLProtocol.reset()
            MockQuickURLProtocol.reset()
            MockRecoveryURLProtocol.reset()
        }
        let egressIP = "203.0.113.88"

        // Never let a fast winner cancel a fallback before its startLoading is recorded.
        // Fail the primary and first two arrivals, whichever order the fallbacks use.
        MockQuickURLProtocol.setHandler { request, ordinal in
            guard ordinal == 4 else { throw URLError(.timedOut) }
            let body = request.url?.host == "ipv4.icanhazip.com"
                ? "\(egressIP)\n"
                : "ip=\(egressIP)\nloc=US\ncolo=SJC\n"
            return (200, [:], Data(body.utf8))
        }
        let quickService = Self.offlineService(ip: egressIP, complete: true, transport: MockQuickURLProtocol.self)
        let quick = try #require(await quickService.fetchQuickIP())
        #expect(quick.ipv4 == egressIP)
        let quickRequests = MockQuickURLProtocol.requests
        #expect(quickRequests.first?.url?.absoluteString == "https://1.1.1.1/cdn-cgi/trace")
        #expect(quickRequests.map { $0.url?.absoluteString ?? "" }.sorted() == ProbeConstants.quickIPEndpoints.map(\.urlString).sorted())
        #expect(quickRequests.allSatisfy { $0.httpMethod == "GET" && $0.httpBody == nil && $0.httpBodyStream == nil })
        #expect(ProbeConstants.quickIPEndpoints.dropFirst().contains {
            $0.label == quick.source && $0.urlString == quickRequests.last?.url?.absoluteString
        })

        MockProbeURLProtocol.setHandler { request, _ in
            let url = request.url?.absoluteString ?? ""
            let host = request.url?.host ?? ""

            if url.contains("/cdn-cgi/trace") {
                if url.contains("2606:4700:4700::1111") {
                    throw URLError(.cannotConnectToHost)
                }
                let body = "h=\(host)\nip=\(egressIP)\nloc=US\ncolo=SJC\ntls=TLSv1.3\nhttp=http/2\nwarp=off\n"
                return (200, [:], Data(body.utf8))
            }
            if host == "js.stripe.com" || host == "api.stripe.com" {
                throw URLError(.secureConnectionFailed)
            }
            if host == "status.claude.com" {
                return (200, [:], Data(#"{"status":{"indicator":"none","description":"All Systems Operational"}}"#.utf8))
            }
            if host == "ipinfo.io" {
                let json = #"{"ip":"\#(egressIP)","city":"San Jose","region":"California","country":"US","org":"AS64500 Example Fiber","timezone":"America/Los_Angeles"}"#
                return (200, [:], Data(json.utf8))
            }
            if host == "myip.ipip.net" {
                return (200, [:], Data("当前 IP：\(egressIP) 来自于：美国".utf8))
            }
            if url.contains("ip.net.coffee/api/iprisk/") {
                // Trigger cross-verification (single-source hosting with residential asn_kind)
                let json = #"{"ip":"\#(egressIP)","cidr":"203.0.113.0/24","trust_score":84,"is_datacenter":true,"isResidential":false,"company_type":"hosting","asn_kind":"residential","isBroadcast":true,"datacenter_name":"","is_vpn":false,"is_proxy":false,"is_tor":false,"is_crawler":false,"is_abuser":false,"asn":64500,"asOrganization":"Example Fiber","country":"United States","countryCode":"US","region":"California","city":"San Jose","timezone":"America/Los_Angeles"}"#
                return (200, [:], Data(json.utf8))
            }
            if host == "proxycheck.io" {
                // Return HTTP 429 to verify rate-limit cooldown + blackbox fallback
                return (429, [:], Data(#"{"status":"denied"}"#.utf8))
            }
            if host == "my.ippure.com" {
                let json = #"{"ip":"\#(egressIP)","isResidential":true,"isBroadcast":true,"fraudScore":5}"#
                return (200, [:], Data(json.utf8))
            }
            if host == "blackbox.ipinfo.app" {
                return (200, [:], Data("N".utf8))
            }
            if url.contains("ip.net.coffee/api/dns/result/") {
                return (200, [:], Data(#"{"token":"\#(request.url!.lastPathComponent)","dns_servers":["198.51.100.53"]}"#.utf8))
            }
            if url.contains("ip.net.coffee/api/geoip-batch") {
                return (200, [:], Data(#"{"198.51.100.53":{"country":"United States","country_code":"US","isp":"Google LLC"}}"#.utf8))
            }
            return (200, [:], Data())
        }

        let cache = SecondaryRiskCache()
        let service = Self.offlineService(
            ip: egressIP, complete: true, transport: MockProbeURLProtocol.self, cache: cache
        )

        // Full 22-check run with ignoreStripeDependencyWarning=true
        let report = await service.runFullCheck(
            trigger: .manualClick,
            context: FullCheckPolicyContext(
                baselineIP: egressIP,
                previousIP: egressIP,
                ignoreStripeDependencyWarning: true
            )
        )

        func verifyRequests(_ requests: [URLRequest], recovery: Bool) throws {
            let poll = try #require(requests.first { $0.url?.path.hasPrefix("/api/dns/result/") == true }?.url)
            let token = poll.lastPathComponent
            #expect(token.count == 10 && token.allSatisfy { $0.isLetter || $0.isNumber })
            let heads = Set((ProbeConstants.googleAnchorTargets + ProbeConstants.claudeDependencyTargets).map(\.urlString))
            var gets = Set((ProbeConstants.claudeTraceTargets + ProbeConstants.openAITraceTargets).map(\.urlString))
            gets.formUnion([
                ProbeConstants.ipv6LiteralTraceURL, ProbeConstants.statusClaudeURL, ProbeConstants.ipInfoURL,
                ProbeConstants.cnDirectPrimaryURL, ProbeConstants.ipPureInfoURL,
                "https://ip.net.coffee/api/iprisk/\(egressIP)",
                "https://proxycheck.io/v2/\(egressIP)?vpn=1&asn=1&risk=1",
                "https://blackbox.ipinfo.app/lookup/\(egressIP)",
                "https://\(token)-1.d.ip.net.coffee/pixel.gif", "https://\(token)-2.d.ip.net.coffee/pixel.gif",
                "https://ip.net.coffee/api/dns/result/\(token)"
            ])
            var repeated = ["https://claude.ai/cdn-cgi/trace"]
            if recovery {
                // Missing DNS results cause a second poll and no batch GeoIP request.
                repeated.append("https://ip.net.coffee/api/dns/result/\(token)")
                gets.formUnion([
                    ProbeConstants.statusNetCoffeeFallbackURL, ProbeConstants.cnDirectFallbackURL,
                    "https://ipwho.is/\(egressIP)", "https://api.ip.sb/geoip/\(egressIP)"
                ])
            } else {
                gets.insert("https://ip.net.coffee/api/geoip-batch?ips=198.51.100.53")
            }
            let expected = (gets.map { "GET \($0)" } + heads.map { "HEAD \($0)" } + repeated.map { "GET \($0)" }).sorted()
            let actual = requests.map { "\($0.httpMethod ?? "") \($0.url?.absoluteString ?? "")" }.sorted()
            #expect(actual.count == (recovery ? 40 : 36))
            #expect(actual == expected)
            #expect(requests.allSatisfy { $0.httpBody == nil && $0.httpBodyStream == nil && $0.url?.path != "/api/session" })
        }

        let requests = MockProbeURLProtocol.requests
        try verifyRequests(requests, recovery: false)
        #expect(report.overallVerdict == .ready)
        #expect(report.checks.count == 22)
        #expect(report.snapshot.ipv4 == egressIP)
        #expect(report.matchesBaseline == true)
        #expect(await cache.isProxyCheckRateLimited() == true)

        let ipType = report.checks.first(where: { $0.id == "rep.ip_type" })
        #expect(ipType?.status == .pass)
        #expect(ipType?.value == expectedTranslation("住宅属性 · 广播段（多库复核）", "住宅屬性 · 廣播段（多庫複核）", "Домашняя сеть · Анонсируемый блок (сверено)", "Residential · Broadcast range (cross-checked)"))
        #expect(ipType?.detail.contains("blackbox=N") == true)

        let deps = report.checks.first(where: { $0.id == "claude.dependencies" })
        #expect(deps?.status == .info)
        #expect(deps?.value == Self.ignoredStripe)

        // Malformed trace uses the actual fallback. No result from dig, STUN, sockets,
        // country lookup or risk services can turn this into a pass or a kill signal.
        MockRecoveryURLProtocol.setHandler { request, _ in
            guard let url = request.url else { throw URLError(.badURL) }
            if url.path == "/cdn-cgi/trace" && url.host != "claude.ai" {
                return (200, [:], Data("ip=\(egressIP)\nloc=XX\n".utf8))
            }
            if url.path.hasPrefix("/api/iprisk/") {
                return (200, [:], Data(#"{"ip":"203.0.113.1","trust_score":1,"countryCode":"CN","is_tor":true}"#.utf8))
            }
            if url.host == "blackbox.ipinfo.app" { return (200, [:], Data("Y".utf8)) }
            if url.host == "ipinfo.io" || url.host == "ipwho.is" {
                return (200, [:], Data(#"{"ip":"198.51.100.41","country":"CN","country_code":"CN"}"#.utf8))
            }
            return (200, [:], Data())
        }
        let recoveryService = Self.offlineService(ip: egressIP, complete: false, transport: MockRecoveryURLProtocol.self)
        let missing = await recoveryService.runFullCheck(
            trigger: .manualClick, context: FullCheckPolicyContext(baselineIP: egressIP, allowedCountryCodes: ["US"])
        )
        let titles = L10n.table(for: L10n.language)
        for item in report.checks + missing.checks {
            #expect(titles["probe.\(item.id).title"] == item.title)
            let text = [item.title, item.value, item.detail].joined()
            #expect(!text.contains(/\{[0-9]+\}/), "\(item.id)")
            if L10n.language == .english || L10n.language == .russian {
                #expect(!text.contains(/\p{Script=Han}/), "\(item.id)")
            }
        }
        #expect(missing.snapshot.ipv4 == egressIP)
        #expect(missing.snapshot.countryCode == nil)
        #expect(missing.snapshot.rawSource?.hasPrefix("claude.com/cdn-cgi/trace") == true)
        #expect(missing.snapshot.riskScore == nil)
        #expect(missing.overallVerdict == .caution)
        for id in ["ip.claude_exit", "ip.stability_baseline", "rep.region_support", "rep.trust_score",
                   "rep.security_flags", "dns.txt_ecs_leak", "dns.a_record_leak", "dns.udp_stun_leak",
                   "dns.ipv6_leak", "local.process_sockets"] {
            #expect(missing.checks.first { $0.id == id }?.status == .warn, "\(id)")
        }
        #expect(missing.checks.first { $0.id == "rep.security_flags" }?.value.contains("Proxy") == true)
        var settings = AppSettings.default
        settings.autoKillOnAnomalyEnabled = true
        settings.killOnBlockedVerdict = true
        settings.killOnBaselineMismatch = true
        settings.baselineIP = egressIP
        settings.allowedCountryCodes = ["US"]
        #expect(!settings.enabledGuardTargets.isEmpty)
        #expect(GuardPolicyEvaluator.triggerReason(for: missing, settings: settings) == nil)
        #expect(MockQuickURLProtocol.requests == quickRequests)
        #expect(MockProbeURLProtocol.requests == requests)
        try verifyRequests(MockRecoveryURLProtocol.requests, recovery: true)
    }

    // MARK: - 9. Opt-In Live End-to-End Verification (Skipped by Default)

    @Test(
        "Live end-to-end StabilityProbeService verification (opt-in via MSV_LIVE_PROBE_TEST=1)",
        .enabled(if: ProcessInfo.processInfo.environment["MSV_LIVE_PROBE_TEST"] == "1")
    )
    func liveEndToEndVerification() async throws {
        func verified(_ result: Bool) -> Bool { result }
        let service = StabilityProbeService()

        guard let quick = await service.fetchQuickIP() else { Issue.record("速查未完成"); return }
        #expect(verified(IPAddressValidator.isValidIPv4(quick.ipv4)))
        #expect(verified(quick.source == "1.1.1.1/cdn-cgi/trace"))

        guard let claudeQuick = await service.fetchClaudeTraceQuickIP() else { Issue.record("出口核验未完成"); return }
        #expect(verified(claudeQuick.ipv4 == quick.ipv4))
        #expect(verified(claudeQuick.source == "claude.ai/cdn-cgi/trace"))

        let report = await service.runFullCheck(
            trigger: .manualClick,
            context: FullCheckPolicyContext(
                baselineIP: quick.ipv4,
                previousIP: quick.ipv4,
                guardTargets: GuardTargetApp.defaultTargets
            )
        )

        #expect(verified(report.checks.count == 22))
        #expect(verified(Set(report.checks.map(\.category)) == Set(CheckCategory.allCases)))
        #expect(verified(report.checks.contains(where: { $0.id == "ip.multi_service_anchors" && $0.status == .pass })))
        #expect(verified(report.checks.contains(where: { $0.id == "local.process_sockets" && $0.status == .pass })))
        #expect(verified(report.checks.contains(where: { $0.id == "rep.ip_type" && $0.status == .pass })))
        #expect(verified(report.snapshot.ipv4 == quick.ipv4))
        #expect(verified(report.snapshot.countryCode != nil))
        #expect(verified(report.matchesBaseline == true))
        #expect(verified(!report.ipChangedFromPrevious))

        let fails = report.checks.filter { $0.status == .fail }
        let warns = report.checks.filter { $0.status == .warn }
        let passes = report.checks.filter { $0.status == .pass }
        let infos = report.checks.filter { $0.status == .info }

        print("LIVE REPORT: verdict=\(report.overallVerdict.rawValue) durationMs=\(report.durationMs) pass=\(passes.count) info=\(infos.count) warn=\(warns.count) fail=\(fails.count)")

        #expect(verified(fails.isEmpty))

        // If the active exit legitimately blocks Stripe (e.g. strict residential proxy), default mode must warn ONLY on Stripe,
        // while opt-in `ignoreStripeDependencyWarning: true` must yield `.ready` (and reuse the 30-min secondary risk cache).
        let nonStripeWarns = warns.filter { !($0.id == "claude.dependencies" && $0.value.contains(expectedTranslation("核心 6/6 · Stripe 0/2", "核心 6/6 · Stripe 0/2", "Основные узлы 6/6 · Stripe 0/2", "Core 6/6 · Stripe 0/2"))) }
        #expect(verified(nonStripeWarns.isEmpty))

        if warns.isEmpty {
            #expect(verified(report.overallVerdict == .ready))
        } else {
            let dailyModeReport = await service.runFullCheck(
                trigger: .manualClick,
                context: FullCheckPolicyContext(
                    baselineIP: quick.ipv4,
                    previousIP: quick.ipv4,
                    guardTargets: GuardTargetApp.defaultTargets,
                    ignoreStripeDependencyWarning: true
                )
            )
            let dailyFails = dailyModeReport.checks.filter { $0.status == .fail }
            let dailyWarns = dailyModeReport.checks.filter { $0.status == .warn }
            let stripeCheck = dailyModeReport.checks.first(where: { $0.id == "claude.dependencies" })
            #expect(verified(dailyFails.isEmpty))
            #expect(verified(dailyWarns.isEmpty))
            #expect(verified(stripeCheck?.status == .info))
            #expect(verified(stripeCheck?.value == Self.ignoredStripe))
            #expect(verified(dailyModeReport.checks.contains(where: { $0.id == "rep.ip_type" && $0.status == .pass })))
            #expect(verified(dailyModeReport.overallVerdict == .ready))
        }
    }
}

// MARK: - Thread-Safe Offline URLProtocol Mock for Full-Check Orchestration Tests

// URLSession fixes the protocol class when it is created. Late callbacks keep
// their original response handler and log, even for URLs shared by all phases.
private final class MockQuickURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .quick }
}

private final class MockRecoveryURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .recovery }
}

private final class MockEvidenceURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .evidence }
}

private final class MockRetestURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .retest }
}

private final class MockConflictURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .conflict }
}

private final class MockPartialURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .partial }
}

private final class MockAmbiguousGeoURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .ambiguousGeo }
}

private final class MockECSURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .ecs }
}

private final class MockGeoURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .geo }
    struct State: Sendable {
        var hold = false
        var started = 0
        var stopped = 0
    }
    static let state = OSAllocatedUnfairLock(initialState: State())

    static func isFallback(_ request: URLRequest) -> Bool {
        request.url?.lastPathComponent.hasPrefix("2001:db8:") == true
    }

    static func wait(_ condition: @Sendable (State) -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(2)
        while !state.withLock({ condition($0) }) && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(state.withLock { condition($0) })
    }

    override func startLoading() {
        if Self.isFallback(request), Self.state.withLock({ state in
            guard state.hold else { return false }
            state.started += 1
            return true
        }) { return }
        super.startLoading()
    }

    override func stopLoading() {
        if Self.isFallback(request) { Self.state.withLock { $0.stopped += 1 } }
    }
}

private class MockHTTPStatusURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .httpStatus }
}

private final class MockInterruptedTraceURLProtocol: MockHTTPStatusURLProtocol, @unchecked Sendable {
    override func startLoading() {
        guard let url = request.url, url.path == "/cdn-cgi/trace" else { return super.startLoading() }
        let response = HTTPURLResponse(url: url, statusCode: 403, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
    }
}

private final class MockWarningURLProtocol: MockProbeURLProtocol, @unchecked Sendable {
    override class var phase: Phase { .warningReview }
}

private class MockProbeURLProtocol: URLProtocol, @unchecked Sendable {
    enum Phase { case quick, full, recovery, evidence, retest, httpStatus, conflict, partial, ambiguousGeo, ecs, geo, warningReview }
    class var phase: Phase { .full }
    typealias Handler = @Sendable (URLRequest, Int) throws -> (Int, [String: String], Data)

    private struct Recording: Sendable {
        let handler: Handler
        var requests: [URLRequest] = []
    }

    private static let recordings = OSAllocatedUnfairLock(initialState: [Phase: Recording]())

    static var requests: [URLRequest] {
        recordings.withLock { $0[phase]?.requests ?? [] }
    }

    static func setHandler(_ handler: @escaping Handler) {
        recordings.withLock { $0[phase] = Recording(handler: handler) }
    }

    static func reset() {
        recordings.withLock { $0[phase] = nil }
    }

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let phase = Self.phase
        let (currentHandler, ordinal) = Self.recordings.withLock { logs in
            logs[phase]?.requests.append(request)
            return (logs[phase]?.handler, logs[phase]?.requests.count ?? 0)
        }

        guard let currentHandler, let url = request.url else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }

        do {
            let (statusCode, headers, data) = try currentHandler(request, ordinal)
            let response = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            )!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}
