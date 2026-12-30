import Foundation
import Testing
@testable import ShadowStable

@Suite("Offline probe reliability and privacy")
struct ProbeReliabilityTests {
    @Test("A confirmed fallback exception does not mask fresh main-site or independent guard evidence")
    func independentGuardEvidence() throws {
        let allowed = "203.0.113.81"
        let fallback = "198.51.100.40"
        let newIP = "192.0.2.14"
        var settings = AppSettings(
            baselineIP: allowed, allowedCountryCodes: ["US"],
            autoKillOnAnomalyEnabled: true, killOnNetworkUnreachable: true
        )
        let gateway = CheckItemResult(id: "local.gateway_dns", category: .localEnv, title: "Gateway",
                                      status: .fail, value: "missing")
        let leak = CheckItemResult(id: "dns.a_record_leak", category: .dnsAndLeak, title: "DNS",
                                   status: .fail, value: "leak")
        func report(retest: String?, checks: [CheckItemResult] = []) -> StabilityReport {
            StabilityReport(
                trigger: .appOpen,
                snapshot: IPSnapshot(ipv4: fallback, countryCode: "DE", mainSiteIPv4Verified: false,
                                     mainSiteRetestIPv4: retest, mainSiteRetestCountryCode: retest == nil ? nil : "US"),
                checks: checks, overallVerdict: checks.isEmpty ? .caution : .blocked,
                summary: "", ipChangedFromPrevious: false, matchesBaseline: false, durationMs: 1
            )
        }
        let fallbackOnly = report(retest: nil)
        #expect(GuardPolicyEvaluator.triggerReason(for: fallbackOnly, settings: settings) != nil)
        #expect(GuardPolicyEvaluator.triggerReason(
            for: fallbackOnly, settings: settings, skipFallbackBaselineMismatch: true
        ) == nil)
        #expect(GuardPolicyEvaluator.triggerReason(
            for: report(retest: allowed), settings: settings, skipFallbackBaselineMismatch: true
        ) == nil)

        let mixed = report(retest: newIP, checks: [gateway, leak])
        let restored = try JSONDecoder().decode(StabilityReport.self, from: JSONEncoder().encode(mixed))
        let reasons = GuardPolicyEvaluator.triggerReasons(
            for: restored, settings: settings, skipFallbackBaselineMismatch: true
        )
        #expect(reasons.detectedIP == newIP)
        #expect(reasons.baseline?.contains(newIP) == true)
        #expect(reasons.risk?.contains(leak.title) == true)
        #expect(reasons.risk?.contains(gateway.title) == false)
        #expect(reasons.disconnect != nil)
        settings.killOnBlockedVerdict = false
        #expect(GuardPolicyEvaluator.triggerReason(
            for: restored, settings: settings, skipBaselineMismatch: true
        ) == reasons.disconnect)
        settings.killOnNetworkUnreachable = false
        #expect(GuardPolicyEvaluator.triggerReason(
            for: restored, settings: settings, skipFallbackBaselineMismatch: true
        ) == reasons.baseline)
        settings.additionalBaselineIPs = [newIP]
        #expect(GuardPolicyEvaluator.triggerReason(
            for: restored, settings: settings, skipFallbackBaselineMismatch: true
        ) == nil)
    }

    @Test("Incomplete DNS geography never passes, and known leaks still fail")
    func resolverCoverage() throws {
        let service = StabilityProbeService()
        let parsed = ProbeParsers.parseDNSTXTECS(
            myaddrOutput: #""198.51.100.11""#, akahelpOutput: #""ns" "198.51.100.12""#
        )
        let us = try #require(ProbeParsers.parseGeoIPSingle(Data(#"{"country_code":"US"}"#.utf8)))
        let cn = try #require(ProbeParsers.parseGeoIPSingle(Data(#"{"country_code":"CN"}"#.utf8)))
        let unknown = try #require(ProbeParsers.parseGeoIPSingle(Data(#"{"country":"unknown"}"#.utf8)))
        func verify(_ geo: [String: GeoIPInfo], _ expected: CheckStatus, country: String? = "US") {
            let txt = service.buildDNSTXTECSCheck(
                parsed: parsed, geoMap: geo, claudeCountryCode: country, claudeIP: "203.0.113.88", latencyMs: 0
            )
            let a = service.buildDNSARecordLeakCheck(
                aRecordResult: .init(servers: parsed.allResolverIPs, latencyMs: 0, apiFailed: false),
                geoMap: geo, claudeCountryCode: country
            )
            #expect(txt.status == expected)
            #expect(a.status == expected)
        }
        verify([:], .warn)
        verify(["198.51.100.11": us], .warn)
        verify(["198.51.100.11": us, "198.51.100.12": unknown], .warn)
        verify(["198.51.100.11": cn], .fail)
        verify(["198.51.100.11": cn], .warn, country: nil)
        verify(["198.51.100.11": us, "198.51.100.12": us], .pass)
        let ecs = ProbeParsers.parseDNSTXTECS(
            myaddrOutput: #""198.51.100.11""#,
            akahelpOutput: #""ns" "198.51.100.11""# + "\n" + #""ecs" "203.0.113.0/24""#
        )
        let noECSGeo = service.buildDNSTXTECSCheck(
            parsed: ecs, geoMap: ["198.51.100.11": us], claudeCountryCode: "US", claudeIP: "203.0.113.88", latencyMs: 0
        )
        #expect(noECSGeo.status == .warn)
    }

    @Test("Missing retest, region and STUN each prevent readiness without a blocked verdict")
    func unknownChecks() throws {
        let service = StabilityProbeService()
        let ip = "203.0.113.88"
        let trace = try #require(CloudflareTrace.parse("ip=\(ip)\nloc=XX\n"))
        let main = StabilityProbeService.TraceProbeOutcome(
            index: 0, target: ProbeConstants.claudeTraceTargets[0], trace: trace,
            statusCode: 200, latencyMs: 1, errorDescription: nil
        )
        #expect(CloudflareTrace.parse("ip=192.168.45.1\nloc=US") == nil)
        let checks = [
            service.buildClaudeExitCheck(mainProbe: main, isRestrictedRegion: false),
            service.buildStabilityBaselineCheck(
                primaryIP: ip, secondProbe: nil, baselineIP: ip, additionalBaselineIPs: [],
                allowedCountryCodes: ["US"], countryCode: "US", previousIP: ip, matchesBaseline: true,
                matchesAllowedCountry: true, ipChangedFromPrevious: false
            ),
            service.buildRegionSupportCheck(
                primaryIP: ip, countryCode: trace.loc, countryName: nil, isRestricted: false,
                allowedCountryCodes: ["US"], matchesAllowedCountry: nil
            ),
            service.buildUDPSTUNCheck(
                stunResult: .failed([.timeout]),
                claudeIP: ip, geoMap: [:]
            )
        ]
        let unknownRegion = expectedTranslation("地区未知", "地區未知", "Регион неизвестен", "Unknown region")
        let expectedValues = [
            "\(ip) · \(unknownRegion) · -",
            expectedTranslation("二次复测未完成", "二次復測未完成", "Повторная проверка не завершена", "Recheck incomplete"),
            unknownRegion,
            expectedTranslation("STUN 超时，UDP 出口未核验", "STUN 逾時，UDP 出口未驗證", "Тайм-аут STUN, выход UDP не проверен", "STUN timed out, UDP exit unverified")
        ]
        #expect(checks.map(\.value) == expectedValues)
        for check in checks {
            #expect(check.status == .warn)
            let result = VerdictEvaluator.evaluate(
                checks: [check], snapshot: IPSnapshot(ipv4: ip), matchesBaseline: true, ipChangedFromPrevious: false
            )
            #expect(result.verdict == .caution)
        }
    }

    @Test("STUN distinguishes local send denial, timeouts and other failures without inferring a gateway policy")
    func stunEvidence() async throws {
        let reference = "203.0.113.12"
        let service = StabilityProbeService()
        let servers: [(host: String, port: UInt16)] = [("a.invalid", 1), ("b.invalid", 2)]
        #expect(STUNFailure.sendFailure(EPERM) == .sendDenied)
        #expect(STUNFailure.sendFailure(EACCES) == .sendDenied)
        #expect(STUNFailure.sendFailure(ENETUNREACH) == .send)
        #expect(STUNFailure.sendFailure(ECONNREFUSED) == .send)
        for failures: [STUNFailure] in [[.timeout, .timeout], [.sendDenied, .sendDenied],
                                        [.timeout, .sendDenied], [.dns, .timeout], [.send, .receive]] {
            let result = await STUNClient.query(servers: servers) { _, port in
                .failed([failures[Int(port) - 1]])
            }
            #expect(result.failures == Set(failures))
            let check = service.buildUDPSTUNCheck(
                stunResult: result, claudeIP: reference, traceHost: "fallback.invalid", geoMap: [:]
            )
            #expect(check.status == .warn)
            #expect(check.detail.contains(reference) && check.detail.contains("fallback.invalid"))
            if failures == [.timeout, .timeout] {
                #expect(check.value == L10n.text("udp.timeout"))
            } else if failures == [.sendDenied, .sendDenied] {
                #expect(check.value == L10n.text("udp.denied"))
            } else {
                #expect(check.value != L10n.text("udp.denied"))
                for failure in failures { #expect(check.value.contains(L10n.text(failure.rawValue))) }
            }

            let both = service.buildUDPSTUNCheck(stunResult: result, claudeIP: nil, geoMap: [:])
            #expect(both.status == .warn)
            #expect(both.value.contains(check.value) && both.value.contains("TCP"))
            let report = udpReport(check, reference)
            #expect(report.overallVerdict == .caution)
            #expect(GuardPolicyEvaluator.triggerReason(for: report, settings: AppSettings(autoKillOnAnomalyEnabled: true)) == nil)
            let saved = try JSONDecoder().decode(StabilityReport.self, from: JSONEncoder().encode(report))
            #expect(saved.checks.first?.detail == check.detail)
            #expect(saved.toHistoryEntry(note: saved.automaticDiagnosticNote()).note?.contains(check.value) == true)
        }
    }

    private func udpReport(_ check: CheckItemResult, _ reference: String?) -> StabilityReport {
        let snapshot = IPSnapshot(ipv4: reference)
        let verdict = VerdictEvaluator.evaluate(checks: [check], snapshot: snapshot,
                                                matchesBaseline: nil, ipChangedFromPrevious: false)
        return StabilityReport(trigger: .manualClick, snapshot: snapshot, checks: [check],
                               overallVerdict: verdict.verdict, summary: verdict.summary,
                               ipChangedFromPrevious: false, matchesBaseline: nil, durationMs: 1)
    }

    @Test("Only comparable public exits can match, and confirmed restricted UDP drift still reaches protection")
    func stunComparison() async throws {
        let ip = "203.0.113.10"
        let other = "198.51.100.10"
        let service = StabilityProbeService()
        let result = await STUNClient.query(servers: [("a.invalid", 1), ("b.invalid", 2)]) { _, port in
            .init(mappedIP: port == 1 ? "10.0.0.1" : "203.0.113.10", mappedPort: 1234,
                  serverUsed: "example.invalid", latencyMs: 1, failures: [])
        }
        #expect(result.publicIPv4 == ip && result.failures.isEmpty)
        let invalid = await STUNClient.query(servers: [("a.invalid", 1)]) { _, _ in
            .init(mappedIP: "10.0.0.1", mappedPort: 1234, serverUsed: nil, latencyMs: 2, failures: [])
        }
        #expect(invalid.failures == [.invalidMapping])
        let invalidCheck = service.buildUDPSTUNCheck(stunResult: invalid, claudeIP: ip, geoMap: [:])
        #expect(invalidCheck.status == .warn && invalidCheck.value.contains(L10n.text("udp.invalidMapping")))
        for missing: String? in [nil, "10.0.0.1", "invalid"] {
            let check = service.buildUDPSTUNCheck(stunResult: result, claudeIP: missing, geoMap: [:])
            #expect(check.status == .warn && check.value == L10n.text("udp.noTrace"))
            #expect(check.detail.contains(ip))
            #expect(udpReport(check, missing).overallVerdict == .caution)
        }
        let same = service.buildUDPSTUNCheck(stunResult: result, claudeIP: ip, traceHost: "example.invalid", geoMap: [:])
        #expect(same.status == .pass)
        #expect(udpReport(same, ip).overallVerdict == .ready)
        let drift = service.buildUDPSTUNCheck(stunResult: result, claudeIP: other, geoMap: [:])
        #expect(drift.status == .warn && drift.detail.contains(other) && drift.detail.contains(ip))
        #expect(udpReport(drift, other).overallVerdict == .caution)
        let cn = try #require(ProbeParsers.parseGeoIPSingle(Data(#"{"country_code":"CN"}"#.utf8)))
        let leak = service.buildUDPSTUNCheck(stunResult: result, claudeIP: other, geoMap: [ip: cn])
        let report = udpReport(leak, other)
        #expect(leak.status == .fail && report.overallVerdict == .blocked)
        let enabled = AppSettings(autoKillOnAnomalyEnabled: true, killOnBaselineMismatch: false)
        #expect(GuardPolicyEvaluator.triggerReasons(for: report, settings: enabled).risk != nil)
        #expect(GuardPolicyEvaluator.triggerReason(for: report, settings: .default) == nil)
    }

    @Test("Reject invalid scores, mismatched responses, and unsupported claims of clean flags")
    func riskInputs() async throws {
        let ip = "203.0.113.88"
        for token in [#""NaN""#, #""-inf""#, #""Infinity""#, "1e150", "-1", "101", "true"] {
            let primary = Data(#"{"trust_score":\#(token),"countryCode":"US"}"#.utf8)
            let secondary = Data(#"{"status":"ok","\#(ip)":{"risk":\#(token),"proxy":"no"}}"#.utf8)
            let pure = Data(#"{"ip":"\#(ip)","fraudScore":\#(token)}"#.utf8)
            #expect(ProbeParsers.parseNetCoffeeRisk(primary)?.trustScore == nil)
            #expect(ProbeParsers.parseProxyCheck(secondary, requestedIP: ip)?.trustScore == nil)
            #expect(ProbeParsers.parseIPPure(pure, expectedIP: ip) == nil)
        }
        for value in [Double.nan, .infinity, -.infinity, -0.5, 100.01] {
            #expect(IPRiskInfo(trustScore: value, source: "fixture").trustScore == nil)
            #expect(IPPureInfo(ip: ip, fraudScore: value).fraudScore == nil)
            #expect(ProbeParsers.trustScoreLabel(score: value, isRestricted: false) == expectedTranslation("评分未知", "評分未知", "Оценка неизвестна", "Score unknown"))
        }
        let onlyCountry = ProbeParsers.parseNetCoffeeRisk(Data(#"{"countryCode":"US"}"#.utf8))
        #expect(RiskConsensusEvaluator.needsCrossVerification(onlyCountry))
        let incomplete = IPRiskInfo(trustScore: 98, isDatacenter: false, isResidential: true, countryCode: "US", source: "fixture")
        #expect(RiskConsensusEvaluator.needsCrossVerification(incomplete))
        let flags = RiskConsensusEvaluator.evaluateSecurityFlags(consensus: .init(primary: incomplete, blackboxIsProxy: false))
        #expect(flags.status == .warn)
        #expect(flags.value == expectedTranslation("风险标记核验未完成", "風險標記核驗未完成", "Проверка признаков риска не завершена", "Risk flag check incomplete"))
        let hit = RiskConsensusEvaluator.evaluateSecurityFlags(consensus: .init(blackboxIsProxy: true))
        #expect(hit.status == .warn && hit.value.contains("Proxy"))
        let wrong = Data(#"{"status":"ok","203.0.113.1":{"risk":0,"proxy":"no"}}"#.utf8)
        #expect(ProbeParsers.parseProxyCheck(wrong, requestedIP: ip) == nil)
        let wrongGeo = Data(#"{"ip":"203.0.113.1","country_code":"CN"}"#.utf8)
        #expect(ProbeParsers.parseGeoIPSingle(wrongGeo, expectedIP: ip) == nil)
        #expect(ProbeParsers.parseIPSB(wrongGeo, expectedIP: ip) == nil)
        let wrongBatch = Data(#"{"203.0.113.88":{"ip":"203.0.113.1","country_code":"CN"}}"#.utf8)
        #expect(ProbeParsers.parseGeoIPBatch(wrongBatch).isEmpty)
        let cache = SecondaryRiskCache()
        await cache.storeIPPure(IPPureInfo(ip: "203.0.113.1", fraudScore: 0), for: ip)
        #expect(await cache.ipPure(for: ip) == nil)
        let auxiliary = RiskConsensusResult(ipPure: .init(ip: ip, isResidential: true, fraudScore: 0))
        let score = RiskConsensusEvaluator.evaluateTrustScore(
            consensus: auxiliary, isRestricted: false, countryCode: "US", latencyMs: nil
        )
        #expect(score.effectiveScore == nil && score.check.status == .warn)
        #expect(RiskConsensusEvaluator.evaluateIPType(consensus: auxiliary, ptrHostname: nil).status == .warn)
    }

    private func report(ip: String, text: String = "fixture") -> StabilityReport {
        StabilityReport(
            trigger: .manualClick,
            snapshot: IPSnapshot(ipv4: ip, ipv6: "2001:db8::110", asn: text, org: text, countryCode: text, cloudflareColo: text),
            checks: [.init(id: text, category: .localEnv, title: text, status: .warn, value: text, detail: text)],
            overallVerdict: .caution, summary: text, ipChangedFromPrevious: false, matchesBaseline: nil, durationMs: 1
        )
    }

    @Test("Proxy credentials, PAC URLs, gateway and raw check text never enter diagnostics")
    @MainActor
    func diagnostics() {
        let secret = "https://fixture:password@proxy.invalid/config?token=secret"
        let proxy = SystemProxySnapshot.collect(
            settings: ["HTTPEnable": 1, "HTTPProxy": secret, "ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": secret],
            environment: ["HTTPS_PROXY": secret, "OTHER": secret]
        )
        #expect(proxy.activeDescriptions == ["HTTP", "PAC", "HTTPS_PROXY"])
        #expect(proxy.httpProxy == nil && proxy.pacURL == nil)
        #expect(proxy.envProxies == ["HTTPS_PROXY"])
        let check = StabilityProbeService().buildSystemProxyCheck(proxy: proxy)
        #expect(!check.detail.contains("secret"))
        let forged = report(ip: "203.0.113.88", text: "\(secret)\n192.168.45.1 /Users/fixture")
        let summary = AppViewModel.sanitizedReportLines(forged).joined(separator: "\n")
        #expect(summary.contains("203.0.x.x"))
        #expect(summary.contains("WARN"))
        for fragment in ["203.0.113.88", "2001:db8", "fixture", "password", "token", "secret", "192.168.45.1", "Users"] {
            #expect(!summary.contains(fragment))
        }
    }

    @Test("Failed saves preserve memory and roll back the recent report on disk")
    func failedWrites() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let dir = scratch.url
        let store = HistoryStore(baseDirectory: dir)
        let first = try await store.recordReport(report(ip: "203.0.113.1"))
        let prior = try Data(contentsOf: store.latestReportFileURL)
        let saved = dir.appendingPathComponent("saved.json")
        try FileManager.default.moveItem(at: store.historyFileURL, to: saved)
        // A directory at the destination makes rename fail even when tests run as root.
        try FileManager.default.createDirectory(at: store.historyFileURL, withIntermediateDirectories: false)
        try FileManager.default.createDirectory(at: store.settingsFileURL, withIntermediateDirectories: false)
        let second = report(ip: "203.0.113.2")
        await #expect(throws: HistoryStoreError.self) { try await store.recordReport(second) }
        await #expect(throws: HistoryStoreError.self) { try await store.appendEntry(second.toHistoryEntry()) }
        await #expect(throws: HistoryStoreError.self) { try await store.updateNote(for: first.entry.id, note: "changed") }
        await #expect(throws: HistoryStoreError.self) { try await store.deleteEntry(id: first.entry.id) }
        await #expect(throws: HistoryStoreError.self) { try await store.clearHistory() }
        await #expect(throws: HistoryStoreError.self) { try await store.pinBaselineIP("203.0.113.3") }
        let state = await store.loadAll()
        #expect(state.history == [first.entry])
        #expect(state.latestReport == first.report)
        #expect(state.settings.baselineIP == nil)
        #expect(try Data(contentsOf: store.latestReportFileURL) == prior)
    }

    @Test("History clear removes latest data and previous-IP fallback, retaining settings and private file permissions")
    func clearAndCSV() async throws {
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let dir = scratch.url
        let store = HistoryStore(baseDirectory: dir)
        try await store.pinBaselineIP("203.0.113.8")
        try await store.recordReport(report(ip: "203.0.113.9"))
        let entry = IPHistoryEntry(
            trigger: .manualClick, ipv4: "203.0.113.9", asn: "+3", org: "=SUM(1,2)", location: "-4",
            colo: "@foo", verdict: .caution, note: "\u{FEFF}\t=1+2"
        )
        let csv = await store.exportCSVString(entries: [entry])
        for escaped in ["'+3", "\"'=SUM(1,2)\"", "'-4", "'@foo", "'\u{FEFF}\t=1+2"] {
            #expect(csv.contains(escaped))
        }
        try await store.clearHistory()
        #expect(await store.lastRecordedIPv4() == nil)
        let fresh = HistoryStore(baseDirectory: dir)
        let state = await fresh.loadAll()
        #expect(state.history.isEmpty && state.latestReport == nil)
        #expect(state.settings.baselineIP == "203.0.113.8")
        #expect(await fresh.consumeCorruptionWarnings().isEmpty)
        for file in [store.latestReportFileURL, store.historyFileURL, store.settingsFileURL] {
            let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
            #expect(attributes[.posixPermissions] as? Int == 0o600)
            #expect(try !String(contentsOf: file, encoding: .utf8).contains("203.0.113.9"))
        }
    }
}
