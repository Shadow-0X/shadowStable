import Foundation
import os

/// Read-only network & macOS environment stability probe service.
///
/// Strictly implements `PROBE_SPEC.md`:
/// - Ultra-lightweight 1-request `fetchQuickIP()` for passive background polling (zero extra API calls;
///   concurrent fallback race ONLY when the primary `1.1.1.1` endpoint fails).
/// - 2-stage concurrent `runFullCheck(...)` covering all 5 `CheckCategory` groups and all 22 checks,
///   with on-demand Stage-2 multi-database risk consensus, 30-minute per-IP in-memory TTL cache
///   (plus 429/denied cooldown), in-flight coalescing, and parallel A-record DNS leak pipeline.
/// - Ephemeral zero-cache sessions. Quick checks cancel unfinished transfers on exit.
/// - 100% read-only; NEVER calls `ip.net.coffee/api/session`; NEVER lets `/api/iprisk`'s `/24`-cached
///   `ip` field overwrite actual egress `IPSnapshot.ipv4`.
public final class StabilityProbeService: QuickIPProbing, StabilityProbing, Sendable {
    private let secondaryRiskCache: SecondaryRiskCache
    private let sessionConfigurationProvider: @Sendable () -> URLSessionConfiguration
    private let fullCheckCoordinator = FullCheckCoordinator()
    private let secondProbeDelaySeconds: TimeInterval
    private let dnsLeakPollDelaySeconds: TimeInterval

    struct ProbeInputs: Sendable {
        let dig: @Sendable ([String], TimeInterval) async -> SubprocessOutput
        let stun: @Sendable () async -> STUNQueryResult
        let environment: @Sendable () async -> LocalEnvironmentSnapshot
        let socketAudit: @Sendable ([GuardTargetApp]) async -> ProcessSocketAuditReport

        static let live = Self(
            dig: { await ReadOnlySubprocess.run(executablePath: "/usr/bin/dig", arguments: $0, timeout: $1) },
            stun: { await STUNClient.query() },
            environment: { await LocalEnvironmentProbe.collect() },
            socketAudit: { await ProcessSocketAuditProbe.collect(guardTargets: $0) }
        )
    }

    private let inputs: ProbeInputs

    public convenience init(
        secondaryRiskCache: SecondaryRiskCache = SecondaryRiskCache(),
        sessionConfigurationProvider: @escaping @Sendable () -> URLSessionConfiguration = { .ephemeral },
        secondProbeDelaySeconds: TimeInterval = 1.5,
        dnsLeakPollDelaySeconds: TimeInterval = 1.2
    ) {
        self.init(
            secondaryRiskCache: secondaryRiskCache,
            sessionConfigurationProvider: sessionConfigurationProvider,
            secondProbeDelaySeconds: secondProbeDelaySeconds,
            dnsLeakPollDelaySeconds: dnsLeakPollDelaySeconds,
            inputs: .live
        )
    }

    init(
        secondaryRiskCache: SecondaryRiskCache,
        sessionConfigurationProvider: @escaping @Sendable () -> URLSessionConfiguration,
        secondProbeDelaySeconds: TimeInterval,
        dnsLeakPollDelaySeconds: TimeInterval,
        inputs: ProbeInputs
    ) {
        self.inputs = inputs
        self.secondaryRiskCache = secondaryRiskCache
        self.sessionConfigurationProvider = sessionConfigurationProvider
        self.secondProbeDelaySeconds = max(0, secondProbeDelaySeconds)
        self.dnsLeakPollDelaySeconds = max(0, dnsLeakPollDelaySeconds)
    }

    // MARK: - Internal Outcome Types (Shared with ProbeCheckBuilders.swift)

    internal struct TraceProbeOutcome: Sendable {
        let observedAt = Date()
        let index: Int
        let target: ProbeConstants.TraceTarget
        let trace: CloudflareTrace?
        let statusCode: Int?
        let latencyMs: Int?
        let errorDescription: String?

        // A completed HTTP exchange proves reachability even if the service
        // declined the request, rate limited it, or returned an invalid page.
        var respondedWithoutTrace: Bool {
            trace == nil && statusCode != nil
        }
    }

    internal struct GoogleAnchorOutcome: Sendable {
        let index: Int
        let target: ProbeConstants.DependencyTarget
        let isHealthy: Bool
        let isGeoBlocked: Bool
        let statusCode: Int?
        let latencyMs: Int?
        let errorDescription: String?
    }

    public struct DependencyProbeOutcome: Sendable, Equatable {
        struct Reading: Codable, Hashable, Sendable {
            let isHealthy: Bool
            let statusCode: Int?
            let latencyMs: Int?
            let errorDescription: String?
        }

        public let index: Int
        public let target: ProbeConstants.DependencyTarget
        let reading: Reading
        public var isHealthy: Bool { reading.isHealthy }
        public var statusCode: Int? { reading.statusCode }
        public var latencyMs: Int? { reading.latencyMs }
        public var errorDescription: String? { reading.errorDescription }

        public init(
            index: Int,
            target: ProbeConstants.DependencyTarget,
            isHealthy: Bool,
            statusCode: Int? = nil,
            latencyMs: Int? = nil,
            errorDescription: String? = nil
        ) {
            self.index = index
            self.target = target
            reading = Reading(isHealthy: isHealthy, statusCode: statusCode,
                              latencyMs: latencyMs, errorDescription: errorDescription)
        }

        init(index: Int, target: ProbeConstants.DependencyTarget, reading: Reading) {
            self.index = index
            self.target = target
            self.reading = reading
        }
    }

    internal struct OfficialStatusFetchResult: Sendable {
        let info: OfficialStatusInfo?
        let latencyMs: Int?
    }

    internal struct CNDirectResult: Sendable {
        let ip: String?
        let source: String?
        let latencyMs: Int?
    }

    internal struct RiskFetchResult: Sendable {
        let consensus: RiskConsensusResult
        let geoFallback: GeoIPInfo?
        let latencyMs: Int?
    }

    internal struct IPv6LiteralOutcome: Sendable {
        let trace: CloudflareTrace?
        let latencyMs: Int
    }

    internal struct ARecordDNSLeakOutcome: Sendable {
        let servers: [String]
        let latencyMs: Int?
        let apiFailed: Bool
    }

    // MARK: - QuickIPProbing (Passive Background Polling)

    /// Ordinary monitoring retains its 3.5s primary and 4s fallback request timeouts.
    public func fetchQuickIP() async -> QuickIPResult? {
        await fetchQuickIPOutcome(guardEnabled: false).result
    }

    public func fetchGuardQuickIP() async -> QuickIPResult? {
        await fetchQuickIPOutcome(guardEnabled: true).result
    }

    public func fetchQuickIPOutcome(guardEnabled: Bool) async -> QuickIPOutcome {
        let endpoints = ProbeConstants.quickIPEndpoints
        if guardEnabled {
            return await quickPhase(endpoints[...], timeout: 1.5, overlap: true)
        }
        let primary = await quickPhase(endpoints.prefix(1), timeout: 3.5)
        guard !Task.isCancelled else { return .unreachable }
        if case .valid = primary { return primary }
        let fallback = await quickPhase(endpoints.dropFirst(), timeout: 4)
        guard !Task.isCancelled else { return .unreachable }
        return fallback == .unreachable ? primary : fallback
    }

    /// Direct authoritative probe for optional mismatch confirmation and Launch Gate recovery.
    public func fetchClaudeTraceQuickIP() async -> QuickIPResult? {
        let endpoints = ProbeConstants.quickIPEndpoints
        guard let index = endpoints.firstIndex(where: { $0.label == "claude.ai/cdn-cgi/trace" }) else { return nil }
        return await quickPhase(endpoints[index...index], timeout: 4.5).result
    }

    private func quickPhase(
        _ endpoints: ArraySlice<ProbeConstants.QuickEndpoint>, timeout: TimeInterval, overlap: Bool = false
    ) async -> QuickIPOutcome {
        guard !Task.isCancelled, !endpoints.isEmpty else { return .unreachable }
        let start = ContinuousClock.now
        let primaryDeadline = start + .seconds(timeout)
        let backupStart = start + .seconds(1)
        // One serial delegate and one rearmed deadline source per guard check.
        // A slow primary keeps priority for 1.5s even if a backup answered first.
        let (results, output) = AsyncStream<QuickIPEvent>.makeStream(
            bufferingPolicy: .bufferingOldest(endpoints.count + 3)
        )
        let session = makeEphemeralSession(timeout: timeout, delegate: QuickIPDelegate(output))
        let timer = overlap ? DispatchSource.makeTimerSource(flags: .strict, queue: .global(qos: .userInitiated)) : nil
        func schedule(_ deadline: ContinuousClock.Instant) {
            let remaining = ContinuousClock.now.duration(to: deadline) / .seconds(1)
            timer?.schedule(deadline: .now() + max(0, remaining))
        }
        if let timer {
            timer.setEventHandler { output.yield(.wake) }
            schedule(backupStart)
            timer.activate()
        }
        defer {
            timer?.cancel()
            output.finish()
            session.invalidateAndCancel()
        }

        func launch(_ endpoint: ProbeConstants.QuickEndpoint) -> URLSessionDataTask? {
            guard !Task.isCancelled, let url = URL(string: endpoint.urlString) else { return nil }
            var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
            request.httpMethod = "GET"
            let task = session.dataTask(with: request)
            task.resume()
            return task
        }

        var primary: URLSessionDataTask?
        var pending = 0
        if overlap {
            guard let task = launch(endpoints[endpoints.startIndex]) else { return .unreachable }
            primary = task
        } else {
            for endpoint in endpoints where launch(endpoint) != nil { pending += 1 }
            guard pending > 0 else { return .unreachable }
        }
        let primaryID = primary?.taskIdentifier
        var backupDeadline: ContinuousClock.Instant?
        var winner: QuickIPOutcome?
        var failure = QuickIPOutcome.unreachable
        for await event in results {
            guard !Task.isCancelled else { return .unreachable }
            let now = ContinuousClock.now
            if let backupDeadline, now >= backupDeadline { break }
            if let task = primary, now >= primaryDeadline {
                task.cancel()
                primary = nil
            }
            if case let .completed(id, result) = event {
                if id == primaryID {
                    // Ignore a late callback from a cancelled primary.
                    if primary != nil {
                        primary = nil
                        if case .valid = result { return result }
                        if result == .invalidResponse { failure = .invalidResponse }
                    }
                } else {
                    pending -= 1
                    if case .valid = result, winner == nil { winner = result }
                    if result == .invalidResponse { failure = .invalidResponse }
                }
            }
            if primary == nil, let winner { return winner }
            if overlap, backupDeadline == nil, primary == nil || now >= backupStart {
                // Immediate failure starts backups now. Slow transports overlap by
                // 0.5s without shortening either request's individual timeout.
                let deadline = min(now, backupStart) + .seconds(timeout)
                guard now < deadline else { break }
                backupDeadline = deadline
                for endpoint in endpoints.dropFirst() where launch(endpoint) != nil { pending += 1 }
            }
            if primary != nil {
                schedule(backupDeadline == nil ? backupStart : primaryDeadline)
            } else if pending == 0 {
                break
            } else if let backupDeadline {
                schedule(backupDeadline)
            }
        }
        return Task.isCancelled ? .unreachable : failure
    }

    // MARK: - StabilityProbing (Full 22-Check Verification with In-Flight Coalescing)

    public func runFullCheck(
        trigger: RecordTrigger,
        baselineIP: String?,
        previousIP: String?
    ) async -> StabilityReport {
        await runFullCheck(
            trigger: trigger,
            context: FullCheckPolicyContext(
                baselineIP: baselineIP,
                previousIP: previousIP
            )
        )
    }

    public func runFullCheck(
        trigger: RecordTrigger,
        context: FullCheckPolicyContext
    ) async -> StabilityReport {
        // Coalesce overlapping full checks sharing the exact same policy context
        // (e.g. simultaneous appOpen + passiveWake escalation) to avoid double network bursts.
        let result = await fullCheckCoordinator.runOrJoin(context: context) {
            await self.executeFullCheckUncoalesced(trigger: trigger, context: context)
        }
        guard let report = result, !Task.isCancelled else { return cancelledReport(trigger, context) }
        if report.trigger == trigger {
            return report
        }
        return StabilityReport(
            id: UUID(),
            timestamp: report.timestamp,
            egressObservedAt: report.egressObservedAt,
            trigger: trigger,
            snapshot: report.snapshot,
            checks: report.checks,
            overallVerdict: report.overallVerdict,
            summary: report.summary,
            baselineIP: report.baselineIP,
            additionalBaselineIPs: report.additionalBaselineIPs,
            previousIP: report.previousIP,
            ipChangedFromPrevious: report.ipChangedFromPrevious,
            matchesBaseline: report.matchesBaseline,
            durationMs: report.durationMs
        )
    }

    // StabilityProbing is nonthrowing. A cancelled consumer gets no policy evidence,
    // even if other consumers still need the same underlying check.
    private func cancelledReport(_ trigger: RecordTrigger, _ context: FullCheckPolicyContext) -> StabilityReport {
        StabilityReport(
            trigger: trigger, snapshot: .empty, checks: [], overallVerdict: .caution,
            summary: L10n.text("error.cancelled"), baselineIP: context.baselineIP,
            additionalBaselineIPs: context.additionalBaselineIPs, previousIP: context.previousIP,
            ipChangedFromPrevious: false, matchesBaseline: nil, durationMs: 0
        )
    }

    private func executeFullCheckUncoalesced(
        trigger: RecordTrigger,
        context: FullCheckPolicyContext
    ) async -> StabilityReport {
        guard !Task.isCancelled else { return cancelledReport(trigger, context) }
        let overallStart = CFAbsoluteTimeGetCurrent()
        let normalizedBaseline = context.baselineIP
        let additionalBaselineIPs = context.additionalBaselineIPs
        let allowedCountryCodes = context.allowedCountryCodes
        let normalizedPrevious = context.previousIP

        let session = makeEphemeralSession(timeout: 8.0)
        let noRedirectSession = makeEphemeralSession(timeout: 7.5)
        defer {
            session.invalidateAndCancel()
            noRedirectSession.invalidateAndCancel()
        }

        let dnsLeakToken = generateRandomToken(length: 10)
        let stripeTimeout: TimeInterval = context.ignoreStripeDependencyWarning ? 3.0 : 7.5

        // =========================================================================
        // STAGE 1: High-concurrency fan-out (A-record DNS trigger+poll pipeline runs fully in parallel)
        // =========================================================================

        async let tracesTask = fetchAllClaudeTraces(session: session)
        async let dependenciesTask = checkDependencies(
            session: noRedirectSession,
            paymentTimeout: stripeTimeout
        )
        async let officialStatusTask = fetchOfficialStatus(session: session)
        async let ipInfoTask = fetchIPInfo(session: session)
        async let cnDirectTask = fetchCNDirectRef(session: session)
        async let localEnvTask = inputs.environment()
        async let socketAuditTask = inputs.socketAudit(context.guardTargets)
        async let digMyaddrTask = self.inputs.dig(["+short", "+time=4", "+tries=1", "TXT", "o-o.myaddr.l.google.com"], 4.5)
        async let digAkahelpTask = self.inputs.dig(["+short", "+time=4", "+tries=1", "TXT", "whoami.ds.akahelp.net"], 4.5)
        async let digClaudeATask = self.inputs.dig(["+short", "+time=3", "+tries=1", "A", "claude.ai"], 3.5)
        async let digClaudeAAAATask = self.inputs.dig(["+short", "+time=3", "+tries=1", "AAAA", "claude.ai"], 3.5)
        async let ipv6LiteralTask = probeIPv6LiteralTrace(session: session)
        async let stunTask = inputs.stun()
        // Trigger both pixel URLs concurrently and immediately chain the 1.2s wait + poll
        // so slow dependency timeouts (e.g. blocked Stripe) NEVER stall A-record DNS polling.
        async let aRecordDNSTask = runARecordDNSLeakPipeline(
            token: dnsLeakToken,
            triggerSession: noRedirectSession,
            pollSession: session
        )

        // Wait for traces first so Stage 2 (risk, PTR, re-probe, multi-service anchors) can start early
        // without congesting Stage 1's initial TLS handshake burst.
        let traceResults = await tracesTask
        guard !Task.isCancelled else { return cancelledReport(trigger, context) }
        let firstClaudeTraceFinishedAt = CFAbsoluteTimeGetCurrent()
        let claudeMainProbe = traceResults.first(where: { $0.target.host == "claude.ai" })

        // Actual egress IPv4 MUST come from claude.ai/cdn-cgi/trace (or fallback trace), NEVER from /api/iprisk!
        let egressProbe = traceResults.first { $0.trace?.isIPv4 == true }
        let primaryEgressIPv4 = egressProbe?.trace?.ip
        let egressObservedAt = egressProbe?.observedAt ?? Date()
        let matchingTraces = traceResults.compactMap(\.trace).filter { $0.ip == primaryEgressIPv4 }

        // =========================================================================
        // STAGE 2: Dependent & cross-service probes run concurrently during the 1.5s re-probe window
        // =========================================================================

        async let openAITracesTask = fetchOpenAITraces(session: session)
        async let googleAnchorsTask = checkGoogleAnchors(session: noRedirectSession)

        async let riskFetchTask: RiskFetchResult = {
            guard let ip = primaryEgressIPv4 else {
                return RiskFetchResult(consensus: RiskConsensusResult(), geoFallback: nil, latencyMs: nil)
            }
            return await self.fetchRiskAndGeoFallback(for: ip, session: session)
        }()

        async let ptrTask: SubprocessOutput? = {
            guard !Task.isCancelled, let ip = primaryEgressIPv4 else { return nil }
            return await self.inputs.dig(["+short", "+time=3", "+tries=1", "-x", ip], 3.5)
        }()

        async let secondClaudeProbeTask: TraceProbeOutcome? = {
            guard primaryEgressIPv4 != nil else { return nil }
            let elapsed = CFAbsoluteTimeGetCurrent() - firstClaudeTraceFinishedAt
            let remaining = self.secondProbeDelaySeconds - elapsed
            if remaining > 0.05 {
                try? await Task.sleep(nanoseconds: UInt64(remaining * 1_000_000_000))
            }
            guard !Task.isCancelled, let target = ProbeConstants.claudeTraceTargets.first else { return nil }
            return await self.fetchSingleTrace(target: target, session: session, timeout: 5.0)
        }()

        // Collect Stage 1 & Stage 2 results
        let dependencyResults = await dependenciesTask
        let officialStatusResult = await officialStatusTask
        let ipInfoData = await ipInfoTask
        let cnDirectResult = await cnDirectTask
        let localEnv = await localEnvTask
        let socketAudit = await socketAuditTask
        let digMyaddr = await digMyaddrTask
        let digAkahelp = await digAkahelpTask
        let digClaudeA = await digClaudeATask
        let digClaudeAAAA = await digClaudeAAAATask
        let ipv6Literal = await ipv6LiteralTask
        let stunResult = await stunTask
        let aRecordDNSResult = await aRecordDNSTask

        let openAITraceResults = await openAITracesTask
        let googleAnchorResults = await googleAnchorsTask
        let riskResult = await riskFetchTask
        let ptrOutput = await ptrTask
        let secondClaudeProbe = await secondClaudeProbeTask
        guard !Task.isCancelled else { return cancelledReport(trigger, context) }

        let txtECSParsed = ProbeParsers.parseDNSTXTECS(
            myaddrOutput: digMyaddr.successfulOutput ?? "",
            akahelpOutput: digAkahelp.successfulOutput ?? ""
        )

        // =========================================================================
        // STAGE 2b: Batch GeoIP lookup for DNS resolvers, leaked ECS, and divergent UDP IP
        // =========================================================================

        var ipsNeedingGeoIP: [String] = []
        var seenGeoIPs = Set<String>()
        func addGeoCandidate(_ ip: String?) {
            guard let ip, !ip.contains("%"), !ip.utf8.contains(0),
                  IPAddressValidator.isPublicIP(ip), seenGeoIPs.insert(ip).inserted else { return }
            ipsNeedingGeoIP.append(ip)
        }

        for ip in txtECSParsed.allResolverIPs { addGeoCandidate(ip) }
        for ip in txtECSParsed.leakedECSIPs { addGeoCandidate(ip) }
        for ip in aRecordDNSResult.servers.prefix(3) { addGeoCandidate(ip) }
        if let udpIP = stunResult.publicIPv4, udpIP != primaryEgressIPv4 {
            addGeoCandidate(udpIP)
        }

        let geoMap = await fetchBatchGeoIP(ips: ipsNeedingGeoIP, session: session)
        guard !Task.isCancelled else { return cancelledReport(trigger, context) }

        // =========================================================================
        // Assemble IPSnapshot & All 22 CheckItemResults
        // =========================================================================

        let ptrHostname = ptrOutput?.successfulOutput.flatMap(ProbeParsers.parsePTRHostname)
        let riskConsensus = riskResult.consensus
        let effectiveRisk = riskConsensus.effectiveRisk

        let matchedIPInfo: IPInfoData? = {
            guard let info = ipInfoData, let egress = primaryEgressIPv4, info.ip == egress else {
                return nil
            }
            return info
        }()

        let traceCountry: String? = matchingTraces.lazy.compactMap(\.loc).first
        let riskCountry: String? = riskConsensus.primary?.countryCode ?? riskConsensus.proxyCheck?.countryCode
        let fallbackCountry: String? = matchedIPInfo?.country ?? riskResult.geoFallback?.countryCode
        let effectiveCountryCode: String? = (traceCountry ?? riskCountry ?? fallbackCountry)?.uppercased()

        let isRestrictedRegion = effectiveCountryCode.map {
            ProbeConstants.restrictedCountryCodes.contains($0)
        } ?? false

        let effectiveIPv6: String? = {
            if let trace = ipv6Literal.trace, trace.isIPv6 {
                return trace.ip
            }
            if let trace = claudeMainProbe?.trace, trace.isIPv6 {
                return trace.ip
            }
            return nil
        }()

        let trustEvaluation = RiskConsensusEvaluator.evaluateTrustScore(
            consensus: riskConsensus,
            isRestricted: isRestrictedRegion,
            countryCode: effectiveCountryCode,
            latencyMs: riskResult.latencyMs
        )
        let ipTypeCheck = RiskConsensusEvaluator.evaluateIPType(
            consensus: riskConsensus,
            ptrHostname: ptrHostname
        )
        let ipTypeLabel: String? = (effectiveRisk == nil) ? nil : ipTypeCheck.value

        let rawSourceParts: [String] = {
            var parts: [String] = []
            if let egressProbe { parts.append("\(egressProbe.target.host)/cdn-cgi/trace") }
            if let primarySource = riskConsensus.primary?.source { parts.append(primarySource) }
            if let proxySource = riskConsensus.proxyCheck?.source { parts.append(proxySource) }
            if riskConsensus.ipPure != nil { parts.append("my.ippure.com") }
            if riskConsensus.blackboxIsProxy != nil { parts.append("blackbox.ipinfo.app") }
            if matchedIPInfo != nil { parts.append("ipinfo.io") }
            return parts
        }()

        let primary = riskConsensus.primary
        let secondary = riskConsensus.proxyCheck
        let fallback = riskResult.geoFallback
        let asn: String? = primary?.asn ?? secondary?.asn ?? matchedIPInfo?.asn ?? fallback?.asn
        let primaryOrg: String? = primary?.asOrganization ?? primary?.companyName
        let secondaryOrg: String? = secondary?.asOrganization ?? secondary?.companyName
        let organization: String? = primaryOrg ?? secondaryOrg ?? matchedIPInfo?.orgName ?? fallback?.isp
        let country: String? = primary?.country ?? secondary?.country ?? fallback?.country ?? effectiveCountryCode
        let region: String? = matchedIPInfo?.region ?? primary?.region ?? secondary?.region ?? fallback?.region
        let city: String? = matchedIPInfo?.city ?? primary?.city ?? secondary?.city ?? fallback?.city
        let timezone: String? = matchedIPInfo?.timezone ?? primary?.timezone ?? secondary?.timezone ?? fallback?.timezone

        let snapshot = IPSnapshot(
            ipv4: primaryEgressIPv4,
            ipv6: effectiveIPv6,
            asn: asn,
            org: organization,
            country: country,
            countryCode: effectiveCountryCode,
            region: region,
            city: city,
            timezone: timezone,
            cloudflareColo: matchingTraces.compactMap(\.colo).first,
            ipType: ipTypeLabel,
            riskScore: trustEvaluation.effectiveScore,
            riskLabel: trustEvaluation.effectiveLabel,
            rawSource: rawSourceParts.isEmpty ? nil : rawSourceParts.joined(separator: " + "),
            mainSiteIPv4Verified: primaryEgressIPv4 != nil && claudeMainProbe?.trace?.ip == primaryEgressIPv4,
            mainSiteRetestIPv4: secondClaudeProbe?.trace.flatMap { $0.isIPv4 ? $0.ip : nil },
            mainSiteRetestCountryCode: secondClaudeProbe?.trace?.loc
        )

        let matchesBaseline = StabilityReport.computeMatchesBaseline(
            currentIP: snapshot.ipv4,
            baselineIP: normalizedBaseline,
            additionalBaselineIPs: additionalBaselineIPs
        )
        let matchesAllowedCountry = StabilityReport.computeMatchesAllowedCountry(
            countryCode: effectiveCountryCode,
            allowedCountryCodes: allowedCountryCodes
        )
        let ipChangedFromPrevious = StabilityReport.computeIPChange(
            currentIP: snapshot.ipv4,
            previousIP: normalizedPrevious
        )

        // Build all 22 checks in exact PROBE_SPEC order
        var checks: [CheckItemResult] = []
        checks.reserveCapacity(22)

        // --- Category 1: .ipIdentity (6 checks) ---
        checks.append(buildClaudeExitCheck(
            mainProbe: claudeMainProbe,
            isRestrictedRegion: claudeMainProbe?.trace?.loc.map(ProbeConstants.restrictedCountryCodes.contains) ?? false
        ))
        checks.append(buildStabilityBaselineCheck(
            primaryIP: primaryEgressIPv4,
            secondProbe: secondClaudeProbe,
            baselineIP: normalizedBaseline,
            additionalBaselineIPs: additionalBaselineIPs,
            allowedCountryCodes: allowedCountryCodes,
            countryCode: effectiveCountryCode,
            previousIP: normalizedPrevious,
            matchesBaseline: matchesBaseline,
            matchesAllowedCountry: matchesAllowedCountry,
            ipChangedFromPrevious: ipChangedFromPrevious
        ))
        checks.append(buildSplitConsistencyCheck(
            traceResults: traceResults,
            ipInfoData: ipInfoData,
            primaryIP: primaryEgressIPv4
        ))
        checks.append(buildMultiServiceAnchorsCheck(
            openAIResults: openAITraceResults,
            googleResults: googleAnchorResults,
            claudeIP: primaryEgressIPv4,
            allowedCountryCodes: allowedCountryCodes
        ))
        checks.append(buildGeoASNCheck(
            snapshot: snapshot,
            ptrHostname: ptrHostname,
            riskResult: riskResult,
            matchedIPInfo: matchedIPInfo
        ))
        checks.append(buildCNDirectRefCheck(
            cnDirect: cnDirectResult,
            claudeIP: primaryEgressIPv4
        ))

        // --- Category 2: .reputation (4 checks) ---
        checks.append(buildRegionSupportCheck(
            primaryIP: primaryEgressIPv4,
            countryCode: effectiveCountryCode,
            countryName: snapshot.country,
            isRestricted: isRestrictedRegion,
            allowedCountryCodes: allowedCountryCodes,
            matchesAllowedCountry: matchesAllowedCountry
        ))
        checks.append(trustEvaluation.check)
        checks.append(ipTypeCheck)
        checks.append(RiskConsensusEvaluator.evaluateSecurityFlags(consensus: riskConsensus))

        // --- Category 3: .dnsAndLeak (4 checks) ---
        checks.append(buildDNSTXTECSCheck(
            parsed: txtECSParsed,
            geoMap: geoMap,
            claudeCountryCode: effectiveCountryCode,
            claudeIP: primaryEgressIPv4,
            latencyMs: max(digMyaddr.durationMs, digAkahelp.durationMs)
        ))
        checks.append(buildDNSARecordLeakCheck(
            aRecordResult: aRecordDNSResult,
            geoMap: geoMap,
            claudeCountryCode: effectiveCountryCode
        ))
        checks.append(buildIPv6LeakCheck(
            ipv6Literal: ipv6Literal,
            digAAAAOutput: digClaudeAAAA.successfulOutput,
            localEnv: localEnv
        ))
        checks.append(buildUDPSTUNCheck(
            stunResult: stunResult,
            claudeIP: primaryEgressIPv4,
            traceHost: egressProbe?.target.host,
            geoMap: geoMap
        ))

        // --- Category 4: .claudeReachability (3 checks) ---
        checks.append(buildClaudeCoreLatencyCheck(traceResults: traceResults))
        checks.append(DependencyCheckEvaluator.evaluate(
            results: dependencyResults,
            ignoreStripeDependencyWarning: context.ignoreStripeDependencyWarning
        ))
        checks.append(buildOfficialStatusCheck(result: officialStatusResult))

        // --- Category 5: .localEnv (5 checks) ---
        checks.append(buildSystemProxyCheck(proxy: localEnv.systemProxy))
        checks.append(buildProxyProcessesCheck(conflicts: localEnv.proxyConflicts, complete: localEnv.processScanComplete))
        checks.append(buildProcessSocketAuditCheck(audit: socketAudit))
        checks.append(buildGatewayDNSCheck(
            localEnv: localEnv,
            digClaudeAOutput: digClaudeA.successfulOutput ?? "",
            digLatencyMs: digClaudeA.durationMs
        ))
        checks.append(buildTimezoneLocaleCheck(
            localEnv: localEnv,
            exitTimezoneID: snapshot.timezone
        ))

        let (verdict, summary) = VerdictEvaluator.evaluate(
            checks: checks,
            snapshot: snapshot,
            matchesBaseline: matchesBaseline,
            ipChangedFromPrevious: ipChangedFromPrevious
        )

        let totalDurationMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - overallStart) * 1000).rounded()))
        AppLogger.probe.info(
            "Full check completed: trigger=\(trigger.rawValue, privacy: .public) verdict=\(verdict.rawValue, privacy: .public) durationMs=\(totalDurationMs)"
        )

        return StabilityReport(
            timestamp: Date(),
            egressObservedAt: secondClaudeProbe?.trace?.isIPv4 == true ? secondClaudeProbe?.observedAt : egressObservedAt,
            trigger: trigger,
            snapshot: snapshot,
            checks: checks,
            overallVerdict: verdict,
            summary: summary,
            baselineIP: normalizedBaseline,
            additionalBaselineIPs: additionalBaselineIPs,
            previousIP: normalizedPrevious,
            ipChangedFromPrevious: ipChangedFromPrevious,
            matchesBaseline: matchesBaseline,
            durationMs: totalDurationMs
        )
    }

    // MARK: - Ephemeral URLSession Factory

    private func makeEphemeralSession(
        timeout: TimeInterval,
        delegate: any URLSessionDelegate = FullProbeDelegate()
    ) -> URLSession {
        let config = sessionConfigurationProvider()
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.httpShouldSetCookies = false
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout + 2.0
        config.httpAdditionalHeaders = [
            "User-Agent": ProbeConstants.userAgent
        ]
        return URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    // MARK: - Network Probe Helpers

    private func fetchAllClaudeTraces(session: URLSession) async -> [TraceProbeOutcome] {
        await fetchTraceTargets(ProbeConstants.claudeTraceTargets, session: session, timeout: 7.0)
    }

    private func fetchOpenAITraces(session: URLSession) async -> [TraceProbeOutcome] {
        await fetchTraceTargets(ProbeConstants.openAITraceTargets, session: session, timeout: 6.0)
    }

    private func fetchTraceTargets(
        _ targets: [ProbeConstants.TraceTarget],
        session: URLSession,
        timeout: TimeInterval
    ) async -> [TraceProbeOutcome] {
        await withTaskGroup(of: TraceProbeOutcome.self) { group in
            for (index, target) in targets.enumerated() {
                group.addTask {
                    await self.fetchSingleTrace(index: index, target: target, session: session, timeout: timeout)
                }
            }
            var outcomes: [TraceProbeOutcome] = []
            outcomes.reserveCapacity(targets.count)
            for await outcome in group {
                outcomes.append(outcome)
            }
            return outcomes.sorted { $0.index < $1.index }
        }
    }

    private func checkGoogleAnchors(session: URLSession) async -> [GoogleAnchorOutcome] {
        await withTaskGroup(of: GoogleAnchorOutcome.self) { group in
            for (index, target) in ProbeConstants.googleAnchorTargets.enumerated() {
                group.addTask {
                    guard !Task.isCancelled, let url = URL(string: target.urlString) else {
                        return GoogleAnchorOutcome(
                            index: index,
                            target: target,
                            isHealthy: false,
                            isGeoBlocked: false,
                            statusCode: nil,
                            latencyMs: nil,
                            errorDescription: Task.isCancelled ? L10n.text("error.cancelled") : L10n.text("error.url")
                        )
                    }
                    var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 7.5)
                    request.httpMethod = "HEAD"
                    let start = CFAbsoluteTimeGetCurrent()
                    do {
                        let (_, response) = try await session.probeData(for: request, limit: .headers)
                        let latencyMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
                        if let http = response as? HTTPURLResponse {
                            let location = http.value(forHTTPHeaderField: "Location")
                            let geoBlocked = ProbeParsers.isGoogleGeoBlocked(
                                statusCode: http.statusCode,
                                locationHeader: location
                            )
                            let healthy = !geoBlocked && (200..<500).contains(http.statusCode)
                            let err: String?
                            if geoBlocked {
                                err = L10n.text("error.region", http.statusCode)
                            } else if !healthy {
                                err = "HTTP \(http.statusCode)"
                            } else {
                                err = nil
                            }
                            return GoogleAnchorOutcome(
                                index: index,
                                target: target,
                                isHealthy: healthy,
                                isGeoBlocked: geoBlocked,
                                statusCode: http.statusCode,
                                latencyMs: latencyMs,
                                errorDescription: err
                            )
                        }
                        return GoogleAnchorOutcome(
                            index: index,
                            target: target,
                            isHealthy: false,
                            isGeoBlocked: false,
                            statusCode: nil,
                            latencyMs: latencyMs,
                            errorDescription: L10n.text("error.http")
                        )
                    } catch {
                        let latencyMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
                        return GoogleAnchorOutcome(
                            index: index,
                            target: target,
                            isHealthy: false,
                            isGeoBlocked: false,
                            statusCode: nil,
                            latencyMs: latencyMs,
                            errorDescription: self.conciseError(error)
                        )
                    }
                }
            }
            var outcomes: [GoogleAnchorOutcome] = []
            outcomes.reserveCapacity(ProbeConstants.googleAnchorTargets.count)
            for await outcome in group {
                outcomes.append(outcome)
            }
            return outcomes.sorted { $0.index < $1.index }
        }
    }

    private func fetchSingleTrace(
        index: Int = 0,
        target: ProbeConstants.TraceTarget,
        session: URLSession,
        timeout: TimeInterval
    ) async -> TraceProbeOutcome {
        guard !Task.isCancelled, let url = URL(string: target.urlString) else {
            return TraceProbeOutcome(
                index: index,
                target: target,
                trace: nil,
                statusCode: nil,
                latencyMs: nil,
                errorDescription: Task.isCancelled ? L10n.text("error.cancelled") : L10n.text("error.url")
            )
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
        request.httpMethod = "GET"
        let start = CFAbsoluteTimeGetCurrent()
        do {
            let (data, response) = try await session.probeData(for: request, limit: .trace)
            let latencyMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
            let statusCode = (response as? HTTPURLResponse)?.statusCode
            guard let statusCode, (200..<300).contains(statusCode),
                  let text = String(data: data, encoding: .utf8),
                  let trace = CloudflareTrace.parse(text) else {
                return TraceProbeOutcome(
                    index: index,
                    target: target,
                    trace: nil,
                    statusCode: statusCode,
                    latencyMs: latencyMs,
                    errorDescription: statusCode.map { (200..<300).contains($0) ? L10n.text("error.parse") : "HTTP \($0)" } ?? L10n.text("error.parse")
                )
            }
            return TraceProbeOutcome(index: index, target: target, trace: trace, statusCode: statusCode, latencyMs: latencyMs, errorDescription: nil)
        } catch {
            let latencyMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
            return TraceProbeOutcome(index: index, target: target, trace: nil, statusCode: nil, latencyMs: latencyMs, errorDescription: conciseError(error))
        }
    }

    private func checkDependencies(
        session: URLSession,
        paymentTimeout: TimeInterval = 7.5,
        onlyCoreHosts: Set<String>? = nil
    ) async -> [DependencyProbeOutcome] {
        await withTaskGroup(of: DependencyProbeOutcome.self) { group in
            for (index, target) in ProbeConstants.claudeDependencyTargets.enumerated() {
                if let onlyCoreHosts, target.isPayment || !onlyCoreHosts.contains(target.host) { continue }
                let effectiveTimeout = target.isPayment ? paymentTimeout : 7.5
                group.addTask {
                    guard !Task.isCancelled, let url = URL(string: target.urlString) else {
                        return DependencyProbeOutcome(
                            index: index,
                            target: target,
                            isHealthy: false,
                            statusCode: nil,
                            latencyMs: nil,
                            errorDescription: Task.isCancelled ? L10n.text("error.cancelled") : L10n.text("error.url")
                        )
                    }
                    var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: effectiveTimeout)
                    request.httpMethod = "HEAD"
                    let start = CFAbsoluteTimeGetCurrent()
                    do {
                        let (_, response) = try await session.probeData(for: request, limit: .headers)
                        let latencyMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
                        if let http = response as? HTTPURLResponse {
                            let healthy = (200..<500).contains(http.statusCode)
                            return DependencyProbeOutcome(
                                index: index,
                                target: target,
                                isHealthy: healthy,
                                statusCode: http.statusCode,
                                latencyMs: latencyMs,
                                errorDescription: healthy ? nil : "HTTP \(http.statusCode)"
                            )
                        }
                        return DependencyProbeOutcome(index: index, target: target, isHealthy: false, statusCode: nil, latencyMs: latencyMs, errorDescription: L10n.text("error.http"))
                    } catch {
                        let latencyMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
                        return DependencyProbeOutcome(index: index, target: target, isHealthy: false, statusCode: nil, latencyMs: latencyMs, errorDescription: self.conciseError(error))
                    }
                }
            }
            var outcomes: [DependencyProbeOutcome] = []
            outcomes.reserveCapacity(ProbeConstants.claudeDependencyTargets.count)
            for await outcome in group {
                outcomes.append(outcome)
            }
            return outcomes.sorted { $0.index < $1.index }
        }
    }

    private func fetchOfficialStatus(session: URLSession) async -> OfficialStatusFetchResult {
        guard !Task.isCancelled else { return OfficialStatusFetchResult(info: nil, latencyMs: nil) }
        if let url = URL(string: ProbeConstants.statusClaudeURL) {
            let start = CFAbsoluteTimeGetCurrent()
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 5.0)
            req.setValue("application/json", forHTTPHeaderField: "Accept")
            if let (data, resp) = try? await session.probeData(for: req, limit: .status),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let parsed = ProbeParsers.parseStatusClaude(data) {
                let ms = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
                return OfficialStatusFetchResult(info: parsed, latencyMs: ms)
            }
        }
        guard !Task.isCancelled else { return OfficialStatusFetchResult(info: nil, latencyMs: nil) }
        if let url = URL(string: ProbeConstants.statusNetCoffeeFallbackURL) {
            let start = CFAbsoluteTimeGetCurrent()
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 5.0)
            req.setValue("application/json", forHTTPHeaderField: "Accept")
            if let (data, resp) = try? await session.probeData(for: req, limit: .status),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let parsed = ProbeParsers.parseNetCoffeeStatus(data) {
                let ms = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
                return OfficialStatusFetchResult(info: parsed, latencyMs: ms)
            }
        }
        return OfficialStatusFetchResult(info: nil, latencyMs: nil)
    }

    private func fetchIPInfo(session: URLSession) async -> IPInfoData? {
        guard !Task.isCancelled, let url = URL(string: ProbeConstants.ipInfoURL) else { return nil }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 6.0)
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        guard let (data, resp) = try? await session.probeData(for: req, limit: .json),
              let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            return nil
        }
        return ProbeParsers.parseIPInfo(data)
    }

    private func fetchCNDirectRef(session: URLSession) async -> CNDirectResult {
        let candidates: [(String, String)] = [
            ("myip.ipip.net", ProbeConstants.cnDirectPrimaryURL),
            ("2026.ip138.com", ProbeConstants.cnDirectFallbackURL)
        ]
        for (label, urlStr) in candidates {
            guard !Task.isCancelled, let url = URL(string: urlStr) else { continue }
            let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 4.0)
            let start = CFAbsoluteTimeGetCurrent()
            if let (data, resp) = try? await session.probeData(for: req, limit: .text),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .ascii),
               let ip = IPAddressValidator.extractFirstIPv4(from: text) {
                let ms = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
                return CNDirectResult(ip: ip, source: label, latencyMs: ms)
            }
        }
        return CNDirectResult(ip: nil, source: nil, latencyMs: nil)
    }

    /// Query only the primary source. Full checks add secondary sources and their caches separately.
    private func fetchPrimaryRisk(for ip: String, session: URLSession) async -> IPRiskInfo? {
        guard !Task.isCancelled, IPAddressValidator.isValidIPv4(ip),
              let url = URL(string: "https://ip.net.coffee/api/iprisk/\(ip)") else { return nil }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 8.0)
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        guard let (data, response) = try? await session.probeData(for: req, limit: .json),
              let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else { return nil }
        return ProbeParsers.parseNetCoffeeRisk(data, expectedIP: ip)
    }

    private func fetchRiskAndGeoFallback(for ip: String, session: URLSession) async -> RiskFetchResult {
        guard !Task.isCancelled else {
            return RiskFetchResult(consensus: RiskConsensusResult(), geoFallback: nil, latencyMs: nil)
        }
        let encodedIP = ip.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? ip
        let overallStart = CFAbsoluteTimeGetCurrent()

        // 1. Primary: ip.net.coffee/api/iprisk/{ip}
        let primary = await fetchPrimaryRisk(for: ip, session: session)
        let primaryLatencyMs = primary == nil ? nil : max(1, Int(((CFAbsoluteTimeGetCurrent() - overallStart) * 1000).rounded()))

        // Fast path: primary succeeded and is completely clean (zero cross-check signals)
        if !RiskConsensusEvaluator.needsCrossVerification(primary) {
            return RiskFetchResult(
                consensus: RiskConsensusResult(primary: primary),
                geoFallback: nil,
                latencyMs: primaryLatencyMs
            )
        }

        guard !Task.isCancelled else {
            return RiskFetchResult(consensus: RiskConsensusResult(primary: primary), geoFallback: nil, latencyMs: primaryLatencyMs)
        }

        // 2. On-demand concurrent cross-verification (cached 30 min per IP)
        async let proxyCheckTask = fetchProxyCheckCached(for: ip, encodedIP: encodedIP, session: session)
        async let ipPureTask = fetchIPPureCached(expectedIP: ip, session: session)

        let proxyCheck = await proxyCheckTask
        let ipPure = await ipPureTask

        var blackboxIsProxy: Bool?
        if proxyCheck?.isProxy == nil && !Task.isCancelled {
            blackboxIsProxy = await fetchBlackboxCached(for: ip, encodedIP: encodedIP, session: session)
        }

        let consensus = RiskConsensusResult(
            primary: primary,
            proxyCheck: proxyCheck,
            ipPure: ipPure,
            blackboxIsProxy: blackboxIsProxy
        )

        if primary?.countryCode != nil || proxyCheck?.countryCode != nil {
            let totalMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - overallStart) * 1000).rounded()))
            return RiskFetchResult(
                consensus: consensus,
                geoFallback: nil,
                latencyMs: totalMs
            )
        }

        // 3. Geo/basic attributes fallback via HTTPS (ipwho.is -> api.ip.sb)
        guard !Task.isCancelled else {
            return RiskFetchResult(consensus: consensus, geoFallback: nil, latencyMs: nil)
        }
        if let url = URL(string: "https://ipwho.is/\(encodedIP)") {
            let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 6.0)
            if let (data, resp) = try? await session.probeData(for: req, limit: .json),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let geo = ProbeParsers.parseIPWhoIs(data, expectedIP: ip), geo.countryCode != nil {
                let totalMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - overallStart) * 1000).rounded()))
                return RiskFetchResult(consensus: consensus, geoFallback: geo, latencyMs: totalMs)
            }
        }

        guard !Task.isCancelled else {
            return RiskFetchResult(consensus: consensus, geoFallback: nil, latencyMs: nil)
        }
        if let url = URL(string: "https://api.ip.sb/geoip/\(encodedIP)") {
            let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 6.0)
            if let (data, resp) = try? await session.probeData(for: req, limit: .json),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let geo = ProbeParsers.parseIPSB(data, expectedIP: ip) {
                let totalMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - overallStart) * 1000).rounded()))
                return RiskFetchResult(consensus: consensus, geoFallback: geo, latencyMs: totalMs)
            }
        }

        return RiskFetchResult(consensus: consensus, geoFallback: nil, latencyMs: nil)
    }

    private func fetchProxyCheckCached(
        for ip: String,
        encodedIP: String,
        session: URLSession
    ) async -> IPRiskInfo? {
        if let cached = await secondaryRiskCache.proxyCheck(for: ip) {
            return cached
        }
        if await secondaryRiskCache.isProxyCheckRateLimited() {
            AppLogger.probe.debug("Skipping proxycheck.io during 30m rate-limit cooldown")
            return nil
        }
        guard !Task.isCancelled,
              let url = URL(string: "https://proxycheck.io/v2/\(encodedIP)?vpn=1&asn=1&risk=1") else {
            return nil
        }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 6.0)
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let (data, resp) = try? await session.probeData(for: req, limit: .json),
           let http = resp as? HTTPURLResponse {
            if http.statusCode == 429 || ProbeParsers.isProxyCheckRateLimited(data) {
                await secondaryRiskCache.recordProxyCheckRateLimited()
                AppLogger.probe.warning("proxycheck.io rate-limited (HTTP \(http.statusCode)); entering 30m cooldown")
                return nil
            }
            if (200..<300).contains(http.statusCode),
               let parsed = ProbeParsers.parseProxyCheck(data, requestedIP: ip) {
                await secondaryRiskCache.storeProxyCheck(parsed, for: ip)
                return parsed
            }
        }
        return nil
    }

    private func fetchIPPureCached(
        expectedIP: String,
        session: URLSession
    ) async -> IPPureInfo? {
        if let cached = await secondaryRiskCache.ipPure(for: expectedIP) {
            return cached
        }
        guard !Task.isCancelled, let url = URL(string: ProbeConstants.ipPureInfoURL) else {
            return nil
        }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 5.0)
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let (data, resp) = try? await session.probeData(for: req, limit: .json),
           let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
           let parsed = ProbeParsers.parseIPPure(data, expectedIP: expectedIP) {
            await secondaryRiskCache.storeIPPure(parsed, for: expectedIP)
            return parsed
        }
        return nil
    }

    private func fetchBlackboxCached(
        for ip: String,
        encodedIP: String,
        session: URLSession
    ) async -> Bool? {
        if let cached = await secondaryRiskCache.blackbox(for: ip) {
            return cached
        }
        guard !Task.isCancelled,
              let url = URL(string: "\(ProbeConstants.blackboxLookupBaseURL)\(encodedIP)") else {
            return nil
        }
        let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 4.0)
        if let (data, resp) = try? await session.probeData(for: req, limit: .text),
           let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
           let text = String(data: data, encoding: .utf8),
           let isProxy = ProbeParsers.parseBlackboxLookup(text) {
            await secondaryRiskCache.storeBlackbox(isProxy, for: ip)
            return isProxy
        }
        return nil
    }

    private func probeIPv6LiteralTrace(session: URLSession) async -> IPv6LiteralOutcome {
        guard !Task.isCancelled, let url = URL(string: ProbeConstants.ipv6LiteralTraceURL) else {
            return IPv6LiteralOutcome(trace: nil, latencyMs: 0)
        }
        let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 3.0)
        let start = CFAbsoluteTimeGetCurrent()
        do {
            let (data, resp) = try await session.probeData(for: req, limit: .trace)
            let ms = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
            guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let text = String(data: data, encoding: .utf8),
                  let trace = CloudflareTrace.parse(text),
                  trace.isIPv6 else {
                return IPv6LiteralOutcome(trace: nil, latencyMs: ms)
            }
            return IPv6LiteralOutcome(trace: trace, latencyMs: ms)
        } catch {
            let ms = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
            return IPv6LiteralOutcome(trace: nil, latencyMs: ms)
        }
    }

    /// Concurrently triggers both DNS leak pixel URLs and immediately chains the poll pipeline
    /// so slow dependency checks never delay A-record DNS polling.
    private func runARecordDNSLeakPipeline(
        token: String,
        triggerSession: URLSession,
        pollSession: URLSession
    ) async -> ARecordDNSLeakOutcome {
        guard !Task.isCancelled else {
            return ARecordDNSLeakOutcome(servers: [], latencyMs: nil, apiFailed: true)
        }
        let triggeredAt = await triggerARecordDNSLeak(token: token, session: triggerSession)
        guard !Task.isCancelled else {
            return ARecordDNSLeakOutcome(servers: [], latencyMs: nil, apiFailed: true)
        }
        return await pollARecordDNSLeak(
            token: token,
            triggeredAt: triggeredAt,
            session: pollSession
        )
    }

    private func triggerARecordDNSLeak(token: String, session: URLSession) async -> CFAbsoluteTime {
        let urls = [
            "https://\(token)-1.d.ip.net.coffee/pixel.gif",
            "https://\(token)-2.d.ip.net.coffee/pixel.gif"
        ]
        await withTaskGroup(of: Void.self) { group in
            for urlStr in urls {
                guard let url = URL(string: urlStr) else { continue }
                group.addTask {
                    let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 2.5)
                    _ = try? await session.probeData(for: req, limit: .headers)
                }
            }
        }
        return CFAbsoluteTimeGetCurrent()
    }

    private func pollARecordDNSLeak(
        token: String,
        triggeredAt: CFAbsoluteTime,
        session: URLSession
    ) async -> ARecordDNSLeakOutcome {
        let elapsed = CFAbsoluteTimeGetCurrent() - triggeredAt
        let remainingWait = dnsLeakPollDelaySeconds - elapsed
        if remainingWait > 0.05 {
            try? await Task.sleep(nanoseconds: UInt64(remainingWait * 1_000_000_000))
        }
        guard !Task.isCancelled,
              let url = URL(string: "https://ip.net.coffee/api/dns/result/\(token)") else {
            return ARecordDNSLeakOutcome(servers: [], latencyMs: nil, apiFailed: true)
        }

        let pollStart = CFAbsoluteTimeGetCurrent()
        var lastFailed = true

        for attempt in 0..<2 {
            guard !Task.isCancelled else { break }
            if attempt > 0 && dnsLeakPollDelaySeconds > 0 {
                try? await Task.sleep(nanoseconds: UInt64(dnsLeakPollDelaySeconds * 1_000_000_000))
                guard !Task.isCancelled else { break }
            }
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 4.0)
            req.setValue("application/json", forHTTPHeaderField: "Accept")
            if let (data, resp) = try? await session.probeData(for: req, limit: .json),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let payload = ProbeParsers.parseDNSLeakResult(data),
               payload.token == nil || payload.token == token {
                lastFailed = false
                if !payload.dnsServers.isEmpty {
                    let ms = max(1, Int(((CFAbsoluteTimeGetCurrent() - pollStart) * 1000).rounded()))
                    return ARecordDNSLeakOutcome(servers: payload.dnsServers, latencyMs: ms, apiFailed: false)
                }
            }
        }

        let ms = max(1, Int(((CFAbsoluteTimeGetCurrent() - pollStart) * 1000).rounded()))
        return ARecordDNSLeakOutcome(servers: [], latencyMs: ms, apiFailed: lastFailed)
    }

    static let maxConcurrentGeoLookups = 4

    private func fetchBatchGeoIP(ips: [String], session: URLSession) async -> [String: GeoIPInfo] {
        guard !Task.isCancelled, !ips.isEmpty else { return [:] }
        var result: [String: GeoIPInfo] = [:]

        let ipv4List = ips.filter { IPAddressValidator.isValidIPv4($0) }
        if !ipv4List.isEmpty {
            var comps = URLComponents(string: "https://ip.net.coffee/api/geoip-batch")
            comps?.queryItems = [URLQueryItem(name: "ips", value: ipv4List.joined(separator: ","))]
            if let url = comps?.url {
                var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 5.0)
                req.setValue("application/json", forHTTPHeaderField: "Accept")
                if let (data, resp) = try? await session.probeData(for: req, limit: .json),
                   let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                    let parsed = ProbeParsers.parseGeoIPBatch(data)
                    for (k, v) in parsed where ipv4List.contains(k) && v.countryCode != nil {
                        result[k] = v
                    }
                }
            }
        }

        guard !Task.isCancelled else { return result }
        let missing = ips.filter { result[$0] == nil }
        guard !missing.isEmpty else { return result }
        await withTaskGroup(of: (String, GeoIPInfo?).self) { group in
            for (index, ip) in missing.enumerated() {
                // Keep a rolling window. Do not allocate a waiting task per address.
                if index >= Self.maxConcurrentGeoLookups, let (key, geo) = await group.next() {
                    result[key] = geo
                }
                guard group.addTaskUnlessCancelled(operation: {
                    (ip, await self.fetchSingleGeoIP(ip: ip, session: session))
                }) else { return }
            }
            for await (ip, geo) in group {
                result[ip] = geo
            }
        }

        return result
    }

    private func fetchSingleGeoIP(ip: String, session: URLSession) async -> GeoIPInfo? {
        guard !Task.isCancelled else { return nil }
        let encoded = ip.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? ip
        if let url = URL(string: "https://ip.net.coffee/api/geoip/\(encoded)") {
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 5.0)
            req.setValue("application/json", forHTTPHeaderField: "Accept")
            if let (data, resp) = try? await session.probeData(for: req, limit: .json),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let geo = ProbeParsers.parseGeoIPSingle(data, expectedIP: ip), geo.countryCode != nil {
                return geo
            }
        }
        guard !Task.isCancelled else { return nil }
        if let url = URL(string: "https://ipwho.is/\(encoded)") {
            let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 5.0)
            if let (data, resp) = try? await session.probeData(for: req, limit: .json),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let geo = ProbeParsers.parseIPWhoIs(data, expectedIP: ip), geo.countryCode != nil {
                return geo
            }
        }
        return nil
    }

    // MARK: - Formatting & Utility Helpers

    private func generateRandomToken(length: Int) -> String {
        let chars = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        var result = ""
        result.reserveCapacity(length)
        for _ in 0..<length {
            if let ch = chars.randomElement() {
                result.append(ch)
            }
        }
        return result
    }

    private func conciseError(_ error: Error) -> String {
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain {
            switch nsError.code {
            case NSURLErrorTimedOut:
                return L10n.text("error.requestTimeout")
            case NSURLErrorNotConnectedToInternet:
                return L10n.text("error.offline")
            case NSURLErrorCannotFindHost:
                return L10n.text("error.host")
            case NSURLErrorCannotConnectToHost:
                return L10n.text("error.connect")
            case NSURLErrorSecureConnectionFailed, NSURLErrorServerCertificateUntrusted:
                return L10n.text("error.tls", nsError.code)
            case NSURLErrorNetworkConnectionLost:
                return L10n.text("error.reset")
            case NSURLErrorCancelled:
                return L10n.text("error.cancelled")
            default:
                return L10n.text("error.network", nsError.code)
            }
        }
        return L10n.text("error.request", nsError.code)
    }
}

extension StabilityProbeService: WarningRechecking {
    func recheckWarning(_ item: CheckItemResult, ipv4: String, ignoreStripe: Bool) async -> CheckItemResult? {
        guard !Task.isCancelled, IPAddressValidator.isValidIPv4(ipv4),
              let kind = WarningCheck(item) else { return nil }
        let session = makeEphemeralSession(timeout: 8)
        defer { session.invalidateAndCancel() }
        switch kind {
        case .core:
            guard var readings = item.dependencyReadings else { return nil }
            let targets = ProbeConstants.claudeDependencyTargets
            let failed = Set(item.failedCoreHosts)
            guard Set(readings.keys) == Set(targets.map(\.host)), !failed.isEmpty else { return nil }
            // Only compile-time targets are eligible. Never accept URLs from a report or note.
            let retry = await checkDependencies(session: session, onlyCoreHosts: failed)
            guard !Task.isCancelled, Set(retry.map(\.target.host)) == failed else { return nil }
            for result in retry { readings[result.target.host] = result.reading }
            let combined = targets.enumerated().compactMap { index, target in
                readings[target.host].map { DependencyProbeOutcome(index: index, target: target, reading: $0) }
            }
            return DependencyCheckEvaluator.evaluate(results: combined, ignoreStripeDependencyWarning: ignoreStripe)
        case .flags:
            // Only this source can fill the missing flags. A failed request stays incomplete.
            let primary = await fetchPrimaryRisk(for: ipv4, session: session)
            guard !Task.isCancelled else { return nil }
            return RiskConsensusEvaluator.evaluateSecurityFlags(consensus: RiskConsensusResult(primary: primary))
        }
    }
}

// MARK: - In-Flight Full-Check Coalescer

/// Prevents concurrent duplicate 22-check probe bursts when active (`appOpen`) and passive
/// (`passiveWake` / `passiveIPChange`) triggers overlap on the same policy context.
private actor FullCheckCoordinator {
    private struct Job {
        let id = UUID()
        let context: FullCheckPolicyContext
        let operation: @Sendable () async -> StabilityReport
        var consumers: [UUID: CheckedContinuation<StabilityReport?, Never>]
        var task: Task<Void, Never>?
    }

    // One foreground check and one independent guard check can run together.
    // Quick probes bypass this queue. Keep draining workers in the count because
    // a blocking STUN operation can outlive Swift cancellation.
    private let maxConcurrentChecks = 2
    private var jobs: [Job] = []

    func runOrJoin(
        context: FullCheckPolicyContext,
        operation: @escaping @Sendable () async -> StabilityReport
    ) async -> StabilityReport? {
        let consumer = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                guard !Task.isCancelled else {
                    continuation.resume(returning: nil)
                    return
                }
                if let index = jobs.firstIndex(where: { !$0.consumers.isEmpty && $0.context == context }) {
                    jobs[index].consumers[consumer] = continuation
                } else {
                    jobs.append(Job(context: context, operation: operation, consumers: [consumer: continuation]))
                    startPending()
                }
            }
        } onCancel: {
            Task { await self.cancel(consumer) }
        }
    }

    private func startPending() {
        for index in jobs.indices.prefix(maxConcurrentChecks) where jobs[index].task == nil {
            let id = jobs[index].id
            let operation = jobs[index].operation
            jobs[index].task = Task {
                let report = await operation()
                self.finish(id, report)
            }
        }
    }

    private func cancel(_ consumer: UUID) {
        guard let index = jobs.firstIndex(where: { $0.consumers[consumer] != nil }) else { return }
        jobs[index].consumers.removeValue(forKey: consumer)?.resume(returning: nil)
        guard jobs[index].consumers.isEmpty else { return }
        if let task = jobs[index].task {
            task.cancel()
        } else {
            jobs.remove(at: index)
        }
    }

    private func finish(_ id: UUID, _ report: StabilityReport) {
        guard let index = jobs.firstIndex(where: { $0.id == id }) else { return }
        let job = jobs.remove(at: index)
        for consumer in job.consumers.values { consumer.resume(returning: report) }
        startPending()
    }
}

// MARK: - Reject redirects so probes cannot leave their configured endpoints

private class NoRedirectSessionDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

private extension HTTPURLResponse {
    // Probes never request ranges. A fragment may look valid while omitting conflicting values.
    var isPartialProbeResponse: Bool {
        statusCode == 206 || value(forHTTPHeaderField: "Content-Range") != nil
    }
}

private extension URLResponse {
    // Reject truncated uncompressed bodies when the server declared a concrete byte count.
    func hasUnexpectedBodyLength(_ receivedBytes: Int) -> Bool {
        guard expectedContentLength >= 0 else { return false }
        if let http = self as? HTTPURLResponse,
           let encoding = http.value(forHTTPHeaderField: "Content-Encoding")?
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !encoding.isEmpty, encoding != "identity" {
            return false
        }
        return Int64(receivedBytes) != expectedContentLength
    }
}

private enum ProbeBodyLimit: Int {
    case headers = 0        // HEAD and DNS trigger pixels need no body.
    case trace = 4_096
    case text = 16_384
    case json = 65_536
    case status = 262_144   // Status pages may include incident histories.
}

private extension URLSession {
    func probeData(for request: URLRequest, limit: ProbeBodyLimit) async throws -> (Data, URLResponse) {
        try Task.checkCancellation()
        guard let receiver = delegate as? FullProbeDelegate else { throw URLError(.badServerResponse) }
        let task = dataTask(with: request)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                receiver.start(task, limit: limit, continuation: continuation)
            }
        } onCancel: {
            task.cancel()
            receiver.finish(task, error: CancellationError())
        }
    }
}

// Task registration and cancellation can race the session's serial callbacks.
// Only the path removing a transfer may resume its consumer.
private final class FullProbeDelegate: NoRedirectSessionDelegate, URLSessionDataDelegate, @unchecked Sendable {
    private struct Transfer: Sendable {
        let limit: Int
        let continuation: CheckedContinuation<(Data, URLResponse), Error>
        var response: URLResponse?
        var body = Data()
    }
    private let transfers = OSAllocatedUnfairLock(initialState: [Int: Transfer]())

    func start(
        _ task: URLSessionDataTask, limit: ProbeBodyLimit,
        continuation: CheckedContinuation<(Data, URLResponse), Error>
    ) {
        let registered = transfers.withLock { pending in
            guard !Task.isCancelled else { return false }
            pending[task.taskIdentifier] = Transfer(limit: limit.rawValue, continuation: continuation)
            return true
        }
        if registered {
            task.resume()
        } else {
            continuation.resume(throwing: CancellationError())
        }
    }

    func urlSession(
        _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        let id = dataTask.taskIdentifier
        let receiveBody = transfers.withLock { pending in
            guard let limit = pending[id]?.limit else { return false }
            pending[id]?.response = response
            return limit > 0 && response.expectedContentLength <= limit
                && (response as? HTTPURLResponse)?.isPartialProbeResponse != true
        }
        if !receiveBody { finish(dataTask, discardBody: true) }
        completionHandler(receiveBody ? .allow : .cancel)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let id = dataTask.taskIdentifier
        let overflow = transfers.withLock { pending in
            guard let limit = pending[id]?.limit, let count = pending[id]?.body.count else { return false }
            guard data.count <= limit - count else { return true }
            pending[id]?.body.append(data)
            return false
        }
        if overflow {
            finish(dataTask, discardBody: true)
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        finish(task, error: error)
    }

    func finish(_ task: URLSessionTask, error: Error? = nil, discardBody: Bool = false) {
        guard let transfer = transfers.withLock({ $0.removeValue(forKey: task.taskIdentifier) }) else { return }
        if let error {
            transfer.continuation.resume(throwing: error)
        } else if let response = transfer.response {
            // A rejected or truncated body still proves HTTP reachability. Never parse a valid-looking prefix.
            let truncated = !discardBody && transfer.limit > 0 && response.hasUnexpectedBodyLength(transfer.body.count)
            transfer.continuation.resume(returning: ((discardBody || truncated) ? Data() : transfer.body, response))
        } else {
            transfer.continuation.resume(throwing: URLError(.badServerResponse))
        }
    }
}

private enum QuickIPEvent: Sendable {
    case completed(Int, QuickIPOutcome)
    case wake
}

// URLSession creates a serial delegate queue. Only its callbacks touch bodies.
// Reject oversized responses before copying chunks, including when length is unknown.
private final class QuickIPDelegate: NoRedirectSessionDelegate, URLSessionDataDelegate, @unchecked Sendable {
    private static let byteLimit = 4096
    private let output: AsyncStream<QuickIPEvent>.Continuation
    private var bodies: [Int: Data] = [:]
    private var rejected: Set<Int> = []

    init(_ output: AsyncStream<QuickIPEvent>.Continuation) {
        self.output = output
    }

    // A transport may not complete promptly after cancellation. Report rejection
    // now and suppress the eventual completion so each request counts only once.
    private func reject(_ task: URLSessionDataTask) {
        guard rejected.insert(task.taskIdentifier).inserted else { return }
        bodies[task.taskIdentifier] = nil
        output.yield(.completed(task.taskIdentifier, .invalidResponse))
        task.cancel()
    }

    func urlSession(
        _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              !http.isPartialProbeResponse, response.expectedContentLength <= Self.byteLimit else {
            completionHandler(.cancel)
            reject(dataTask)
            return
        }
        bodies[dataTask.taskIdentifier] = Data()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let id = dataTask.taskIdentifier
        guard let count = bodies[id]?.count else { return }
        guard data.count <= Self.byteLimit - count else {
            reject(dataTask)
            return
        }
        bodies[id]?.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        guard !rejected.contains(task.taskIdentifier) else { return }
        let body = bodies.removeValue(forKey: task.taskIdentifier)
        guard error == nil else {
            output.yield(.completed(task.taskIdentifier, .unreachable))
            return
        }
        guard let body, task.response?.hasUnexpectedBodyLength(body.count) != true,
              let text = String(data: body, encoding: .utf8),
              let url = task.originalRequest?.url?.absoluteString,
              let endpoint = ProbeConstants.quickIPEndpoints.first(where: { $0.urlString == url }) else {
            output.yield(.completed(task.taskIdentifier, .invalidResponse))
            return
        }
        if endpoint.isTrace {
            guard let trace = CloudflareTrace.parse(text), trace.isIPv4 else {
                output.yield(.completed(task.taskIdentifier, .invalidResponse))
                return
            }
            output.yield(.completed(task.taskIdentifier, .valid(QuickIPResult(ipv4: trace.ip, colo: trace.colo, loc: trace.loc, source: endpoint.label))))
        } else {
            let ip = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard IPAddressValidator.isValidIPv4(ip), !IPAddressValidator.isPrivateOrReservedIPv4(ip) else {
                output.yield(.completed(task.taskIdentifier, .invalidResponse))
                return
            }
            output.yield(.completed(task.taskIdentifier, .valid(QuickIPResult(ipv4: ip, source: endpoint.label))))
        }
    }
}
