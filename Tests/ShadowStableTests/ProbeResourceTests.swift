import Foundation
import Testing
import os
@testable import ShadowStable

@Suite("Bounded full checks (offline)", .serialized)
struct ProbeResourceTests {
    @Test("Declared and streamed oversize bodies stop before EOF and cannot establish an outage")
    func rejectOversize() async throws {
        for mode in [ResourceFixture.Mode.declared, .overflow] {
            let fixture = ResourceFixture(mode)
            let check = fixture.start(revision: 1)
            defer { check.cancel() }
            try await fixture.wait { Set(ResourceProtocol.limits.keys).isSubset(of: $0.stopped) }
            let report = await check.value
            #expect(report.snapshot.ipv4 == nil)
            #expect(report.checks.first { $0.id == "ip.claude_exit" }?.status == .warn)
            #expect(!GuardPolicyEvaluator.isPureOfflineDisconnect(report))
            #expect(fixture.mainRequests == 1)
        }
    }

    @Test("The last consumer cancels an unfinished request and prevents stage two")
    func cancelDuringTransfer() async throws {
        let fixture = ResourceFixture(.hold)
        let early = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return await fixture.service.runFullCheck(trigger: .manualClick, context: .init())
        }
        #expect(await early.value.checks.isEmpty)
        #expect(fixture.state.withLock { $0.requests.isEmpty })

        let check = fixture.start(revision: 1)
        defer { check.cancel() }
        try await fixture.wait { $0.releases.count == 1 }
        check.cancel()
        #expect(await check.value.checks.isEmpty)
        try await fixture.wait { $0.stopped.contains("claude.ai") }
        #expect(!fixture.state.withLock { $0.requests.contains { $0.host == "chatgpt.com" } })
    }

    @Test("Cancellation during delayed probes suppresses the main-site retest and DNS poll")
    func cancelDuringDelay() async throws {
        let fixture = ResourceFixture(.complete, delay: 0.4)
        let check = fixture.start(revision: 1)
        defer { check.cancel() }
        try await fixture.wait { $0.requests.contains { $0.host == "chatgpt.com" } }
        check.cancel()
        #expect(await check.value.checks.isEmpty)
        try await Task.sleep(for: .milliseconds(500))
        #expect(fixture.mainRequests == 1)
        #expect(!fixture.state.withLock { $0.requests.contains { $0.path.hasPrefix("/api/dns/result/") } })
    }

    @Test("Both active contexts can coalesce, quick checks bypass the limit, queued cancellation does no work")
    func sharingAndConcurrency() async throws {
        let fixture = ResourceFixture(.hold)
        let first = fixture.start(revision: 1)
        defer { first.cancel() }
        try await fixture.wait { $0.releases.count == 1 }
        let second = fixture.start(revision: 2)
        defer { second.cancel() }
        try await fixture.wait { $0.releases.count == 2 }

        let shared = fixture.start(revision: 2, trigger: .passiveWake)
        let queued = fixture.start(revision: 3)
        defer { shared.cancel(); queued.cancel() }
        #expect(await fixture.service.fetchGuardQuickIP()?.ipv4 == "203.0.113.9")
        try await Task.sleep(for: .milliseconds(50))
        #expect(fixture.mainRequests == 2)
        second.cancel()
        queued.cancel()
        #expect(await second.value.checks.isEmpty)
        #expect(await queued.value.checks.isEmpty)
        #expect(!fixture.state.withLock { $0.stopped.contains("claude.ai") })

        fixture.release()
        let firstReport = await first.value
        let sharedReport = await shared.value
        // The mock sends exactly 4096 bytes including a complete, valid trace.
        #expect(firstReport.snapshot.ipv4 == "203.0.113.9")
        #expect(sharedReport.snapshot.ipv4 == "203.0.113.9")
        #expect(sharedReport.trigger == .passiveWake)
        #expect(fixture.mainRequests == 4) // Two initial probes and their retests.
    }
}

private final class ResourceFixture: Sendable {
    enum Mode: Sendable { case declared, overflow, hold, complete }

    struct State: Sendable {
        var requests = [URL]()
        var stopped = Set<String>()
        var releases = [@Sendable () -> Void]()
        var released = false
    }

    let state = OSAllocatedUnfairLock(initialState: State())
    let mode: Mode
    let service: StabilityProbeService

    init(_ mode: Mode, delay: TimeInterval = 0) {
        self.mode = mode
        service = StabilityProbeService(
            secondaryRiskCache: SecondaryRiskCache(),
            sessionConfigurationProvider: {
                let configuration = URLSessionConfiguration.ephemeral
                configuration.protocolClasses = [ResourceProtocol.self]
                return configuration
            },
            secondProbeDelaySeconds: delay, dnsLeakPollDelaySeconds: delay,
            inputs: ProbeTests.offlineInputs(ip: "203.0.113.9", complete: false)
        )
        ResourceProtocol.current.withLock { $0.fixture = self }
    }

    var mainRequests: Int {
        state.withLock { $0.requests.filter { $0.host == "claude.ai" }.count }
    }

    func start(revision: UInt64, trigger: RecordTrigger = .manualClick) -> Task<StabilityReport, Never> {
        let context = FullCheckPolicyContext(settings: AppSettings(), previousIP: nil, guardRevision: revision)
        return Task { await service.runFullCheck(trigger: trigger, context: context) }
    }

    func wait(_ condition: @Sendable (State) -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(2)
        while !state.withLock({ condition($0) }) && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(state.withLock { condition($0) })
    }

    func release() {
        let callbacks = state.withLock {
            $0.released = true
            return $0.releases
        }
        for callback in callbacks { callback() }
    }
}

private final class ResourceProtocol: URLProtocol, @unchecked Sendable {
    struct Current: Sendable { weak var fixture: ResourceFixture? }
    static let current = OSAllocatedUnfairLock(initialState: Current())
    static let limits = ["claude.ai": 4096, "myip.ipip.net": 16_384, "ipinfo.io": 65_536, "status.claude.com": 262_144]
    private let fixture = ResourceProtocol.current.withLock { $0.fixture }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let fixture, let url = request.url, let host = url.host else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        let hold = fixture.state.withLock { state in
            state.requests.append(url)
            if host == "claude.ai" && fixture.mode == .hold && !state.released {
                state.releases.append { [weak self] in self?.respond() }
                return true
            }
            return false
        }
        if hold { return }
        if let limit = Self.limits[host], fixture.mode == .declared || fixture.mode == .overflow {
            respond(oversize: limit)
        } else if host == "claude.ai" || host == "1.1.1.1" {
            respond()
        } else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
        }
    }

    private func respond(oversize limit: Int? = nil) {
        var headers = ["Content-Type": "text/plain"]
        if let limit, fixture?.mode == .declared { headers["Content-Length"] = String(limit + 1) }
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        var body = Data("ip=203.0.113.9\nloc=US\n".utf8)
        body.append(Data(repeating: 32, count: (limit == nil ? 4096 : 1024) - body.count))
        client?.urlProtocol(self, didLoad: body)
        if let limit {
            if fixture?.mode == .overflow {
                client?.urlProtocol(self, didLoad: Data(repeating: 32, count: limit + 1 - body.count))
            }
            // Deliberately no EOF. Only active rejection can stop these requests.
        } else {
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    override func stopLoading() {
        if let host = request.url?.host { fixture?.state.withLock { _ = $0.stopped.insert(host) } }
    }
}
