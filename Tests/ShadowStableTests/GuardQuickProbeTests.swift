import Foundation
import Testing
import os
@testable import ShadowStable

// Only this serialized suite installs GuardProbeProtocol, never URLProtocol.registerClass.
// Every invocation owns a separate request log, even for delayed stopLoading callbacks.
@Suite("Guard quick IP (offline)", .serialized)
struct GuardQuickProbeTests {
    private let primary = "1.1.1.1"
    private let backup = "1.0.0.1"
    private let claude = "claude.ai"
    private let plain = "ipv4.icanhazip.com"
    private let trace = "ip=203.0.113.9\nloc=US\ncolo=SJC\n"

    @Test("Healthy primary uses one fresh GET per check and dispatches through QuickIPProbing")
    func primaryOnly() async throws {
        let fixture = QuickFixture([primary: .body(trace)])
        let probe: any QuickIPProbing = fixture.probe
        for _ in 0..<2 {
            let result = try #require(await probe.fetchGuardQuickIP())
            #expect(result.ipv4 == "203.0.113.9" && result.loc == "US" && result.colo == "SJC")
            #expect(result.source == "1.1.1.1/cdn-cgi/trace")
        }
        #expect(fixture.hosts == [primary, primary])
        #expect(fixture.requests.allSatisfy {
            $0.httpMethod == "GET" && $0.url?.absoluteString == "https://1.1.1.1/cdn-cgi/trace"
                && $0.timeoutInterval == 1.5 && $0.cachePolicy == .reloadIgnoringLocalAndRemoteCacheData
                && $0.httpBody == nil && $0.value(forHTTPHeaderField: "Cookie") == nil
        })
    }

    @Test("Guard starts backups at 1 s and keeps a full fallback budget")
    func outage() async throws {
        // URLSession can defer its response callback pending a first chunk.
        // This request never sends one, and the other three stay silent.
        let fixture = QuickFixture([backup: .headersOnly])
        let start = ContinuousClock.now
        let result = await fixture.probe.fetchGuardQuickIP()
        let elapsed = start.duration(to: .now)
        #expect(result == nil)
        #expect(elapsed >= .milliseconds(2350) && elapsed < .milliseconds(2950))
        #expect(fixture.hosts.first == primary)
        #expect(fixture.hosts.sorted() == [primary, backup, claude, plain].sorted())
        let starts = fixture.state.withLock { $0.starts }
        #expect(starts.dropFirst().allSatisfy {
            let delay = start.duration(to: $0)
            return delay >= .milliseconds(900) && delay < .milliseconds(1400)
        })
        try await fixture.waitForStops([primary, backup, claude, plain])
    }

    @Test("A valid primary retains priority over an earlier backup during overlap")
    func primaryDuringOverlap() async throws {
        let fixture = QuickFixture([primary: .held(trace), backup: .body("ip=203.0.113.22\nloc=CN\n")])
        let task = Task { await fixture.probe.fetchGuardQuickIP() }
        defer { task.cancel() }
        try await fixture.waitForStarts(4, timeout: .milliseconds(1350))
        try await Task.sleep(for: .milliseconds(50))
        let release = try #require(fixture.state.withLock { $0.release })
        release()
        let result = try #require(await task.value)
        #expect(result.ipv4 == "203.0.113.9" && result.loc == "US")
        try await fixture.waitForStops([claude, plain])
    }

    @Test("Early backup failures cannot make the guard declare an outage before the primary deadline")
    func earlyBackupFailure() async throws {
        let fixture = QuickFixture([primary: .held(trace), backup: .fail, plain: .timeout, claude: .fail])
        let outcome = try await fixture.heldWinner(wait: .milliseconds(1400))
        #expect(outcome.result?.ipv4 == "203.0.113.9")
    }

    @Test("Timed-out primary with a partial valid body cannot override a successful fallback")
    func timeoutThenSuccess() async throws {
        let fixture = QuickFixture([primary: .incomplete(trace), plain: .held("203.0.113.12\n")])
        let start = ContinuousClock.now
        let result = try #require(try await fixture.heldWinner(wait: .milliseconds(2250)).result)
        let elapsed = start.duration(to: .now)
        #expect(elapsed >= .milliseconds(1300) && elapsed < .milliseconds(2400))
        #expect(result.ipv4 == "203.0.113.12" && result.source == plain)
        try await fixture.waitForStops([primary])
    }

    @Test("Immediate primary failure leaves just one 1.5s fallback window")
    func fallbackBudget() async throws {
        let fixture = QuickFixture([primary: .fail])
        let start = ContinuousClock.now
        let outcome = await fixture.probe.fetchQuickIPOutcome(guardEnabled: true)
        let elapsed = start.duration(to: .now)
        #expect(outcome == .unreachable)
        #expect(elapsed >= .milliseconds(1300) && elapsed < .milliseconds(2300))
        #expect(fixture.requests.map(\.timeoutInterval) == [1.5, 1.5, 1.5, 1.5])
        try await fixture.waitForStops([backup, claude, plain])
    }

    @Test("HTTP 200 without an IPv4 never proves an outage, even alongside timeouts")
    func invalidResponseEvidence() async {
        let html = QuickFixture.Action.body("<html>Sign in</html>")
        for actions: [String: QuickFixture.Action] in [
            [primary: html, backup: html, claude: html, plain: html],
            [primary: html, backup: .timeout, claude: .fail, plain: .timeout],
            [primary: .timeout, backup: .fail, claude: html, plain: .hang],
            [primary: .fail, backup: .timeout, claude: .fail, plain: .body("127.0.0.1")]
        ] {
            let fixture = QuickFixture(actions)
            let probe: any QuickIPProbing = fixture.probe
            #expect(await probe.fetchQuickIPOutcome(guardEnabled: true) == .invalidResponse)
            #expect(fixture.hosts.sorted() == [primary, backup, claude, plain].sorted())
        }
    }

    @Test("A valid fallback with a different region survives invalid data and transport failures")
    func validResponseEvidence() async throws {
        let fixture = QuickFixture([
            primary: .body("ip=2001:db8::1\n"), backup: .body("bad"),
            claude: .held("ip=203.0.113.25\nloc=HK\n"), plain: .timeout
        ])
        let outcome = try await fixture.heldWinner()
        let result = try #require(outcome.result)
        #expect(result.ipv4 == "203.0.113.25" && result.loc == "HK")
    }

    @Test("Invalid primary starts all fallbacks immediately and first valid answer cancels both losers")
    func fallbackRace() async throws {
        let fixture = QuickFixture([primary: .body("ip=192.168.1.1\n"), claude: .held(trace)])
        let start = ContinuousClock.now
        let task = Task { await fixture.probe.fetchGuardQuickIP() }
        defer { task.cancel() }
        try await fixture.waitForStarts(4)
        #expect(fixture.hosts.first == primary)
        #expect(Set(fixture.hosts) == [primary, backup, claude, plain])
        let release = try #require(fixture.state.withLock { $0.release })
        release()
        let winner = try #require(await task.value)
        #expect(winner.source == "claude.ai/cdn-cgi/trace")
        #expect(start.duration(to: .now) < .seconds(1))
        try await fixture.waitForStops([backup, plain])
    }

    @Test("Cancelling during primary or fallback stops active tasks and never starts an extra lookup")
    func cancellation() async throws {
        let cancelled = QuickFixture([primary: .body(trace)])
        let beforeStart = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return await cancelled.probe.fetchGuardQuickIP()
        }
        #expect(await beforeStart.value == nil)
        #expect(cancelled.requests.isEmpty)

        for duringPrimary in [true, false] {
            let fixture = QuickFixture(duringPrimary ? [:] : [primary: .fail])
            let task = Task { await fixture.probe.fetchGuardQuickIP() }
            defer { task.cancel() }
            let expected = duringPrimary ? 1 : 4
            try await fixture.waitForStarts(expected)
            let start = ContinuousClock.now
            task.cancel()
            #expect(await task.value == nil)
            try await fixture.waitForStops(duringPrimary ? [primary] : [backup, claude, plain])
            #expect(start.duration(to: .now) < .milliseconds(750))
            #expect(fixture.hosts.count == expected)
        }
    }

    @Test("Reject both an excessive declared length and streaming overflow before EOF")
    func bodyLimit() async throws {
        for action in [QuickFixture.Action.largeHeader, .overflow(trace)] {
            let fixture = QuickFixture([primary: action, backup: .held(trace)])
            let start = ContinuousClock.now
            let result = try #require(try await fixture.heldWinner().result)
            #expect(result.source == "1.0.0.1/cdn-cgi/trace")
            #expect(start.duration(to: .now) < .seconds(1), "Slow rejection for \(action)")
            try await fixture.waitForStops([primary])
        }
    }

    @Test("Ordinary poll and direct confirmation retain separate request timeouts and IPv4 checks")
    func ordinaryAndConfirmation() async {
        let fixture = QuickFixture([
            primary: .fail, backup: .body("ip=2001:db8::2\n"), claude: .body("bad"), plain: .body("127.0.0.1")
        ])
        #expect(await fixture.probe.fetchQuickIP() == nil)
        #expect(fixture.requests.map(\.timeoutInterval) == [3.5, 4, 4, 4])
        let direct = QuickFixture([claude: .body(trace)])
        #expect(await direct.probe.fetchClaudeTraceQuickIP()?.ipv4 == "203.0.113.9")
        #expect(direct.hosts == [claude])
        #expect(direct.requests.first?.timeoutInterval == 4.5)
    }
}

private final class QuickFixture: Sendable {
    enum Action: Sendable {
        case hang, fail, timeout, body(String), held(String), incomplete(String), headersOnly, largeHeader, overflow(String)
    }

    struct State: Sendable {
        var requests: [URLRequest] = []
        var starts: [ContinuousClock.Instant] = []
        var stopped: Set<String> = []
        var release: (@Sendable () -> Void)?
    }

    let state = OSAllocatedUnfairLock(initialState: State())
    let actions: [String: Action]
    let probe = StabilityProbeService(sessionConfigurationProvider: {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [GuardProbeProtocol.self]
        return configuration
    })

    init(_ actions: [String: Action]) {
        self.actions = actions
        GuardProbeProtocol.current.withLock { $0.fixture = self }
    }

    var requests: [URLRequest] { state.withLock { $0.requests } }
    var hosts: [String] { requests.compactMap { $0.url?.host } }

    // A winning response can otherwise cancel another fallback before its
    // URLProtocol is created, attributing its delayed start to the next fixture.
    func heldWinner(wait: Duration = .milliseconds(750)) async throws -> QuickIPOutcome {
        let task = Task { await probe.fetchQuickIPOutcome(guardEnabled: true) }
        defer { task.cancel() }
        try await waitForStarts(4, timeout: wait)
        let release = try #require(state.withLock { $0.release })
        release()
        return await task.value
    }

    func waitForStarts(_ count: Int, timeout: Duration = .milliseconds(750)) async throws {
        let deadline = ContinuousClock.now + timeout
        while requests.count < count && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(requests.count == count)
    }

    func waitForStops(_ hosts: Set<String>) async throws {
        let deadline = ContinuousClock.now + .milliseconds(750)
        while !state.withLock({ hosts.isSubset(of: $0.stopped) }) && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(hosts.isSubset(of: state.withLock { $0.stopped }))
    }
}

private final class GuardProbeProtocol: URLProtocol, @unchecked Sendable {
    struct Active: Sendable { weak var fixture: QuickFixture? }
    static let current = OSAllocatedUnfairLock(initialState: Active())
    private let fixture = GuardProbeProtocol.current.withLock { $0.fixture }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let fixture, let host = request.url?.host else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        let action = fixture.actions[host] ?? .hang
        fixture.state.withLock {
            $0.requests.append(request)
            $0.starts.append(.now)
            if case .held(let body) = action {
                $0.release = { [weak self] in self?.send(body) }
            }
        }
        switch action {
        case .hang, .held: break
        case .fail: client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
        case .timeout: client?.urlProtocol(self, didFailWithError: URLError(.timedOut))
        case .body(let text): send(text)
        case .incomplete(let text): send(text, finish: false)
        case .headersOnly: send("", length: "1000000", finish: false)
        case .largeHeader:
            // Trigger header delivery without exceeding the body limit or sending EOF.
            send(String(repeating: "x", count: 1024), length: "1000000", finish: false)
        case .overflow(let text):
            send(text, finish: false)
            client?.urlProtocol(self, didLoad: Data(repeating: 32, count: 4096))
        }
    }

    private func send(_ text: String, length: String? = nil, finish: Bool = true) {
        let response = HTTPURLResponse(
            url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1",
            headerFields: length.map { ["Content-Length": $0, "Content-Type": "text/plain"] }
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if !text.isEmpty { client?.urlProtocol(self, didLoad: Data(text.utf8)) }
        if finish { client?.urlProtocolDidFinishLoading(self) }
    }

    override func stopLoading() {
        guard let host = request.url?.host else { return }
        fixture?.state.withLock { _ = $0.stopped.insert(host) }
    }
}
