import Foundation
import Testing
import os
@testable import ShadowStable

private final class ScopeBackend: ProcessControlBackend {
    let currentPID: Int32 = 9000
    let currentUID: UInt32 = 501
    private let processes: [RunningProcessSnapshot]
    private let requests = OSAllocatedUnfairLock(initialState: [Int32]())

    init(_ processes: [RunningProcessSnapshot]) { self.processes = processes }
    var attempts: [Int32] { requests.withLock { $0 } }
    func listUserProcesses() -> [RunningProcessSnapshot] { processes }
    func forceTerminate(pid: Int32, bundleIdentifier: String?) -> Bool {
        requests.withLock { $0.append(pid) }
        return true
    }
}

private struct UnusedScopeProbe: QuickIPProbing, StabilityProbing {
    func fetchQuickIP() async -> QuickIPResult? {
        Issue.record("Unexpected quick probe")
        return nil
    }
    func runFullCheck(trigger: RecordTrigger, baselineIP: String?, previousIP: String?) async -> StabilityReport {
        Issue.record("Unexpected full check")
        return StabilityReport(trigger: trigger, snapshot: .empty, checks: [], overallVerdict: .caution,
                               summary: "", ipChangedFromPrevious: false, matchesBaseline: nil, durationMs: 0)
    }
}

struct TargetScopeTests {
    private func process(_ pid: Int32, _ parent: Int32, _ path: String,
                         _ bundleID: String? = nil, _ app: String? = nil) -> RunningProcessSnapshot {
        RunningProcessSnapshot(pid: pid, parentPID: parent, uid: 501, executablePath: path,
                               bundleIdentifier: bundleID, appBundlePath: app, startTimeMicros: 1)
    }

    @Test("An explicit CLI remains independent of its terminal and shell",
          arguments: ["unconfigured", "disabled", "enabled"])
    func namedCLI(_ terminalState: String) {
        let cli = GuardTargetApp.defaultTargets[1]
        let path = "/Applications/Terminal.app"
        let terminal = GuardTargetApp(displayName: "Terminal", bundleIdentifier: "org.example.terminal",
                                      appBundlePath: path, isEnabled: terminalState == "enabled")
        let targets = terminalState == "unconfigured" ? [cli] : [terminal, cli]
        let backend = ScopeBackend([
            process(10, 1, path + "/Contents/MacOS/Terminal", terminal.bundleIdentifier, path),
            process(11, 10, "/bin/zsh"),
            process(12, 11, "/opt/bin/claude"),
            process(13, 12, "/opt/bin/node"),
            process(14, 12, "/Other.app/Contents/MacOS/claude"),
            process(15, 14, "/opt/bin/renderer"),
            process(16, 12, "claude")
        ])
        let manager = ProcessGuardManager(backend: backend)
        let status = manager.runningPIDsByTarget(targets)
        #expect(status[cli.id] == [12, 13])
        if terminalState != "unconfigured" { #expect(status[terminal.id] == [10, 11]) }
        let matches = manager.matchedRunningProcesses(for: targets)
        #expect(matches.filter { $0.target == cli }.map(\.process.pid) == [12, 13])
        _ = manager.forceQuitTargets(targets, reason: "test", trigger: .manualClick)
        #expect(backend.attempts.sorted() == (terminal.isEnabled ? [10, 11, 12, 13] : [12, 13]))
    }

    @Test("A nested target owns only its own bundle and private descendants",
          arguments: ["innerID", "pathOnly", "both", "reversed", "disabledOuter"])
    func nestedScope(_ state: String) {
        let outer = "/Applications/Outer.app"
        let inner = outer + "/Contents/Helpers/B.app"
        let executable = inner + "/Contents/MacOS/B"
        let parent = GuardTargetApp(displayName: "Outer", bundleIdentifier: "org.example.outer",
                                    appBundlePath: outer, isEnabled: state != "disabledOuter")
        let child = GuardTargetApp(displayName: "B", bundleIdentifier: state == "pathOnly" ? nil : "org.example.inner",
                                   appBundlePath: inner)
        let targets = switch state {
        case "both", "disabledOuter": [parent, child]
        case "reversed": [child, parent]
        default: [child]
        }
        let outerOnly = state == "pathOnly"
        let backend = ScopeBackend([
            process(20, 1, outer + "/Contents/MacOS/Outer", parent.bundleIdentifier, outer),
            process(21, 20, executable, outerOnly ? parent.bundleIdentifier : child.bundleIdentifier,
                    outerOnly ? outer : inner),
            process(22, 1, inner + "/Contents/Resources/worker"),
            process(23, 21, "/opt/bin/node"),
            process(24, 21, outer + "/Contents/Helpers/worker", parent.bundleIdentifier, outer),
            process(25, 24, "/opt/bin/sibling-child")
        ])
        #expect(DarwinProcessControlBackend.extractAppBundlePath(from: executable) == inner)
        let manager = ProcessGuardManager(backend: backend)
        let byTarget = manager.runningPIDsByTarget(targets)
        #expect(byTarget[child.id] == [21, 22, 23])
        let matches = manager.matchedRunningProcesses(for: targets)
        #expect(matches.filter { $0.target == child }.map(\.process.pid) == [21, 22, 23])
        _ = manager.forceQuitTargets(targets, reason: "test", trigger: .manualClick)
        let includeOuter = state == "both" || state == "reversed"
        #expect(backend.attempts.sorted() == (includeOuter ? [20, 21, 22, 23, 24, 25] : [21, 22, 23]))
    }

    @Test("Outer-only workspace metadata needs the selected inner ID, never a sibling's identity",
          arguments: ["confirmed", "replacement", "unavailable"])
    func nestedIdentity(_ evidence: String) {
        let outer = "/Applications/Outer.app"
        let inner = outer + "/Contents/Helpers/B.app"
        let executable = inner + "/Contents/MacOS/B"
        let target = GuardTargetApp(displayName: "B", bundleIdentifier: "org.example.inner", appBundlePath: inner)
        let metadata = DarwinProcessControlBackend.bundleMetadata(
            for: executable, reportedPath: outer, reportedID: "org.example.outer"
        ) { path in
            #expect(path == inner)
            if evidence == "confirmed" { return target.bundleIdentifier }
            return evidence == "replacement" ? "org.example.replacement" : nil
        }
        #expect(metadata.path == inner)
        #expect(metadata.enclosing == [outer: "org.example.outer"])
        let root = RunningProcessSnapshot(pid: 26, parentPID: 1, uid: 501, executablePath: executable,
            bundleIdentifier: metadata.id, appBundlePath: metadata.path, startTimeMicros: 1,
            enclosingBundleIdentifiers: metadata.enclosing)
        let backend = ScopeBackend([root, process(27, 26, outer + "/Contents/Helpers/worker"),
                                    process(28, 26, inner + "/Contents/Resources/worker")])
        let manager = ProcessGuardManager(backend: backend)
        _ = manager.forceQuitTargets([target], reason: "test", trigger: .manualClick)
        #expect(backend.attempts == (evidence == "confirmed" ? [26, 28] : []))
    }

    @Test("A disabled nested app stays excluded after moving its enclosing bundle",
          arguments: ["outerOnly", "innerID", "missing", "enclosingID"], [true, false])
    func disabledAfterMove(_ metadata: String, _ reselected: Bool) {
        let old = "/Applications/Outer.app"
        let moved = "/Volumes/Fixture/Renamed.app"
        let suffix = "/Contents/Helpers/B.app"
        let path = moved + suffix
        let owner = GuardTargetApp(displayName: "Outer", bundleIdentifier: "org.example.outer",
                                   appBundlePath: reselected ? moved : old)
        let disabled = GuardTargetApp(displayName: "B", bundleIdentifier: "org.example.inner",
                                      appBundlePath: old + suffix, isEnabled: false)
        let nested = RunningProcessSnapshot(pid: 31, parentPID: 30, uid: 501,
            executablePath: path + "/Contents/MacOS/B",
            bundleIdentifier: metadata == "innerID" ? disabled.bundleIdentifier :
                (metadata == "outerOnly" ? owner.bundleIdentifier : nil),
            appBundlePath: metadata == "outerOnly" ? moved : path, startTimeMicros: 1,
            enclosingBundleIdentifiers: metadata == "enclosingID" ? [moved: "org.example.outer"] : [:])
        let backend = ScopeBackend([
            process(30, 1, moved + "/Contents/MacOS/Outer", owner.bundleIdentifier, moved),
            nested,
            process(32, 31, "/opt/bin/private-helper"),
            process(33, 1, path + "/Contents/Resources/helper", owner.bundleIdentifier, moved),
            process(34, 30, moved + "/Contents/Helpers/worker")
        ])
        let manager = ProcessGuardManager(backend: backend)
        let targets = [owner, disabled]
        #expect(manager.runningPIDsByTarget(targets)[owner.id] == [30, 34])
        #expect(manager.matchingTarget(pid: 31, bundleIdentifier: nested.bundleIdentifier,
                                       executablePath: nested.executablePath, bundlePath: nested.appBundlePath,
                                       against: targets) == nil)
        _ = manager.forceQuitTargets(targets, reason: "test", trigger: .manualClick)
        #expect(backend.attempts == [30, 34])
    }

    @Test("Launch revalidation accepts a new parent only for the same currently authorized instance",
          arguments: ["reparent", "reused", "exec", "bundle", "uid", "disabled", "unverified"])
    func launchIdentity(_ change: String) {
        let target = GuardTargetApp.defaultTargets[0]
        let path = "/Applications/Claude.app"
        let executable = path + "/Contents/MacOS/Claude"
        let original = RunningProcessSnapshot(pid: 40, parentPID: 39, uid: 501, executablePath: executable,
            bundleIdentifier: target.bundleIdentifier, appBundlePath: path,
            startTimeMicros: change == "unverified" ? nil : 1)
        let current = RunningProcessSnapshot(pid: 40, parentPID: 1, uid: change == "uid" ? 502 : 501,
            executablePath: change == "exec" ? executable + "-replacement" : executable,
            bundleIdentifier: change == "bundle" ? "org.example.replacement" : target.bundleIdentifier,
            appBundlePath: path, startTimeMicros: change == "unverified" ? nil : (change == "reused" ? 2 : 1))
        let backend = ScopeBackend([current, process(41, 40, "/opt/bin/worker"),
                                    process(42, 1, executable, target.bundleIdentifier, path)])
        let manager = ProcessGuardManager(backend: backend)
        var configured = target
        configured.isEnabled = change != "disabled"
        let record = manager.forceQuitTargets([configured], reason: "test", trigger: .launchGate,
                                              launchedProcess: original)
        #expect(backend.attempts == (change == "reparent" ? [40, 41] : []))
        #expect(record.failedApps.isEmpty)
    }

    @MainActor
    private func intercept(_ notification: RunningProcessSnapshot, with backend: ScopeBackend,
                           targets: [GuardTargetApp]) async throws -> Bool {
        let probe = UnusedScopeProbe()
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let store = HistoryStore(baseDirectory: scratch.url)
        let monitor = PassiveMonitor(quickProbe: probe, stabilityProbe: probe, historyStore: store,
                                     enableSystemObservers: false)
        let vm = AppViewModel(quickProbe: probe, stabilityProbe: probe, historyStore: store, passiveMonitor: monitor,
                              processGuard: ProcessGuardManager(backend: backend), enableLaunchGateObserver: false)
        vm.settings = AppSettings(passiveMonitoringEnabled: false, notifyOnIPChange: false,
                                  autoKillOnAnomalyEnabled: true, killOnBlockedVerdict: true, guardTargetApps: targets)
        vm.markGuardTripped(reason: "test", baselineOnly: false)
        let blocked = await vm.handleLaunchedApplication(pid: notification.pid, bundleIdentifier: notification.bundleIdentifier,
            executablePath: notification.executablePath, bundlePath: notification.appBundlePath,
            startTimeMicros: notification.startTimeMicros)
        await vm.shutdown()
        return blocked
    }

    @Test("Launch gate verifies both nested identities and respects an explicitly disabled inner app",
          arguments: ["inner", "outer", "missingOwner", "disabled", "wrongInner", "wrongOuter"])
    @MainActor
    func nestedLaunch(_ evidence: String) async throws {
        let outer = "/Applications/Outer.app"
        let inner = outer + "/Contents/Helpers/Inner.app"
        let executable = inner + "/Contents/MacOS/Inner"
        let owner = GuardTargetApp(displayName: "Outer", bundleIdentifier: "org.example.outer", appBundlePath: outer)
        let child = GuardTargetApp(displayName: "Inner", bundleIdentifier: "org.example.inner",
                                   appBundlePath: inner, isEnabled: false)
        let targets = evidence == "disabled" ? [owner, child] : [owner]
        let current = RunningProcessSnapshot(pid: 31, parentPID: 1, uid: 501, executablePath: executable,
            bundleIdentifier: child.bundleIdentifier, appBundlePath: inner, startTimeMicros: 1,
            enclosingBundleIdentifiers: evidence == "missingOwner" ? [:] : [outer: "org.example.outer"])
        let backend = ScopeBackend([current, process(32, 31, "/opt/bin/worker")])
        let reportsOuter = evidence == "outer" || evidence == "wrongOuter"
        let reportedID = reportsOuter ? owner.bundleIdentifier : child.bundleIdentifier
        let launch = process(31, 1, executable, evidence.hasPrefix("wrong") ? "org.example.other" : reportedID,
                             reportsOuter ? outer : inner)
        let expected = evidence == "inner" || evidence == "outer"
        #expect(try await intercept(launch, with: backend, targets: targets) == expected)
        #expect(backend.attempts == (expected ? [31, 32] : []))
    }

    @Test("A desktop launch includes authorized embedded CLI descendants, leaving standalone instances alone",
          arguments: [true, false])
    @MainActor
    func embeddedLaunch(_ enabled: Bool) async throws {
        var targets = GuardTargetApp.defaultTargets
        targets[1].isEnabled = enabled
        let app = "/Applications/Claude.app"
        let id = targets[0].bundleIdentifier
        let root = process(100, 1, app + "/Contents/MacOS/Claude", id, app)
        let backend = ScopeBackend([
            root, process(40, 100, app + "/Contents/Frameworks/Helper", id, app),
            process(41, 40, "/opt/bin/claude"), process(42, 1, "/opt/bin/claude"),
            process(43, 41, "/opt/bin/private"), process(44, 1, root.executablePath, id, app),
            process(45, 100, "/Other.app/Contents/MacOS/Other", "org.example.other", "/Other.app"),
            process(46, 45, "/opt/bin/claude")
        ])
        #expect(try await intercept(root, with: backend, targets: targets))
        #expect(backend.attempts.sorted() == (enabled ? [40, 41, 43, 100] : [40, 100]))
    }

    @Test("A PID replacement before the first sweep cannot authorize the replacement or its children",
          arguments: ["executable", "birth", "path"])
    @MainActor
    func replacedBeforeSweep(_ change: String) async throws {
        let targets = GuardTargetApp.defaultTargets
        let app = "/Applications/Claude.app"
        let id = targets[0].bundleIdentifier
        let executable = app + "/Contents/MacOS/Claude"
        let launch = process(100, 1, executable, id, change == "path" ? "/Other.app" : app)
        let current = RunningProcessSnapshot(pid: 100, parentPID: 1, uid: 501,
            executablePath: change == "executable" ? app + "/Contents/Frameworks/Worker" : executable,
            bundleIdentifier: id, appBundlePath: app, startTimeMicros: change == "birth" ? 999 : 1)
        let backend = ScopeBackend([current, process(103, 100, "/opt/bin/child")])
        #expect(try await !intercept(launch, with: backend, targets: targets))
        #expect(backend.attempts.isEmpty)
    }

    @Test("Independent app trees require their own authorization regardless of directory",
          arguments: ["unconfigured", "disabled", "enabled"])
    func independentApps(_ state: String) {
        let cli = GuardTargetApp(displayName: "Tool", processName: "tool")
        let path = "/Users/example/Downloads/Other.app"
        let other = GuardTargetApp(displayName: "Other", bundleIdentifier: "org.example.other",
                                   appBundlePath: path, isEnabled: state == "enabled")
        let targets = state == "unconfigured" ? [cli] : [cli, other]
        let backend = ScopeBackend([
            process(800002, 1, "/opt/bin/tool"),
            process(800003, 800002, path + "/Contents/MacOS/Other", other.bundleIdentifier, path),
            process(800004, 800003, "/opt/bin/worker"),
            process(800005, 800002, "/Applications/Editor.app/Contents/MacOS/Editor"),
            process(800006, 800002, "/opt/bin/private-helper"),
            process(800007, 800006, "/fixture/Mounted/Viewer.app/Contents/MacOS/Viewer"),
            process(800008, 800007, "/opt/bin/renderer"),
            process(800009, 800002, "/opt/bin/other-app", "org.example.another")
        ])
        let manager = ProcessGuardManager(backend: backend)
        let matches = manager.matchedRunningProcesses(for: targets)
        let status = manager.runningPIDsByTarget(targets)
        #expect(status[cli.id] == [800002, 800006])
        if state != "unconfigured" { #expect(status[other.id] == [800003, 800004]) }
        #expect(matches.filter { $0.target == cli }.map(\.process.pid) == [800002, 800006])
        #expect(matches.filter { $0.target == other }.map(\.process.pid) == (other.isEnabled ? [800003, 800004] : []))
        #expect(backend.attempts.isEmpty)
        let record = manager.forceQuitTargets(targets, reason: "test", trigger: .manualClick)
        #expect(record.checkedTargetsCount == (other.isEnabled ? 2 : 1))
        #expect(backend.attempts.sorted() == (other.isEnabled ? [800002, 800003, 800004, 800006] : [800002, 800006]))
    }

    @Test("Anomaly and launch gate preserve exclusions for private app and CLI helpers",
          arguments: [false, true])
    @MainActor
    func enforcementBoundaries(_ launchGate: Bool) async throws {
        let path = "/Applications/ChatGPT.app"
        let owner = GuardTargetApp(displayName: "Owner", bundleIdentifier: "com.openai.codex", appBundlePath: path)
        let helper = GuardTargetApp(displayName: "Service", bundleIdentifier: "com.openai.sky.CUAService", isEnabled: false)
        let cli = GuardTargetApp(displayName: "Worker", processName: "worker", isEnabled: false)
        let service = "/Users/example/.codex/computer-use/Codex Computer Use.app"
        let nestedPath = path + "/Contents/Helpers/Optional.app"
        let nested = GuardTargetApp(displayName: "Optional", bundleIdentifier: "org.example.optional",
                                    appBundlePath: nestedPath, isEnabled: false)
        let main = process(101, 1, path + "/Contents/MacOS/ChatGPT", owner.bundleIdentifier, path)
        let backend = ScopeBackend([
            main,
            process(102, 101, path + "/Contents/Frameworks/Sub.app/Contents/MacOS/Sub", "org.example.sub"),
            process(103, 102, "/opt/bin/node"),
            process(104, 101, service + "/Contents/MacOS/SkyComputerUseService", helper.bundleIdentifier, service),
            process(105, 104, "/opt/bin/service-child"),
            process(106, 101, "/opt/bin/worker"),
            process(107, 106, "/opt/bin/worker-child"),
            process(108, 101, nestedPath + "/Contents/MacOS/Optional", owner.bundleIdentifier, path),
            process(109, 108, "/opt/bin/optional-child"),
            process(110, 101, "/Users/example/Downloads/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService",
                    helper.bundleIdentifier)
        ])
        let manager = ProcessGuardManager(backend: backend)
        #expect(manager.matchedRunningProcesses(for: [owner]).map(\.process.pid).sorted() == Array(Int32(101)...109))
        let targets = [owner, helper, cli, nested]
        #expect(manager.runningPIDsByTarget(targets)[owner.id] == [101, 102, 103])
        #expect(manager.matchedRunningProcesses(for: targets).map(\.process.pid) == [101, 102, 103])

        let probe = UnusedScopeProbe()
        let scratch = try TestDirectory()
        defer { scratch.finish() }
        let store = HistoryStore(baseDirectory: scratch.url)
        let monitor = PassiveMonitor(quickProbe: probe, stabilityProbe: probe, historyStore: store,
                                     enableSystemObservers: false)
        let vm = AppViewModel(quickProbe: probe, stabilityProbe: probe, historyStore: store, passiveMonitor: monitor,
                              processGuard: manager, enableLaunchGateObserver: false)
        let baseline = "192.0.2.1"
        vm.settings = AppSettings(baselineIP: baseline, notifyOnIPChange: false, autoKillOnAnomalyEnabled: true,
                                  guardTargetApps: targets)
        if launchGate {
            vm.markGuardTripped(reason: "test", baselineOnly: false)
            let blocked = await vm.handleLaunchedApplication(pid: main.pid, bundleIdentifier: main.bundleIdentifier,
                                                             executablePath: main.executablePath, bundlePath: path)
            #expect(blocked)
        } else {
            let event = ImmediateAnomalyEvent(kind: .baselineMismatch(detectedIP: "203.0.113.1", baselineIP: baseline),
                                              trigger: .passiveIPChange)
            let action = await vm.handleImmediateAnomaly(event, stamp: monitor.revision.current)
            #expect(action?.checkedTargetsCount == 1)
        }
        #expect(backend.attempts == [101, 102, 103])
        await vm.shutdown()
    }
}
