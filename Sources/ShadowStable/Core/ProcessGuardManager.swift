import AppKit
import Darwin
import Foundation

/// Live macOS process control backend built on `NSRunningApplication` + Darwin `libproc`.
///
/// Design invariants:
/// - No subprocess spawning.
/// - Strictly scoped to processes owned by the current user (`uid == getuid()`).
/// - Never terminates self (`getpid()`) or core macOS system daemons.
public final class DarwinProcessControlBackend: ProcessControlBackend, Sendable {
    public init() {}

    public var currentPID: Int32 {
        getpid()
    }

    public var currentUID: UInt32 {
        getuid()
    }

    public func listUserProcesses() -> [RunningProcessSnapshot] {
        let myUID = getuid()

        // Map PID -> GUI metadata from NSWorkspace ONLY when running on the main thread
        // (NSWorkspace.runningApplications is an AppKit main-thread API; background callers
        // such as `ProcessSocketAuditProbe` rely on thread-safe Darwin libproc + Info.plist).
        struct WorkspaceAppMeta {
            let bundleID: String?
            let bundlePath: String?
            let executablePath: String?
            let localizedName: String?
            let isTerminated: Bool
        }
        var guiAppsByPID: [Int32: WorkspaceAppMeta] = [:]
        if Thread.isMainThread {
            for app in NSWorkspace.shared.runningApplications {
                let pid = app.processIdentifier
                guard pid > 1 else { continue }
                guiAppsByPID[pid] = WorkspaceAppMeta(
                    bundleID: app.bundleIdentifier,
                    bundlePath: app.bundleURL?.standardizedFileURL.path,
                    executablePath: app.executableURL?.standardizedFileURL.path,
                    localizedName: app.localizedName,
                    isTerminated: app.isTerminated
                )
            }
        }

        // Enumerate ALL PIDs via Darwin libproc (zero shell overhead).
        // IMPORTANT: On Darwin/macOS, `proc_listallpids(buffer, bufferSizeInBytes)` takes the
        // buffer size in BYTES, but returns the NUMBER OF PIDS (NOT byte count!).
        // Never divide its return value by `MemoryLayout<pid_t>.stride` (doing so silently drops
        // ~75% of all processes, causing older running apps like Claude/ChatGPT to be missed!).
        var pids: [pid_t] = []
        var actualCount = 0
        let estimatedCount = proc_listallpids(nil, 0)
        guard estimatedCount > 0 else { return [] }
        var capacity = max(Int(estimatedCount) + 256, 512)
        for _ in 0..<2 {
            var buffer = [pid_t](repeating: 0, count: capacity)
            let byteSize = Int32(clamping: capacity * MemoryLayout<pid_t>.stride)
            let returnedPIDCount = proc_listallpids(&buffer, byteSize)
            guard returnedPIDCount > 0 else {
                actualCount = 0
                break
            }
            let count = min(Int(returnedPIDCount), capacity)
            pids = buffer
            actualCount = count
            // If the buffer filled completely, retry once with double capacity to avoid truncation.
            if count < capacity {
                break
            }
            capacity *= 2
        }

        var snapshots: [RunningProcessSnapshot] = []
        snapshots.reserveCapacity(max(actualCount, guiAppsByPID.count))
        var seenPIDs = Set<Int32>()
        seenPIDs.reserveCapacity(max(actualCount, guiAppsByPID.count))

        let pathBufferSize = Int(MAXPATHLEN) * 4
        var pathBuffer = [CChar](repeating: 0, count: pathBufferSize)

        var bundleIDCacheByPath: [String: String] = [:]

        // Read each missing plist only once per sweep.
        func bundleMetadata(for executable: String, gui: WorkspaceAppMeta?)
            -> (path: String?, id: String?, enclosing: [String: String]) {
            Self.bundleMetadata(for: executable, reportedPath: gui?.bundlePath, reportedID: gui?.bundleID) { path in
                if let cached = bundleIDCacheByPath[path] { return cached.isEmpty ? nil : cached }
                let id = readBundleIdentifier(atAppBundlePath: path)
                bundleIDCacheByPath[path] = id ?? ""
                return id
            }
        }

        for index in 0..<actualCount {
            let pid = pids[index]
            guard pid > 1, seenPIDs.insert(pid).inserted else { continue }

            var bsdInfo = proc_bsdinfo()
            let bsdSize = MemoryLayout<proc_bsdinfo>.stride
            let readSize = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, Int32(bsdSize))
            guard readSize == bsdSize, bsdInfo.pbi_uid == myUID else {
                continue
            }

            let guiInfo = guiAppsByPID[pid]
            let pathLen = proc_pidpath(pid, &pathBuffer, UInt32(pathBufferSize))
            let execPath: String
            if pathLen > 0 {
                let bytes = pathBuffer.prefix(Int(pathLen)).map { UInt8(bitPattern: $0) }
                execPath = String(decoding: bytes, as: UTF8.self)
            } else if let guiExec = guiInfo?.executablePath, !guiExec.isEmpty {
                execPath = guiExec
            } else {
                // Fallback to comm name if path is unavailable.
                let comm = withUnsafeBytes(of: bsdInfo.pbi_comm) { raw -> String in
                    let bytes = raw.prefix { $0 != 0 }
                    return String(decoding: bytes, as: UTF8.self)
                }
                guard !comm.isEmpty else { continue }
                execPath = comm
            }

            let metadata = bundleMetadata(for: execPath, gui: guiInfo)

            snapshots.append(
                RunningProcessSnapshot(
                    pid: pid,
                    parentPID: Int32(bsdInfo.pbi_ppid),
                    uid: bsdInfo.pbi_uid,
                    executablePath: execPath,
                    bundleIdentifier: metadata.id,
                    appBundlePath: metadata.path,
                    startTimeMicros: Self.startTime(bsdInfo),
                    enclosingBundleIdentifiers: metadata.enclosing
                )
            )
        }

        // Defense-in-depth: ensure every active GUI app in the current session's NSWorkspace
        // is present even if `proc_listallpids` raced or missed it.
        for (pid, guiInfo) in guiAppsByPID {
            guard !guiInfo.isTerminated, !seenPIDs.contains(pid) else { continue }

            var bsdInfo = proc_bsdinfo()
            let bsdSize = MemoryLayout<proc_bsdinfo>.stride
            let readSize = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, Int32(bsdSize))
            guard readSize == bsdSize, bsdInfo.pbi_uid == myUID else { continue }
            let parentPID = Int32(bsdInfo.pbi_ppid)

            let execPath = guiInfo.executablePath
                ?? guiInfo.bundlePath
                ?? guiInfo.localizedName
                ?? ""
            guard !execPath.isEmpty else { continue }

            seenPIDs.insert(pid)
            let metadata = bundleMetadata(for: execPath, gui: guiInfo)
            snapshots.append(
                RunningProcessSnapshot(
                    pid: pid,
                    parentPID: parentPID,
                    uid: myUID,
                    executablePath: execPath,
                    bundleIdentifier: metadata.id,
                    appBundlePath: metadata.path,
                    startTimeMicros: Self.startTime(bsdInfo),
                    enclosingBundleIdentifiers: metadata.enclosing
                )
            )
        }

        return snapshots
    }

    private static func startTime(_ info: proc_bsdinfo) -> UInt64 {
        info.pbi_start_tvsec &* 1_000_000 &+ info.pbi_start_tvusec
    }

    /// Pin the PID before the launch observer yields to the asynchronous sweep.
    static func launchStartTime(pid: Int32) -> UInt64? {
        guard pid > 1, pid != getpid() else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
              info.pbi_pid == pid, info.pbi_uid == getuid(), startTime(info) > 0 else { return nil }
        return startTime(info)
    }

    public func instanceState(pid: Int32, startTimeMicros: UInt64) -> ProcessInstanceState {
        guard pid > 1, startTimeMicros > 0 else { return .unknown }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        errno = 0
        let count = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        return Self.classifyInstance(pid: pid, startTimeMicros: startTimeMicros,
                                     info: info, count: count, error: errno)
    }

    static func classifyInstance(pid: Int32, startTimeMicros: UInt64, info: proc_bsdinfo,
                                 count: Int32, error: Int32) -> ProcessInstanceState {
        guard count == MemoryLayout<proc_bsdinfo>.stride else {
            return count <= 0 && error == ESRCH ? .exited : .unknown
        }
        guard info.pbi_pid == UInt32(pid), Self.startTime(info) > 0 else { return .unknown }
        if Self.startTime(info) != startTimeMicros { return .reused }
        return info.pbi_status == SZOMB ? .exited : .running
    }

    @discardableResult
    public func forceTerminate(pid: Int32, bundleIdentifier: String?) -> Bool {
        guard let snapshot = listUserProcesses().first(where: { $0.pid == pid }),
              bundleIdentifier == nil || snapshot.bundleIdentifier == bundleIdentifier else { return false }
        return forceTerminate(snapshot, ifCurrent: { true })
    }

    public func forceTerminate(_ expected: RunningProcessSnapshot, ifCurrent: @Sendable () -> Bool) -> Bool {
        guard verifiedInstance(expected) != nil, ifCurrent() else { return false }
        return kill(expected.pid, SIGKILL) == 0
    }

    public func isRunningInstance(_ expected: RunningProcessSnapshot) -> Bool {
        guard let info = verifiedInstance(expected) else { return false }
        return info.pbi_status != SZOMB && info.pbi_ppid == expected.parentPID
    }

    private func verifiedInstance(_ expected: RunningProcessSnapshot) -> proc_bsdinfo? {
        let pid = expected.pid
        guard pid > 1, pid != currentPID, expected.uid == currentUID,
              !ProcessGuardManager.isSystemProcess(expected), expected.executablePath.hasPrefix("/") else { return nil }
        // A PID can be reused between the sweep and signal. Re-read both executable and
        // birth time. Do not fall back to a name, or retry a denied signal via AppKit.
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let count = proc_pidpath(pid, &path, UInt32(path.count))
        guard count > 0, path.withUnsafeBytes({ $0.prefix(Int(count)).elementsEqual(expected.executablePath.utf8) })
        else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
              info.pbi_pid == pid, info.pbi_uid == currentUID,
              Self.startTime(info) == expected.startTimeMicros else { return nil }
        return info
    }

    /// Thread-safe read-only lookup of `CFBundleIdentifier` directly from `<App.app>/Contents/Info.plist`.
    fileprivate func readBundleIdentifier(atAppBundlePath bundlePath: String) -> String? {
        let plistPath = (bundlePath as NSString).appendingPathComponent("Contents/Info.plist")
        guard let dict = NSDictionary(contentsOfFile: plistPath),
              let id = dict["CFBundleIdentifier"] as? String else {
            return nil
        }
        let trimmed = id.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    /// Workspace may report only the enclosing app. Never assign that app's
    /// identifier to a nested executable when the inner plist is unavailable.
    static func bundleMetadata(for executable: String, reportedPath: String?, reportedID: String?,
                               readID: (String) -> String?)
        -> (path: String?, id: String?, enclosing: [String: String]) {
        let paths = appBundlePaths(from: executable)
        guard let nearest = paths.last else { return (reportedPath, reportedID, [:]) }
        func identifier(at path: String) -> String? {
            if let reportedID, reportedPath == path || (reportedPath == nil && paths.count == 1) { return reportedID }
            return readID(path)
        }
        var enclosing: [String: String] = [:]
        for path in paths.dropLast() { enclosing[path] = identifier(at: path) }
        return (nearest, identifier(at: nearest), enclosing)
    }

    /// The innermost app owns the executable. Its siblings are outside its scope.
    public static func extractAppBundlePath(from executablePath: String) -> String? {
        appBundlePaths(from: executablePath).last
    }

    fileprivate static func appBundlePaths(from executablePath: String) -> [String] {
        guard executablePath.hasPrefix("/"), executablePath.contains(".") else { return [] }
        var paths: [String] = []
        for component in executablePath.split(separator: "/") where component.suffix(4).lowercased() == ".app" {
            paths.append(String(executablePath[..<component.endIndex]))
        }
        return paths
    }
}

/// Only these identities survive the sweep, and only until confirmation ends.
struct GuardSignals: Sendable {
    var firstAttempt: ContinuousClock.Instant?
    var firstAt: ContinuousClock.Instant?
    var instances: [(pid: Int32, start: UInt64)] = []
}

/// Instant, safety-hardened Kill-Switch Guard that terminates user-configured protected apps
/// (default: Claude Desktop & Claude Code CLI) the moment an IP or network anomaly occurs.
public final class ProcessGuardManager: Sendable {
    /// Core macOS system daemons and self identifiers that can NEVER be terminated.
    public static let protectedBundleIDs: Set<String> = [
        "com.shadowstable.app",
        "com.apple.finder",
        "com.apple.dock",
        "com.apple.systemuiserver",
        "com.apple.loginwindow",
        "com.apple.controlcenter",
        "com.apple.notificationcenterui"
    ]

    public static let protectedProcessNames: Set<String> = [
        "shadowstable",
        "finder",
        "dock",
        "systemuiserver",
        "windowserver",
        "loginwindow",
        "launchd",
        "kernel_task",
        "mdnsresponder",
        "configd",
        "airportd",
        "controlcenter",
        "notificationcenter",
        "cfprefsd",
        "distnoted",
        "securityd",
        "trustd",
        "coreaudiod",
        "sshd"
    ]

    private let backend: any ProcessControlBackend

    public init(backend: any ProcessControlBackend = DarwinProcessControlBackend()) {
        self.backend = backend
    }

    // MARK: - Safety Checks

    public static func isProtectedTarget(_ target: GuardTargetApp) -> Bool {
        if let bundleID = target.bundleIdentifier?.lowercased(),
           protectedBundleIDs.contains(bundleID) {
            return true
        }
        if let proc = target.processName?.lowercased(),
           protectedProcessNames.contains(proc) {
            return true
        }
        if let path = target.appBundlePath?.lowercased(),
           path.hasSuffix("/shadowstable.app") {
            return true
        }
        return false
    }

    private func isProtectedProcess(_ process: RunningProcessSnapshot) -> Bool {
        if process.pid <= 1 || process.pid == backend.currentPID {
            return true
        }
        if process.uid != backend.currentUID {
            return true
        }
        return Self.isSystemProcess(process)
    }

    fileprivate static func isSystemProcess(_ process: RunningProcessSnapshot) -> Bool {
        if process.enclosingBundleIdentifiers.values.contains(where: { protectedBundleIDs.contains($0.lowercased()) }) {
            return true
        }
        if let bundleID = process.bundleIdentifier?.lowercased(),
           Self.protectedBundleIDs.contains(bundleID) {
            return true
        }
        if Self.protectedProcessNames.contains(process.basename.lowercased()) {
            return true
        }
        if process.appBundlePath?.lowercased().hasSuffix("/shadowstable.app") == true ||
            process.executablePath.lowercased().contains("/shadowstable.app/") {
            return true
        }
        return false
    }

    // MARK: - Instant Kill-Switch Execution

    /// Immediately sends termination signals to matching user-owned processes, without waiting for exit.
    /// Never touches system processes or self.
    @discardableResult
    public func forceQuitTargets(
        _ targets: [GuardTargetApp],
        reason: String,
        trigger: RecordTrigger,
        detectedIP: String? = nil,
        baselineIP: String? = nil,
        launchedProcess: RunningProcessSnapshot? = nil,
        ifCurrent: @Sendable () -> Bool = { true }
    ) -> GuardActionRecord {
        sendSignals(targets, reason: reason, trigger: trigger, detectedIP: detectedIP,
                    baselineIP: baselineIP, launchedProcess: launchedProcess, ifCurrent: ifCurrent).record
    }

    func sendSignals(
        _ targets: [GuardTargetApp], reason: String, trigger: RecordTrigger,
        detectedIP: String?, baselineIP: String?, launchedProcess: RunningProcessSnapshot?,
        lockedCLIOnly: Bool = false,
        ifCurrent: @Sendable () -> Bool
    ) -> (record: GuardActionRecord, signals: GuardSignals) {
        var signals = GuardSignals()
        let enabledTargets = targets.filter { $0.isEnabled && !Self.isProtectedTarget($0) }
        guard !enabledTargets.isEmpty else {
            return (GuardActionRecord(
                reason: reason,
                trigger: trigger,
                detectedIP: detectedIP,
                baselineIP: baselineIP,
                terminatedApps: [],
                checkedTargetsCount: 0
            ), signals)
        }

        var terminated: [TerminatedAppInfo] = []
        var failed: [TerminatedAppInfo] = []
        var attemptedPIDs = Set<Int32>()
        let disabledTargets = targets.filter { !$0.isEnabled }
        // A launch notification only authorizes the newly observed instance and its children.
        // For a general guard action one extra sweep catches helpers spawned during shutdown.
        for sweep in 0...1 {
            guard !Task.isCancelled, ifCurrent() else { break }
            if sweep == 1 && (terminated.isEmpty || launchedProcess != nil) { break }
            let processes = backend.listUserProcesses()
            var matches = matchProcesses(processes, against: enabledTargets, excluding: disabledTargets)
            // Match the whole policy first. A CLI gate must not inherit a GUI
            // owner's processes or cross a disabled target boundary.
            if lockedCLIOnly { matches.removeAll { !$0.target.isCommandLine } }
            if let launchedProcess {
                guard matches.contains(where: { $0.process.isSameInstance(as: launchedProcess) }) else { break }
                let descendants = Self.descendantPIDs(of: launchedProcess.pid, in: matches.map(\.process))
                matches.removeAll { !descendants.contains($0.process.pid) }
            }
            for match in matches where attemptedPIDs.insert(match.process.pid).inserted {
                guard !Task.isCancelled, ifCurrent() else { break }
                if signals.firstAttempt == nil { signals.firstAttempt = .now }
                let success = backend.forceTerminate(match.process) { !Task.isCancelled && ifCurrent() }
                if success {
                    if signals.firstAt == nil { signals.firstAt = .now }
                    if let birth = match.process.startTimeMicros, birth > 0 {
                        signals.instances.append((match.process.pid, birth))
                    }
                }
                let info = TerminatedAppInfo(
                    displayName: match.target.displayName,
                    pid: match.process.pid,
                    matchRule: match.rule
                )
                if success {
                    terminated.append(info)
                } else if ifCurrent(), !Task.isCancelled {
                    failed.append(info)
                }
            }
        }

        if !terminated.isEmpty || !failed.isEmpty {
            AppLogger.guard.warning(
                "Kill-Switch executed: trigger=\(trigger.rawValue, privacy: .public) sent=\(terminated.count) failed=\(failed.count)"
            )
        }

        return (GuardActionRecord(
            reason: reason,
            trigger: trigger,
            detectedIP: detectedIP,
            baselineIP: baselineIP,
            terminatedApps: terminated,
            failedApps: failed,
            checkedTargetsCount: enabledTargets.count
        ), signals)
    }

    /// Read-only, after both signal sweeps. Stop polling each confirmed instance
    /// immediately. Inaccessible instances remain unconfirmed, even at timeout.
    func confirmExits(_ signals: GuardSignals, from origin: GuardCheckStart,
                      initial: GuardObservation) async -> GuardObservation? {
        var result = initial
        var pending = signals.instances
        let start = ContinuousClock.now
        for offset in [0, 10, 30, 75, 150, 300, 600, 1000] {
            guard !pending.isEmpty else { break }
            if offset > 0 {
                do { try await Task.sleep(until: start + .milliseconds(offset), clock: .continuous) }
                catch { return nil }
            }
            var running: [(pid: Int32, start: UInt64)] = []
            for instance in pending {
                guard !Task.isCancelled else { return nil }
                switch backend.instanceState(pid: instance.pid, startTimeMicros: instance.start) {
                case .exited, .reused: result.confirmedCount += 1
                case .running: running.append(instance)
                case .unknown: break
                }
            }
            pending = running
        }
        guard !Task.isCancelled else { return nil }
        if result.sentCount > 0, result.confirmedCount == result.sentCount {
            result.exitMS = origin.elapsedMS()
        }
        result.finished = true
        return result
    }

    actor ActivitySampler {
        private let manager: ProcessGuardManager
        // One verified match suffices for a polling hint. Enforcement never uses it.
        private var active: (target: GuardTargetApp, process: RunningProcessSnapshot)?
        init(manager: ProcessGuardManager) { self.manager = manager }

        func reset() { active = nil }

        func hasRunningTarget(_ targets: [GuardTargetApp]) -> Bool {
            sample(targets, inspectCLI: false).active
        }

        func sample(_ targets: [GuardTargetApp], inspectCLI: Bool) -> (active: Bool, cli: Bool) {
            // A cached GUI process cannot rule out a newly started CLI under lock.
            if !inspectCLI, let active, targets.contains(active.target), manager.backend.isRunningInstance(active.process) {
                return (true, false)
            }
            let matches = manager.matchedRunningProcesses(for: targets)
            active = matches.first
            return (active != nil, inspectCLI && matches.contains { $0.target.isCommandLine })
        }
    }

    // MARK: - Read-Only Inspection Helpers for UI & Socket Audit

    /// Returns currently running PIDs mapped by each `GuardTargetApp.id` (strictly read-only).
    public func runningPIDsByTarget(_ targets: [GuardTargetApp]) -> [UUID: [Int32]] {
        let processes = backend.listUserProcesses()
        var result: [UUID: [Int32]] = [:]
        for target in targets { result[target.id] = [] }

        // Match enabled rows together, exactly as for enforcement. Inspect disabled
        // rows separately so the UI can show their status without authorizing them.
        let enabled = targets.filter { $0.isEnabled && !Self.isProtectedTarget($0) }
        let disabled = targets.filter { !$0.isEnabled }
        if !enabled.isEmpty {
            for match in matchProcesses(processes, against: enabled, excluding: disabled) {
                result[match.target.id, default: []].append(match.process.pid)
            }
        }
        for target in disabled where !Self.isProtectedTarget(target) {
            result[target.id] = matchProcesses(processes, against: [target],
                                                excluding: targets.filter { $0.id != target.id }).map(\.process.pid)
        }
        return result.mapValues { $0.sorted() }
    }

    /// Returns all currently running user-owned processes matching enabled non-protected `targets`
    /// (including bundle helpers and out-of-bundle descendants) for strictly read-only inspection.
    public func matchedRunningProcesses(
        for targets: [GuardTargetApp]
    ) -> [(target: GuardTargetApp, process: RunningProcessSnapshot)] {
        let enabledTargets = targets.filter { $0.isEnabled && !Self.isProtectedTarget($0) }
        guard !enabledTargets.isEmpty else { return [] }
        let processes = backend.listUserProcesses()
        return matchProcesses(processes, against: enabledTargets, excluding: targets.filter { !$0.isEnabled })
            .map { ($0.target, $0.process) }
    }

    /// Read-only lookup using the same enclosing identities and exclusions as enforcement.
    public func matchingTarget(
        pid: Int32,
        bundleIdentifier: String?,
        executablePath: String?,
        bundlePath: String?,
        against targets: [GuardTargetApp]
    ) -> GuardTargetApp? {
        matchedLaunch(pid: pid, bundleIdentifier: bundleIdentifier, executablePath: executablePath,
                      bundlePath: bundlePath, startTimeMicros: nil, against: targets)?.target
    }

    func matchedLaunch(
        pid: Int32, bundleIdentifier: String?, executablePath: String?, bundlePath: String?,
        startTimeMicros: UInt64?, against targets: [GuardTargetApp]
    ) -> (target: GuardTargetApp, process: RunningProcessSnapshot)? {
        guard let executablePath, executablePath.hasPrefix("/"),
              let match = matchedRunningProcesses(for: targets).first(where: { $0.process.pid == pid }),
              match.process.executablePath == executablePath else { return nil }
        let process = match.process
        if let startTimeMicros, startTimeMicros == 0 || startTimeMicros != process.startTimeMicros { return nil }

        // Workspace can report the enclosing app instead of the nested executable's owner.
        // Check the supplied ID only at the path it describes.
        let observedID: String?
        let reported = process.appBundlePath ?? DarwinProcessControlBackend.extractAppBundlePath(from: executablePath)
        if let bundlePath, bundlePath != reported {
            guard let enclosingID = process.enclosingBundleIdentifiers[bundlePath],
                  executablePath.hasPrefix(bundlePath + "/") else { return nil }
            observedID = enclosingID
        } else {
            observedID = process.bundleIdentifier
        }
        if let bundleIdentifier, observedID?.lowercased() != bundleIdentifier.lowercased() { return nil }
        return match
    }

    /// Discovers currently running regular GUI apps owned by the user so the Settings UI
    /// can offer one-click addition to the guard list.
    @MainActor
    public static func discoverRunningUserApps() -> [GuardTargetApp] {
        var seenBundleIDs = Set<String>()
        var results: [GuardTargetApp] = []

        for app in NSWorkspace.shared.runningApplications {
            guard app.activationPolicy == .regular,
                  app.processIdentifier != getpid(),
                  let name = app.localizedName?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !name.isEmpty else {
                continue
            }

            let bundleID = app.bundleIdentifier
            if let lowerID = bundleID?.lowercased() {
                if protectedBundleIDs.contains(lowerID) || !seenBundleIDs.insert(lowerID).inserted {
                    continue
                }
            }

            let execName = app.executableURL?.lastPathComponent
            let bundlePath = app.bundleURL?.standardizedFileURL.path
            let candidate = GuardTargetApp(
                displayName: name,
                bundleIdentifier: bundleID,
                processName: execName,
                appBundlePath: bundlePath,
                isEnabled: true
            )
            guard !isProtectedTarget(candidate) else { continue }
            results.append(candidate)
        }

        return results.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }

    /// Creates a `GuardTargetApp` from a user-selected `.app` bundle URL (via `NSOpenPanel`).
    public static func targetFromAppBundle(at url: URL) -> GuardTargetApp? {
        let standardized = url.standardizedFileURL
        guard standardized.pathExtension.lowercased() == "app" else { return nil }
        guard let bundle = Bundle(url: standardized) else { return nil }

        let displayName = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? standardized.deletingPathExtension().lastPathComponent
        let bundleID = bundle.bundleIdentifier
        let executableName = (bundle.object(forInfoDictionaryKey: "CFBundleExecutable") as? String)
            ?? bundle.executableURL?.lastPathComponent

        let candidate = GuardTargetApp(
            displayName: displayName,
            bundleIdentifier: bundleID,
            processName: executableName,
            appBundlePath: standardized.path,
            isEnabled: true
        )
        guard !isProtectedTarget(candidate) else { return nil }
        return candidate
    }

    // MARK: - Deterministic Matching Engine

    private struct ProcessMatch {
        let target: GuardTargetApp
        let process: RunningProcessSnapshot
        let rule: String
        let priority: Int
    }

    // A shell or a disabled terminal cannot revoke an independently named CLI.
    // Claude Desktop's embedded claude is the exception, even outside its bundle.
    private static func embeddedClaude(_ process: RunningProcessSnapshot,
                                       parents: [Int32: Int], processes: [RunningProcessSnapshot]) -> Bool {
        var pid = process.parentPID
        var seen = Set<Int32>()
        while let index = parents[pid], seen.insert(pid).inserted {
            let parent = processes[index]
            if parent.bundleIdentifier?.lowercased() == GuardTargetApp.claudeDesktopID ||
                parent.enclosingBundleIdentifiers.values.contains(where: { $0.lowercased() == GuardTargetApp.claudeDesktopID }) ||
                parent.executablePath.contains("/Claude.app/") { return true }
            if parent.bundleIdentifier != nil || parent.appBundlePath != nil ||
                DarwinProcessControlBackend.extractAppBundlePath(from: parent.executablePath) != nil { break }
            pid = parent.parentPID
        }
        return false
    }

    // A separate app is a boundary regardless of install location. The two known
    // private app helpers require both the owning target and their own layout.
    private static func canInheritTarget(_ target: GuardTargetApp, child: RunningProcessSnapshot) -> Bool {
        guard let app = child.appBundlePath ?? DarwinProcessControlBackend.extractAppBundlePath(from: child.executablePath)
        else { return child.bundleIdentifier == nil && child.executablePath.hasPrefix("/") }
        switch target.bundleIdentifier?.lowercased() {
        case "com.openai.codex":
            return child.bundleIdentifier?.lowercased() == "com.openai.sky.cuaservice" &&
                app.hasSuffix("/.codex/computer-use/Codex Computer Use.app") &&
                child.executablePath == app + "/Contents/MacOS/SkyComputerUseService"
        case GuardTargetApp.claudeDesktopID:
            guard app.hasSuffix("/claude.app"), child.executablePath == app + "/Contents/MacOS/claude" else {
                return false
            }
            let version = URL(fileURLWithPath: app).deletingLastPathComponent()
            return version.deletingLastPathComponent().path.hasSuffix("/Library/Application Support/Claude/claude-code")
        default:
            return false
        }
    }

    private func matchProcesses(
        _ processes: [RunningProcessSnapshot],
        against targets: [GuardTargetApp],
        excluding disabled: [GuardTargetApp]
    ) -> [ProcessMatch] {
        let enabledIDs = Dictionary(targets.compactMap { target in
            target.bundleIdentifier.map { ($0.lowercased(), target) }
        }, uniquingKeysWith: { first, _ in first })
        let enabledPaths = Dictionary(targets.compactMap { target in
            target.appBundlePath.map { ($0, target) }
        }, uniquingKeysWith: { first, _ in first })
        let disabledIDs = Set(disabled.compactMap { $0.bundleIdentifier?.lowercased() })
        let disabledPaths = Set(disabled.compactMap(\.appBundlePath))
        // A move may leave only the outer identity and the relative path to
        // the disabled app. A relative path can veto, never grant permission.
        let disabledNested = Set(disabledPaths.compactMap { path -> String? in
            let apps = DarwinProcessControlBackend.appBundlePaths(from: path)
            guard apps.count > 1, let outer = apps.first else { return nil }
            return String(path.dropFirst(outer.count))
        })
        let cliTargets = targets.filter { $0.bundleIdentifier == nil && $0.appBundlePath == nil }
        let disabledNames = Set(disabled.compactMap {
            $0.bundleIdentifier == nil && $0.appBundlePath == nil ? $0.processName : nil
        })

        let checkClaude = cliTargets.contains(where: { $0.processName == "claude" })
        // These indexes share the immutable sweep. Avoid copying every process
        // snapshot into the lineage, candidate and child tables on each idle scan.
        var parents: [Int32: Int] = [:]
        var observedIDs: [String: String] = [:]
        func observe(_ id: String, at path: String) {
            let normalized = id.lowercased()
            // Conflicting snapshots cannot supply an identity for another helper.
            observedIDs[path] = observedIDs[path].map { $0 == normalized ? normalized : "" } ?? normalized
        }
        var entries: [(Int, [String])] = []
        entries.reserveCapacity(processes.count)
        for (index, proc) in processes.enumerated() where !isProtectedProcess(proc) {
            if checkClaude { parents[proc.pid] = index }
            let paths = DarwinProcessControlBackend.appBundlePaths(from: proc.executablePath)
            let reported = proc.appBundlePath ?? paths.last
            if let path = reported, let id = proc.bundleIdentifier, paths.contains(path) { observe(id, at: path) }
            for (path, id) in proc.enclosingBundleIdentifiers where paths.contains(path) { observe(id, at: path) }
            entries.append((index, paths))
        }

        var candidates: [Int] = []
        var matchedPIDs = Set<Int32>()
        var matches: [ProcessMatch] = []
        var roots: [(pid: Int32, target: GuardTargetApp)] = []
        func match(_ proc: RunningProcessSnapshot, _ target: GuardTargetApp, _ rule: String, _ priority: Int) {
            guard matchedPIDs.insert(proc.pid).inserted else { return }
            matches.append(ProcessMatch(target: target, process: proc, rule: rule, priority: priority))
            roots.append((proc.pid, target))
        }

        // Resolve explicit identities before following any parent edge. The nearest
        // selected app owns its helpers regardless of configuration or scan order.
        scan: for (index, paths) in entries {
            let proc = processes[index]
            let reported = proc.appBundlePath ?? paths.last
            if let outer = paths.first {
                for path in paths.reversed() {
                    let direct = (path == reported ? proc.bundleIdentifier : proc.enclosingBundleIdentifiers[path])?.lowercased()
                    let id = direct ?? observedIDs[path]
                    if disabledPaths.contains(path) || id.map(disabledIDs.contains) == true { continue scan }
                    if path != outer && !disabledNested.isEmpty {
                        let relative = String(path.dropFirst(outer.count))
                        if disabledNested.contains(relative) {
                            let original = observedIDs[outer].flatMap { enabledIDs[$0]?.appBundlePath }
                            // The owner may already have been reselected at its
                            // new path while the disabled child still has its old one.
                            guard let id, !id.isEmpty, let original,
                                  !disabledPaths.contains(original + relative) else { continue scan }
                        }
                    }

                    let selected = enabledPaths[path]
                    let byID = id.flatMap { enabledIDs[$0] }
                    guard let owner = byID ?? selected else { continue }
                    // A configured bundle ID cannot be replaced with a path match.
                    guard owner.bundleIdentifier == nil || byID != nil else { continue scan }
                    let main = proc.executablePath.hasPrefix(path + "/Contents/MacOS/")
                    if direct == nil && byID != nil {
                        guard !main, proc.executablePath.hasPrefix(path + "/Contents/") else { continue scan }
                    }
                    match(proc, owner, byID != nil && direct != nil ? "BundleID" : "AppBundle", main ? 0 : 2)
                    break
                }
            } else if let id = proc.bundleIdentifier?.lowercased() {
                guard !disabledIDs.contains(id) else { continue }
                if let owner = enabledIDs[id] { match(proc, owner, "BundleID", 0) }
            } else if reported == nil && proc.executablePath.hasPrefix("/") {
                let name = proc.basename
                guard !disabledNames.contains(name) else { continue }
                if let cli = cliTargets.first(where: { $0.processName == name }),
                   name != "claude" || !Self.embeddedClaude(proc, parents: parents, processes: processes) {
                    match(proc, cli, "ProcessName", 1)
                }
            }
            candidates.append(index)
        }

        // Second pass: sweep user-owned descendant processes spawned by matched apps or CLIs
        // whose executables live outside the `.app` bundle (e.g., Claude's embedded `claude-code`
        // or ChatGPT's `Codex Computer Use` / `artifact-sessions` node helpers).
        if !roots.isEmpty {
            var childrenByPPID: [Int32: [Int]] = [:]
            for index in candidates where processes[index].parentPID > 1 {
                childrenByPPID[processes[index].parentPID, default: []].append(index)
            }

            var queue = roots
            var cursor = 0
            while cursor < queue.count {
                let current = queue[cursor]
                cursor += 1
                guard let children = childrenByPPID[current.pid] else { continue }
                for index in children {
                    let child = processes[index]
                    guard !matchedPIDs.contains(child.pid), Self.canInheritTarget(current.target, child: child)
                    else { continue }
                    matchedPIDs.insert(child.pid)
                    matches.append(
                        ProcessMatch(
                            target: current.target,
                            process: child,
                            rule: "Descendant",
                            priority: 4
                        )
                    )
                    queue.append((pid: child.pid, target: current.target))
                }
            }
        }

        // Terminate main GUI processes FIRST so Electron/Chromium/Codex parents cannot respawn
        // helpers mid-sweep, followed by standalone CLIs, helpers, and descendants.
        return matches.sorted { lhs, rhs in
            if lhs.priority != rhs.priority {
                return lhs.priority < rhs.priority
            }
            return lhs.process.pid < rhs.process.pid
        }
    }

    private static func descendantPIDs(of root: Int32, in processes: [RunningProcessSnapshot]) -> Set<Int32> {
        let children = Dictionary(grouping: processes, by: \.parentPID)
        var pending = [root]
        var found = Set<Int32>()
        while let pid = pending.popLast() {
            guard found.insert(pid).inserted else { continue }
            pending.append(contentsOf: (children[pid] ?? []).map(\.pid))
        }
        return found
    }
}

/// Pure, deterministic Kill-Switch policy evaluator separating true security/leak/IP-drift risks
/// from transient upstream disconnects when the router already provides fail-closed isolation.
public enum GuardPolicyEvaluator {
    /// Check IDs representing genuine security, leak, or local-conflict hazards that remain
    /// dangerous even if public IPv4 is currently unavailable.
    public static let offlineSecurityRiskCheckIDs: Set<String> = [
        "dns.txt_ecs_leak",
        "dns.a_record_leak",
        "dns.ipv6_leak",
        "dns.udp_stun_leak",
        "local.system_proxy",
        "local.proxy_processes",
        "local.process_sockets"
    ]

    private static func isSecurityFailure(_ check: CheckItemResult) -> Bool {
        check.status == .fail && (
            check.failureReason == .restrictedRegion || offlineSecurityRiskCheckIDs.contains(check.id)
        )
    }

    private static func isDisconnectFailure(_ check: CheckItemResult) -> Bool {
        guard check.status == .fail else { return false }
        if check.id == "local.gateway_dns" { return true }
        // Older reports have no structured failure reason.
        return check.id == "ip.claude_exit" && (check.failureReason == .unreachable || check.failureReason == nil)
    }

    /// Missing IPv4 alone does not establish a disconnect or rule out regional restrictions.
    public static func isPureOfflineDisconnect(_ report: StabilityReport) -> Bool {
        guard report.snapshot.ipv4 == nil else { return false }
        return !report.checks.contains(where: isSecurityFailure) && report.checks.contains(where: isDisconnectFailure)
    }

    /// Evaluates whether a completed `StabilityReport` should trigger force-termination under `settings`.
    /// Returns the localized trigger reason, or `nil` if no kill should occur.
    public static func triggerReason(
        for report: StabilityReport,
        settings: AppSettings,
        now: Date = Date(),
        skipBaselineMismatch: Bool = false,
        skipFallbackBaselineMismatch: Bool = false
    ) -> String? {
        let reasons = triggerReasons(
            for: report, settings: settings, now: now,
            skipBaselineMismatch: skipBaselineMismatch,
            skipFallbackBaselineMismatch: skipFallbackBaselineMismatch
        )
        return reasons.baseline ?? reasons.risk ?? reasons.disconnect
    }

    /// Collect every applicable rule so removing one cannot revoke the others.
    public static func triggerReasons(
        for report: StabilityReport,
        settings: AppSettings,
        now: Date = Date(),
        skipBaselineMismatch: Bool = false,
        skipFallbackBaselineMismatch: Bool = false
    ) -> (baseline: String?, risk: String?, disconnect: String?, detectedIP: String?) {
        guard settings.autoKillOnAnomalyEnabled,
              !settings.enabledGuardTargets.isEmpty,
              !settings.isGuardPaused(at: now) else {
            return (nil, nil, nil, nil)
        }

        let snapshot = report.snapshot
        var detectedIP = snapshot.ipv4
        var baseline: String?
        var risk: String?
        var disconnect: String?

        if !skipBaselineMismatch && settings.killOnBaselineMismatch {
            func mismatch(ip: String, country: String?) -> String? {
                if settings.matchesAllowedBaseline(ip: ip) == false {
                    return L10n.text("reason.mismatch", settings.baselineSummaryText, ip)
                }
                if let country, settings.matchesAllowedCountry(countryCode: country) == false {
                    return L10n.text("reason.region", settings.allowedCountryCodes.joined(separator: "/"), country, ip)
                }
                return nil
            }

            // A prior main-site confirmation may disqualify the initial fallback,
            // but it cannot invalidate a new trace from the main site itself.
            if let ip = snapshot.mainSiteRetestIPv4,
               let reason = mismatch(ip: ip, country: snapshot.mainSiteRetestCountryCode) {
                baseline = reason
                detectedIP = ip
            } else if let ip = snapshot.ipv4,
                      !skipFallbackBaselineMismatch || snapshot.mainSiteIPv4Verified == true {
                baseline = mismatch(ip: ip, country: snapshot.countryCode)
            }
        }

        if snapshot.ipv4 == nil {
            // A restricted IPv6 trace is actionable even without a usable IPv4.
            if settings.killOnBlockedVerdict {
                let securityFails = report.checks.lazy.filter(isSecurityFailure)
                if !securityFails.isEmpty {
                    let titles = securityFails.prefix(2).map(\.title).joined(separator: L10n.text("list.separator"))
                    risk = L10n.text("reason.security", titles)
                }
            }
            if settings.killOnNetworkUnreachable, let failure = report.checks.first(where: isDisconnectFailure) {
                disconnect = failure.id == "ip.claude_exit" && !failure.detail.isEmpty
                    ? L10n.text("reason.unreachable", failure.detail) : L10n.text("reason.noIPv4")
            }
        } else {
            let failures = report.checks.lazy.filter { $0.status == .fail }
            let gatewayFailed = failures.contains { $0.id == "local.gateway_dns" }
            if gatewayFailed && settings.killOnNetworkUnreachable {
                disconnect = L10n.text("reason.noGateway")
            }
            if settings.killOnBlockedVerdict, report.overallVerdict == .blocked {
                let riskChecks = failures.filter { $0.id != "local.gateway_dns" }
                if !riskChecks.isEmpty {
                    if VerdictEvaluator.onlyCoreOutage(report.checks) {
                        risk = L10n.text("reason.coreUnavailable")
                    } else {
                        let titles = riskChecks.prefix(2).map(\.title).joined(separator: L10n.text("list.separator"))
                        risk = L10n.text("reason.failures", titles)
                    }
                    if baseline == nil, riskChecks.contains(where: {
                        $0.id == "ip.stability_baseline" && $0.failureReason == .restrictedRegion
                    }) {
                        detectedIP = snapshot.mainSiteRetestIPv4
                    }
                } else if !gatewayFailed {
                    risk = L10n.text("reason.risk")
                }
            }
        }
        return (baseline, risk, disconnect, detectedIP)
    }
}
