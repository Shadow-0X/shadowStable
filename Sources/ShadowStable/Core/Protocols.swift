import Foundation

/// Minimal result from a single ultra-lightweight IP check used for passive polling.
public struct QuickIPResult: Codable, Sendable, Equatable, Hashable {
    public let ipv4: String
    public let colo: String?
    public let loc: String?
    public let source: String
    public let fetchedAt: Date

    public init(
        ipv4: String,
        colo: String? = nil,
        loc: String? = nil,
        source: String,
        fetchedAt: Date = Date()
    ) {
        self.ipv4 = ipv4.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedColo = colo?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.colo = (trimmedColo?.isEmpty ?? true) ? nil : trimmedColo
        let trimmedLoc = loc?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        self.loc = (trimmedLoc?.isEmpty ?? true) ? nil : trimmedLoc
        self.source = source
        self.fetchedAt = fetchedAt
    }
}

/// A response without a usable IPv4 proves neither an outage nor a safe exit.
public enum QuickIPOutcome: Sendable, Equatable {
    case valid(QuickIPResult)
    case invalidResponse
    case unreachable

    public var result: QuickIPResult? {
        guard case .valid(let result) = self else { return nil }
        return result
    }
}

/// Ultra-lightweight single-request probe used by `PassiveMonitor` to detect IPv4 drift.
public protocol QuickIPProbing: Sendable {
    func fetchQuickIP() async -> QuickIPResult?
    func fetchGuardQuickIP() async -> QuickIPResult?
    func fetchQuickIPOutcome(guardEnabled: Bool) async -> QuickIPOutcome
    /// Direct authoritative check against `claude.ai/cdn-cgi/trace` used for optional
    /// baseline-mismatch confirmation and Launch Gate recovery verification.
    func fetchClaudeTraceQuickIP() async -> QuickIPResult?
}

public extension QuickIPProbing {
    func fetchGuardQuickIP() async -> QuickIPResult? {
        await fetchQuickIP()
    }

    /// Preserve the nil-as-unreachable contract of probes without response metadata.
    func fetchQuickIPOutcome(guardEnabled: Bool) async -> QuickIPOutcome {
        let result = guardEnabled ? await fetchGuardQuickIP() : await fetchQuickIP()
        return result.map(QuickIPOutcome.valid) ?? .unreachable
    }

    func fetchClaudeTraceQuickIP() async -> QuickIPResult? {
        await fetchQuickIP()
    }
}

/// Policy and runtime context supplied to a full stability verification run.
public struct FullCheckPolicyContext: Sendable, Equatable {
    public let baselineIP: String?
    public let additionalBaselineIPs: [String]
    public let allowedCountryCodes: [String]
    public let previousIP: String?
    public let guardTargets: [GuardTargetApp]
    public let ignoreStripeDependencyWarning: Bool
    // Checks from opposite sides of a route or policy change must never join the same probe.
    var guardRevision: UInt64 = 0
    var tripSequence: UInt64 = 0

    public init(
        baselineIP: String? = nil,
        additionalBaselineIPs: [String] = [],
        allowedCountryCodes: [String] = [],
        previousIP: String? = nil,
        guardTargets: [GuardTargetApp] = [],
        ignoreStripeDependencyWarning: Bool = false
    ) {
        let normalizedPrimary = StabilityReport.normalizeIP(baselineIP)
        self.baselineIP = normalizedPrimary
        self.additionalBaselineIPs = AppSettings.sanitizeAdditionalIPs(
            additionalBaselineIPs,
            excludingPrimary: normalizedPrimary
        )
        self.allowedCountryCodes = AppSettings.sanitizeCountryCodes(allowedCountryCodes)
        self.previousIP = StabilityReport.normalizeIP(previousIP)
        self.guardTargets = guardTargets
        self.ignoreStripeDependencyWarning = ignoreStripeDependencyWarning
    }

    public init(settings: AppSettings, previousIP: String?, guardRevision: UInt64 = 0, tripSequence: UInt64 = 0) {
        self.init(
            baselineIP: settings.baselineIP,
            additionalBaselineIPs: settings.additionalBaselineIPs,
            allowedCountryCodes: settings.allowedCountryCodes,
            previousIP: previousIP,
            guardTargets: settings.guardTargetApps,
            ignoreStripeDependencyWarning: settings.ignoreStripeDependencyWarning
        )
        self.guardRevision = guardRevision
        self.tripSequence = tripSequence
    }
}

/// Full multi-check stability probe executed on app open, manual verification,
/// or when passive monitoring detects an actual IPv4 change.
public protocol StabilityProbing: Sendable {
    func runFullCheck(
        trigger: RecordTrigger,
        baselineIP: String?,
        previousIP: String?
    ) async -> StabilityReport

    func runFullCheck(
        trigger: RecordTrigger,
        context: FullCheckPolicyContext
    ) async -> StabilityReport
}

public extension StabilityProbing {
    func runFullCheck(
        trigger: RecordTrigger,
        context: FullCheckPolicyContext
    ) async -> StabilityReport {
        await runFullCheck(
            trigger: trigger,
            baselineIP: context.baselineIP,
            previousIP: context.previousIP
        )
    }
}

/// Event emitted when `PassiveMonitor` escalates an IP change (or first baseline)
/// into a full stability report and persists it.
public struct PassiveCheckEvent: Sendable, Equatable {
    public let report: StabilityReport
    public let entry: IPHistoryEntry
    public let previousIP: String?
    public let newIP: String?
    public let trigger: RecordTrigger

    var hasIPChange: Bool {
        StabilityReport.computeIPChange(currentIP: newIP, previousIP: previousIP)
    }

    public init(
        report: StabilityReport,
        entry: IPHistoryEntry,
        previousIP: String?,
        newIP: String?,
        trigger: RecordTrigger
    ) {
        self.report = report
        self.entry = entry
        self.previousIP = previousIP
        self.newIP = newIP
        self.trigger = trigger
    }
}

/// Read-only runtime telemetry snapshot exposed by `PassiveMonitor` for UI display.
public struct PassiveMonitorStatus: Sendable, Equatable {
    public let isRunning: Bool
    public let intervalMinutes: Int
    public let lastQuickCheckAt: Date?
    public let lastQuickIP: String?
    public let lastQuickSource: String?
    public let lastQuickColo: String?
    public let lastEscalationAt: Date?
    public let networkSatisfied: Bool
    public let lastSuccessfulQuickAt: Date?
    public let routeChangedAt: Date?
    public let isRechecking: Bool

    // A full sampling interval, the timer's leeway and the probe budget.
    static func freshnessWindow(minutes: Int) -> TimeInterval {
        TimeInterval(minutes * 60 + min(60, minutes * 10) + 15)
    }

    public init(
        isRunning: Bool,
        intervalMinutes: Int,
        lastQuickCheckAt: Date?,
        lastQuickIP: String?,
        lastQuickSource: String?,
        lastQuickColo: String?,
        lastEscalationAt: Date?,
        networkSatisfied: Bool,
        lastSuccessfulQuickAt: Date? = nil,
        routeChangedAt: Date? = nil,
        isRechecking: Bool = false
    ) {
        self.isRunning = isRunning
        self.intervalMinutes = intervalMinutes
        self.lastQuickCheckAt = lastQuickCheckAt
        self.lastQuickIP = lastQuickIP
        self.lastQuickSource = lastQuickSource
        self.lastQuickColo = lastQuickColo
        self.lastEscalationAt = lastEscalationAt
        self.networkSatisfied = networkSatisfied
        self.lastSuccessfulQuickAt = lastSuccessfulQuickAt ?? (lastQuickIP == nil ? nil : lastQuickCheckAt)
        self.routeChangedAt = routeChangedAt
        self.isRechecking = isRechecking
    }
}

/// Immediate anomaly signal emitted by `PassiveMonitor` BEFORE waiting for a full report,
/// so a confirmed policy match does not have to wait for unrelated checks.
public enum ImmediateAnomalyKind: Sendable, Equatable {
    case baselineMismatch(detectedIP: String, baselineIP: String)
    case countryNotAllowed(detectedCountry: String, allowedCountries: [String], detectedIP: String)
    case egressUnreachable
    case networkPathLost

    public var reasonDescription: String {
        switch self {
        case .baselineMismatch(let detectedIP, let baselineIP):
            return L10n.text("reason.mismatch", baselineIP, detectedIP)
        case .countryNotAllowed(let detectedCountry, let allowedCountries, let detectedIP):
            return L10n.text("reason.region", allowedCountries.joined(separator: "/"), detectedCountry, detectedIP)
        case .egressUnreachable:
            return L10n.text("reason.allFailed")
        case .networkPathLost:
            return L10n.text("reason.local")
        }
    }
}

public struct ImmediateAnomalyEvent: Sendable, Equatable {
    public let kind: ImmediateAnomalyKind
    public let trigger: RecordTrigger
    public let detectedIP: String?
    public let previousIP: String?
    public let baselineIP: String?
    public let timestamp: Date

    public init(
        kind: ImmediateAnomalyKind,
        trigger: RecordTrigger,
        detectedIP: String? = nil,
        previousIP: String? = nil,
        baselineIP: String? = nil,
        timestamp: Date = Date()
    ) {
        self.kind = kind
        self.trigger = trigger
        self.detectedIP = detectedIP
        self.previousIP = previousIP
        self.baselineIP = baselineIP
        self.timestamp = timestamp
    }
}

/// Lightweight snapshot of a running user-owned macOS process used by `ProcessGuardManager`.
public struct RunningProcessSnapshot: Sendable, Equatable {
    public let pid: Int32
    public let parentPID: Int32
    public let uid: UInt32
    public let executablePath: String
    public let bundleIdentifier: String?
    public let appBundlePath: String?
    public let startTimeMicros: UInt64?
    /// Verified enclosing applications, keyed by their actual .app directories.
    /// A nested helper's own identifier remains distinct from its owners'.
    public let enclosingBundleIdentifiers: [String: String]

    public init(
        pid: Int32,
        parentPID: Int32 = 0,
        uid: UInt32,
        executablePath: String,
        bundleIdentifier: String? = nil,
        appBundlePath: String? = nil,
        startTimeMicros: UInt64? = nil,
        enclosingBundleIdentifiers: [String: String] = [:]
    ) {
        self.pid = pid
        self.parentPID = parentPID
        self.uid = uid
        self.executablePath = executablePath
        self.bundleIdentifier = bundleIdentifier
        self.appBundlePath = appBundlePath
        self.startTimeMicros = startTimeMicros
        self.enclosingBundleIdentifiers = enclosingBundleIdentifiers
    }

    public var basename: String {
        URL(fileURLWithPath: executablePath).lastPathComponent
    }

    /// Exiting launchers can change PPID without changing the launched instance.
    func isSameInstance(as expected: RunningProcessSnapshot) -> Bool {
        guard let birth = startTimeMicros, birth > 0 else { return self == expected }
        return pid == expected.pid && uid == expected.uid && birth == expected.startTimeMicros &&
            executablePath == expected.executablePath && bundleIdentifier == expected.bundleIdentifier &&
            appBundlePath == expected.appBundlePath && enclosingBundleIdentifiers == expected.enclosingBundleIdentifiers
    }
}

/// Status of the original process instance, never just the liveness of a PID.
public enum ProcessInstanceState: Sendable, Equatable {
    case exited, reused, running, unknown
}

/// Abstraction over OS process enumeration & termination for safe, deterministic unit testing.
public protocol ProcessControlBackend: Sendable {
    var currentPID: Int32 { get }
    var currentUID: UInt32 { get }
    func listUserProcesses() -> [RunningProcessSnapshot]
    /// A read-only polling hint. False falls back to a fresh target search.
    func isRunningInstance(_ expected: RunningProcessSnapshot) -> Bool
    @discardableResult
    func forceTerminate(pid: Int32, bundleIdentifier: String?) -> Bool
    func forceTerminate(_ expected: RunningProcessSnapshot, ifCurrent: @Sendable () -> Bool) -> Bool
    func instanceState(pid: Int32, startTimeMicros: UInt64) -> ProcessInstanceState
}

public extension ProcessControlBackend {
    func isRunningInstance(_ expected: RunningProcessSnapshot) -> Bool { false }

    func instanceState(pid: Int32, startTimeMicros: UInt64) -> ProcessInstanceState { .unknown }

    func forceTerminate(_ expected: RunningProcessSnapshot, ifCurrent: @Sendable () -> Bool) -> Bool {
        guard listUserProcesses().contains(where: { $0.isSameInstance(as: expected) }), ifCurrent() else { return false }
        return forceTerminate(pid: expected.pid, bundleIdentifier: expected.bundleIdentifier)
    }
}
