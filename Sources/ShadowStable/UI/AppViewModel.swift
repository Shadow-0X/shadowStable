import AppKit
import Foundation
import Observation

/// Main-actor observable state coordinator for shadowStable.
///
/// Decoupled from concrete network probes via `QuickIPProbing` and `StabilityProbing`.
/// No repeating UI timer. Refresh on events, on demand or when a displayed reading expires.
/// Split by responsibility across:
/// - `AppViewModel.swift` (state, lifecycle, active/passive orchestration)
/// - `AppViewModel+Guard.swift` (Kill-Switch guard, Launch Gate, timed pause, target CRUD)
/// - `AppViewModel+Settings.swift` (baseline/country allowlists, serialized settings persistence)
/// - `AppViewModel+History.swift` (history filtering, exports, diagnostic summary, clipboard/toast)
@Observable
@MainActor
public final class AppViewModel {
    // MARK: - Navigation & Feedback

    public var selectedTab: AppTab = .overview
    var informationSheet: InformationSheet?
    let updates: SoftwareUpdates
    public var toastMessage: ToastMessage?
    public var lastErrorMessage: String?

    // MARK: - View Interaction State (kept on @Observable model for CommandLineTools compatibility)

    public var expandedCheckIDs: Set<String> = []
    public var showClearHistoryConfirmation: Bool = false
    public var showManualKillConfirmation: Bool = false
    public var editingHistoryEntry: IPHistoryEntry?
    public var historyNoteDraft: String = ""
    public var manualBaselineInput: String = ""
    public var baselineInputError: String?
    public var additionalBaselineInput: String = ""
    public var allowedCountryInput: String = ""
    public var allowlistInputError: String?
    public var customGuardProcessInput: String = ""
    public var customGuardDisplayNameInput: String = ""
    public var guardInputError: String?

    // MARK: - Anomaly Kill-Switch Guard Runtime State

    public internal(set) var lastGuardAction: GuardActionRecord? {
        didSet {
            guard oldValue?.id != lastGuardAction?.id else { return }
            guardObservationTask?.cancel()
            guardObservationTask = nil
            lastGuardObservation = nil
        }
    }
    public internal(set) var lastGuardObservation: GuardObservation?
    public internal(set) var guardTargetRunningPIDs: [UUID: [Int32]] = [:]
    public internal(set) var runningUserApps: [GuardTargetApp] = []
    // Each enabled rule owns its lock until recovery or explicit revocation.
    internal struct TripReasons {
        var baseline: String?
        var risk: String?
        var disconnect: String?
        var failedChecks: Set<String> = []
        var reason: String? { risk ?? disconnect ?? baseline }
    }
    internal var tripReasons = TripReasons()
    @ObservationIgnored internal var outageReview: CoreOutageReview?
    @ObservationIgnored internal var lastActionInstant: ContinuousClock.Instant?
    @ObservationIgnored internal var pendingRiskDecisions = 0
    public var isGuardTripped: Bool { tripReasons.reason != nil }
    public var guardTripReason: String? { tripReasons.reason.map(L10n.serviceText) }
    public internal(set) var guardTrippedAt: Date?
    public var isGuardTrippedByBaselineOnly: Bool {
        tripReasons.baseline != nil && tripReasons.risk == nil && tripReasons.disconnect == nil
    }

    // MARK: - Active Check & Latest Report State

    @ObservationIgnored internal var restoredReportID: UUID?
    internal var displayedEgress: EgressStatus = .waiting
    internal var launchReviewExpired = false
    @ObservationIgnored internal var expiryTask: Task<Void, Never>?
    @ObservationIgnored private(set) var expiredThrough: Date?
    public internal(set) var latestReport: StabilityReport? {
        didSet {
            if oldValue?.id != latestReport?.id {
                cancelWarningReview()
                reviewedReport = nil
                warningNotes = []
            }
            scheduleEvidenceExpiry()
        }
    }
    // Partial results are presentation state, never evidence for a launch or a recovery.
    internal var reviewedReport: StabilityReport?
    internal var warningNotes: [WarningReviewNote] = []
    internal var displayReport: StabilityReport? { reviewedReport ?? latestReport }
    @ObservationIgnored var warningReviewTask: Task<Void, Never>?
    @ObservationIgnored var waitForReview: @Sendable (ContinuousClock.Instant) async throws -> Void = {
        try await Task.sleep(until: $0, tolerance: .milliseconds(100), clock: .continuous)
    }
    public internal(set) var isChecking: Bool = false
    public internal(set) var activeCheckTrigger: RecordTrigger?
    public internal(set) var hasBootstrapped: Bool = false
    public internal(set) var settingsLoadFailed: Bool = false
    internal var settingsSaveFailed = false
    internal var settingsSavePending = false

    // MARK: - History & Filtering State

    public internal(set) var historyEntries: [IPHistoryEntry] = []
    internal var guardReceipts: [GuardReceipt] = []
    internal var receiptSaveFailed = false
    @ObservationIgnored internal var pendingReceipts: [ReceiptChange] = []
    @ObservationIgnored internal var receiptSaveTask: Task<Void, Never>?
    public var historyFilterMode: HistoryFilterMode = .all
    public var historyBaselineMismatchOnly: Bool = false
    public var historySearchText: String = ""

    // MARK: - Settings & Passive Monitor Telemetry

    public internal(set) var settings: AppSettings = .default
    public internal(set) var launchAtLoginStatus: LaunchAtLoginManager.Status = .missing
    public var launchAtLoginInstalled: Bool { launchAtLoginStatus == .matching }
    public internal(set) var passiveStatus: PassiveMonitorStatus = PassiveMonitorStatus(
        isRunning: false,
        intervalMinutes: AppSettings.defaultCheckIntervalMinutes,
        lastQuickCheckAt: nil,
        lastQuickIP: nil,
        lastQuickSource: nil,
        lastQuickColo: nil,
        lastEscalationAt: nil,
        networkSatisfied: true
    ) {
        didSet {
            // A longer polling interval cannot revive an already expired sample.
            if oldValue.isRunning && passiveStatus.isRunning && passiveStatus.intervalMinutes > oldValue.intervalMinutes {
                let lifetime = PassiveMonitorStatus.freshnessWindow(minutes: oldValue.intervalMinutes)
                expiredThrough = max(expiredThrough ?? .distantPast, Date().addingTimeInterval(-lifetime))
            }
            scheduleEvidenceExpiry()
        }
    }

    // MARK: - AppKit Integration Hook

    public var onStatusBarNeedsUpdate: (@MainActor () -> Void)?

    // MARK: - Dependencies

    public let historyStore: HistoryStore
    public let passiveMonitor: PassiveMonitor
    public let launchAtLoginManager: LaunchAtLoginManager
    public let notificationService: NotificationService
    public let processGuard: ProcessGuardManager

    internal let quickProbe: any QuickIPProbing
    internal let stabilityProbe: any StabilityProbing

    // MARK: - Internal Task & Coordination State

    internal let appOpenGuardInterval: TimeInterval
    internal let enableLaunchGateObserver: Bool
    internal var lastAppOpenTriggerAt: Date?
    internal var lastGuardNotificationAt: Date?
    internal var activeCheckTask: Task<Void, Never>?
    internal var toastDismissTask: Task<Void, Never>?
    internal var guardStatusRefreshTask: Task<Void, Never>?
    @ObservationIgnored internal var guardObservationTask: Task<Void, Never>?
    @ObservationIgnored internal var guardHistoryTask: Task<Void, Never>?
    @ObservationIgnored internal var pendingGuardHistory: [IPHistoryEntry] = []
    internal var guardStatusScanTask: Task<Void, Never>?
    internal var guardScanGeneration: UInt64 = 0
    internal var guardPauseResumeTask: Task<Void, Never>?
    internal var launchGateObserverToken: NSObjectProtocol?
    internal var launchGateInFlightPIDs: Set<Int32> = []
    internal let launchGateRevision = GuardRevision()
    internal var isShuttingDown = false
    internal var lastRecoveryReview: RecoveryReview = .recheck
    internal var verifiedRevision: UInt64?
    internal var verifiedReportID: UUID?
    internal var monitorUpdateTask: Task<Void, Never>?
    @ObservationIgnored internal var pendingGuardCheckRevision: UInt64?
    internal var settingsSaveRevision: UInt64 = 0
    internal var settingsSaveTask: Task<Bool, Never>?

    public init(
        quickProbe: any QuickIPProbing,
        stabilityProbe: any StabilityProbing,
        historyStore: HistoryStore = HistoryStore(),
        passiveMonitor: PassiveMonitor? = nil,
        launchAtLoginManager: LaunchAtLoginManager = LaunchAtLoginManager(),
        notificationService: NotificationService = NotificationService(),
        processGuard: ProcessGuardManager = ProcessGuardManager(),
        appOpenGuardInterval: TimeInterval = 3.0,
        enableLaunchGateObserver: Bool = true
    ) {
        self.quickProbe = quickProbe
        self.stabilityProbe = stabilityProbe
        self.historyStore = historyStore
        self.updates = SoftwareUpdates(store: historyStore)
        self.passiveMonitor = passiveMonitor ?? PassiveMonitor(
            quickProbe: quickProbe,
            stabilityProbe: stabilityProbe,
            historyStore: historyStore
        )
        self.launchAtLoginManager = launchAtLoginManager
        self.notificationService = notificationService
        self.processGuard = processGuard
        self.appOpenGuardInterval = max(0, appOpenGuardInterval)
        self.enableLaunchGateObserver = enableLaunchGateObserver
    }

    // MARK: - Derived Properties

    public var currentIPv4: String? { egress.reading?.ip }

    /// Live baseline match check against current `settings` allowlist (primary + backups) and current IPv4.
    public var liveMatchesBaseline: Bool? {
        settings.matchesAllowedBaseline(ip: currentIPv4)
    }

    public var isGuardPaused: Bool {
        settings.isGuardPaused()
    }

    public var activeGuardPausedUntil: Date? {
        settings.activeGuardPausedUntil()
    }

    /// `true` when latest report is a pure offline disconnect (`ipv4 == nil` with zero leak/proxy failures),
    /// auto-kill is enabled, and `killOnNetworkUnreachable` is off — drives the Overview clarification hint.
    public var isPureOfflineWithoutKill: Bool {
        guard let report = latestReport,
              settings.autoKillOnAnomalyEnabled,
              !settings.killOnNetworkUnreachable,
              !settings.isGuardPaused() else {
            return false
        }
        return GuardPolicyEvaluator.isPureOfflineDisconnect(report)
    }

    /// Whether manual emergency termination is authorized and available.
    public var canExecuteManualEmergencyKill: Bool {
        hasBootstrapped && !isShuttingDown && !settings.enabledGuardTargets.isEmpty
    }

    /// Launchable `.app` bundles among enabled guard targets (for menu bar safe-launch menu).
    public var launchableGuardTargets: [GuardTargetApp] {
        settings.enabledGuardTargets.filter { target in
            guard let path = target.appBundlePath else { return false }
            return path.lowercased().hasSuffix(".app") && FileManager.default.fileExists(atPath: path)
        }
    }

    /// Only a fresh in-session review on the current route can enable a launch shortcut.
    public var canSafelyLaunchProtectedApps: Bool {
        guard !isShuttingDown, !isChecking, !passiveMonitor.revision.isChecking, !isGuardTripped, let report = latestReport,
              report.id == verifiedReportID, verifiedRevision == passiveMonitor.revision.current,
              !launchReviewExpired, RecoveryReview.isFresh(report),
              currentIPv4 == report.snapshot.ipv4, lastRecoveryReview.allowsLaunch else { return false }
        return settings.allowsLaunch(ip: report.snapshot.ipv4, country: report.snapshot.countryCode)
    }

    public var totalRecordsCount: Int {
        historyEntries.count
    }

    public var uniqueIPCount: Int {
        Set(historyEntries.compactMap(\.ipv4)).count
    }

    public var ipChangeEventsCount: Int {
        historyEntries.reduce(into: 0) { count, entry in
            if entry.ipChangedFromPrevious {
                count += 1
            }
        }
    }

    public var activeRecordsCount: Int {
        historyEntries.reduce(into: 0) { count, entry in
            if !entry.trigger.isPassive {
                count += 1
            }
        }
    }

    public var passiveRecordsCount: Int {
        historyEntries.count - activeRecordsCount
    }

    public var hasBaselineMismatchesInHistory: Bool {
        historyEntries.contains { $0.matchesBaseline == false }
    }

    public var filteredHistoryEntries: [IPHistoryEntry] {
        let query = historySearchText.trimmingCharacters(in: .whitespacesAndNewlines)

        return historyEntries.filter { entry in
            switch historyFilterMode {
            case .all:
                break
            case .activeOnly:
                if entry.trigger.isPassive { return false }
            case .passiveOnly:
                if !entry.trigger.isPassive { return false }
            case .changedOnly:
                if !entry.ipChangedFromPrevious { return false }
            }

            if historyBaselineMismatchOnly && entry.matchesBaseline != false {
                return false
            }

            if !query.isEmpty && !entry.matches(searchQuery: query) {
                return false
            }

            return true
        }
    }

    public var hasActiveHistoryFilters: Bool {
        historyFilterMode != .all
            || historyBaselineMismatchOnly
            || !historySearchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public var dataDirectoryURL: URL {
        historyStore.baseDirectory
    }

    // MARK: - Lifecycle

    /// Loads persisted history/settings, reconciles LaunchAgent state, and starts PassiveMonitor.
    public func bootstrap() async {
        guard !hasBootstrapped, !isShuttingDown else { return }

        let loaded = await historyStore.loadAll()
        let receipts = await historyStore.guardReceipts()
        let settingsFailed = await historyStore.didSettingsFailToLoad()
        let corruptionWarnings = await historyStore.consumeCorruptionWarnings()
        guard !isShuttingDown, !hasBootstrapped else { return }
        historyEntries = loaded.history
        guardReceipts = receipts
        restoredReportID = loaded.latestReport?.id
        latestReport = loaded.latestReport
        settingsLoadFailed = settingsFailed
        var resolvedSettings = loaded.settings
        if settingsFailed {
            // Existing settings on disk could not be read or decoded; never authorize
            // default targets automatically without explicit user confirmation.
            resolvedSettings.guardTargetApps = []
        }

        launchAtLoginStatus = launchAtLoginManager.status
        let settingsFileMissing = !FileManager.default.fileExists(atPath: historyStore.settingsFileURL.path)
        var settingsNeedsSave = settingsFileMissing && !settingsFailed
        if !settingsFailed, launchAtLoginStatus != .conflict, resolvedSettings.launchAtLogin != launchAtLoginInstalled {
            resolvedSettings.launchAtLogin = launchAtLoginInstalled
            settingsNeedsSave = true
        }
        // Automatically clear any expired timed pause left over from an earlier session.
        if !settingsFailed, let pausedUntil = resolvedSettings.guardPausedUntil, pausedUntil <= Date() {
            resolvedSettings.guardPausedUntil = nil
            settingsNeedsSave = true
        }
        settings = resolvedSettings
        scheduleGuardAutoResumeIfNeeded()
        if enableLaunchGateObserver { installLaunchGateObserver() }
        await passiveMonitor.connect(GuardMonitorHooks(
            context: { [weak self] tick in
                guard let self, !self.isShuttingDown else { return (.default, nil, false, false) }
                let review = tick.map { self.takeLockReview($0) } ?? false
                return (self.settings, self.previousRecordedIP, self.needsCLIGate, review)
            },
            cliGate: { [weak self] stamp, origin in
                await self?.enforceCLIGate(stamp: stamp, origin: origin)
            },
            anomaly: { [weak self] event, stamp, origin in
                await self?.handleImmediateAnomaly(event, stamp: stamp, origin: origin)
            },
            recordAction: { [weak self] action, settings, previous in
                self?.recordImmediateAction(action, settings: settings, previousIP: previous)
            },
            report: { [weak self] report, action, stamp, origin, confirmedAllowed, trip in
                await self?.acceptReport(report, priorAction: action, stamp: stamp, origin: origin,
                                         confirmedAllowed: confirmedAllowed, tripAtStart: trip)
            },
            failure: { [weak self] message in
                self?.lastErrorMessage = message
                self?.showToast(L10n.text("toast.passiveFailed", message), style: .error)
            },
            telemetryChanged: { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self, !self.isShuttingDown else { return }
                    await self.refreshPassiveStatus()
                }
            },
            sampler: ProcessGuardManager.ActivitySampler(manager: processGuard)
        ))
        await passiveMonitor.setEventHandler { [weak self] event in
            await self?.handlePassiveEvent(event)
        }
        guard !isShuttingDown else { return }
        // Also runs on a quiet login launch, where no appOpen full check follows.
        await passiveMonitor.configure(settings, checkImmediately: settings.guardEnabled)
        guard !isShuttingDown else { return }
        if settingsNeedsSave {
            do {
                try await historyStore.saveSettings(settings)
            } catch {
                settingsSaveFailed = true
            }
        }
        if settings.notifyOnIPChange {
            notificationService.requestAuthorizationIfNeeded()
        } else {
            notificationService.configureIfPossible()
        }
        passiveStatus = await passiveMonitor.currentStatus()
        refreshGuardTargetsStatus()
        hasBootstrapped = true
        updates.onChange = { [weak self] in self?.notifyStatusBar() }
        await updates.activate()
        guard !isShuttingDown else { return }
        notifyStatusBar()

        if let firstWarning = corruptionWarnings.first {
            showToast(firstWarning, style: .warning)
        } else if launchAtLoginStatus == .conflict {
            showToast(L10n.text("login.conflict"), style: .warning)
        }
    }

    /// Cleanly cancels active tasks and halts PassiveMonitor prior to application termination.
    public func beginShutdown() {
        isShuttingDown = true
        cancelWarningReview()
        updates.stop()
        expiryTask?.cancel()
        expiryTask = nil
        showManualKillConfirmation = false
        guardObservationTask?.cancel()
        guardObservationTask = nil
        passiveMonitor.revision.advance()
        monitorUpdateTask?.cancel()
        removeLaunchGateObserver()
        notifyStatusBar()
    }

    public func shutdown() async {
        beginShutdown()
        activeCheckTask?.cancel()
        activeCheckTask = nil
        toastDismissTask?.cancel()
        toastDismissTask = nil
        guardStatusRefreshTask?.cancel()
        guardStatusRefreshTask = nil
        guardStatusScanTask?.cancel()
        guardStatusScanTask = nil
        guardPauseResumeTask?.cancel()
        guardPauseResumeTask = nil
        await passiveMonitor.stop()
        await guardHistoryTask?.value
        guardHistoryTask = nil
        await receiptSaveTask?.value
        receiptSaveTask = nil
        _ = await settingsSaveTask?.value
        settingsSaveTask = nil
        await updates.flush()
    }

    /// Refreshes lightweight passive monitor telemetry on demand (e.g. tab open / menu open).
    public func refreshPassiveStatus(notifyStatusBar shouldNotifyStatusBar: Bool = true) async {
        let status = await passiveMonitor.currentStatus()
        guard !isShuttingDown, !Task.isCancelled else { return }
        if passiveStatus != status { passiveStatus = status }
        if shouldNotifyStatusBar {
            notifyStatusBar()
        }
    }

    // MARK: - Active & Passive Checks

    /// Triggers an active full verification & history recording (`appOpen` or `manualClick`).
    /// Applies a ~3s duplicate-trigger guard for `appOpen` events.
    public func triggerActiveCheck(_ trigger: RecordTrigger) {
        triggerActiveCheck(trigger, launchConfirmation: nil)
    }

    internal func triggerActiveCheck(_ trigger: RecordTrigger, launchConfirmation: UInt64?) {
        guard !isShuttingDown else { return }
        if trigger == .appOpen {
            let now = Date()
            if isChecking {
                return
            }
            if let last = lastAppOpenTriggerAt, now.timeIntervalSince(last) < appOpenGuardInterval {
                return
            }
            lastAppOpenTriggerAt = now
        } else if isChecking {
            return
        }

        isChecking = true
        activeCheckTrigger = trigger
        lastErrorMessage = nil
        notifyStatusBar()

        activeCheckTask = Task { [weak self] in
            guard let self else { return }
            await self.executeActiveCheck(trigger: trigger, launchConfirmation: launchConfirmation)
        }
    }

    internal var previousRecordedIP: String? {
        historyEntries.first(where: { $0.ipv4 != nil })?.ipv4 ?? latestReport?.snapshot.ipv4
    }

    private func executeActiveCheck(trigger: RecordTrigger, launchConfirmation: UInt64?) async {
        defer {
            isChecking = false
            activeCheckTrigger = nil
            notifyStatusBar()
        }
        if !hasBootstrapped { await bootstrap() }
        guard !Task.isCancelled, !isShuttingDown else { return }
        let stamp = passiveMonitor.revision.current
        if let launchConfirmation, launchConfirmation != stamp { return }
        var trip = passiveMonitor.revision.tripSequence
        var since = ContinuousClock.now - (trigger == .appOpen ? .seconds(appOpenGuardInterval) : .zero)
        if settings.guardEnabled {
            let review = await passiveMonitor.foregroundReview(stamp: stamp, since: since,
                                                              waitForFull: trigger == .manualClick)
            guard accepts(stamp) else { return }
            if review.covered && trigger == .manualClick && tripReasons.risk != nil {
                // The older check enforced its decision first. An explicit
                // recheck of a remaining risk needs a new sample after that lock.
                trip = passiveMonitor.revision.tripSequence
                since = .now
            } else if review.covered {
                if launchConfirmation == stamp { passiveMonitor.revision.completeRecoveryReview(at: stamp) }
                return
            }
        }
        // A window open can reuse a just-finished passive check. Keep its scheduled review.
        cancelWarningReview()
        let checkSettings = settings
        let context = FullCheckPolicyContext(settings: checkSettings, previousIP: previousRecordedIP,
                                             guardRevision: stamp, tripSequence: trip)
        let origin = GuardCheckStart(trigger)
        let report = await stabilityProbe.runFullCheck(trigger: trigger, context: context)
        guard accepts(stamp) else { return }
        // A timer review can have started while the foreground probe was pending.
        let review = await passiveMonitor.foregroundReview(stamp: stamp, since: since)
        guard accepts(stamp) else { return }
        if review.covered {
            if launchConfirmation == stamp { passiveMonitor.revision.completeRecoveryReview(at: stamp) }
            return
        }
        let wasLocked = isGuardTripped
        let action = await acceptReport(report, priorAction: nil, stamp: stamp, origin: origin,
                                        confirmedAllowed: review.confirmedAllowed || launchConfirmation == stamp,
                                        tripAtStart: trip)
        guard accepts(stamp) else { return }
        if launchConfirmation == stamp { passiveMonitor.revision.completeRecoveryReview(at: stamp) }
        do {
            let note = report.automaticDiagnosticNote(guardAction: action)
            let (savedReport, _) = try await historyStore.recordReport(report, note: note, guardActionID: action?.receiptID)
            let entries = await historyStore.getHistory()
            guard accepts(stamp), latestReport?.id == report.id else { return }
            historyEntries = entries
            latestReport = savedReport
            lastErrorMessage = nil
            if action == nil && trigger == .manualClick {
                let attention = ReportAttention(savedReport, rules: settings.checkAlerts)
                if isGuardTripped {
                    showToast(L10n.text("recovery.stillLocked"), style: .warning)
                } else if wasLocked, verifiedReportID == savedReport.id, lastRecoveryReview.allowsLaunch {
                    showToast(L10n.text("recovery.released"), style: .success)
                } else {
                    let label = attention.noPendingAlerts ? L10n.text("ui.menu.noAlerts") : attention.verdict.shortLabel
                    showToast(L10n.text("toast.saved", label), style: attention.verdict == .ready ? .success : .warning)
                }
            }
        } catch {
            if let action {
                recordImmediateAction(action, settings: checkSettings, previousIP: context.previousIP)
            }
            guard accepts(stamp) else { return }
            lastErrorMessage = error.localizedDescription
            showToast(L10n.text("toast.recordFailed", error.localizedDescription), style: .error)
        }
        passiveStatus = await passiveMonitor.currentStatus(afterFullCheck: true)
        if accepts(stamp) { refreshGuardTargetsStatus() }
    }

    internal func notifyStatusBar() {
        onStatusBarNeedsUpdate?()
    }
}
