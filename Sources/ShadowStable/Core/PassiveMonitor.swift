import AppKit
import Foundation
import Network
import os

/// Shared by the monitor and UI so a policy change or stop can revoke a signal
/// synchronously, including while the backend is enumerating processes.
final class GuardRevision: Sendable {
    private let state = OSAllocatedUnfairLock(initialState: (
        revision: UInt64(0),
        barrier: UInt64(0),
        policyBarrier: UInt64(0),
        checking: 0,
        trip: UInt64(0),
        recoveryReview: UInt64?.none
    ))
    var current: UInt64 { state.withLock { $0.revision } }
    // A repeated outage can enforce a new lock without changing the route.
    // Fence recovery separately so a repeated sample never starves full checks.
    var tripSequence: UInt64 { state.withLock { $0.trip } }
    func invalidateRecovery() { state.withLock { $0.trip &+= 1 } }
    var isChecking: Bool { state.withLock { $0.checking > 0 } }
    @discardableResult func advance(routeChanged: Bool = false) -> UInt64 {
        state.withLock {
            $0.revision &+= 1
            $0.barrier = $0.revision
            if !routeChanged { $0.policyBarrier = $0.revision }
            $0.checking = 0
            $0.recoveryReview = nil
            return $0.revision
        }
    }

    // A route event retires old network evidence. An existing risk or disconnect
    // lock survives until recovery, revocation or shutdown. Baseline reviews
    // still require evidence from the current route.
    func launchRevision(since stamp: UInt64, underIndependentLock: Bool = false) -> UInt64? {
        state.withLock { stamp >= (underIndependentLock ? $0.policyBarrier : $0.barrier) ? $0.revision : nil }
    }

    func acceptsLaunch(since stamp: UInt64, underIndependentLock: Bool = false) -> Bool {
        !Task.isCancelled && launchRevision(since: stamp, underIndependentLock: underIndependentLock) != nil
    }

    func expectRecoveryReview(at revision: UInt64) {
        state.withLock {
            guard $0.revision == revision else { return }
            $0.recoveryReview = revision
        }
    }

    func completeRecoveryReview(at revision: UInt64) {
        state.withLock {
            if $0.recoveryReview == revision { $0.recoveryReview = nil }
        }
    }

    func beginCheck(_ revision: UInt64) -> Bool {
        state.withLock {
            guard revision == $0.revision else { return false }
            $0.checking += 1
            return true
        }
    }

    func endCheck(_ revision: UInt64) {
        state.withLock { if $0.revision == revision { $0.checking = max(0, $0.checking - 1) } }
    }

    func supersedeFromCheck(_ revision: UInt64) -> (next: UInt64, carriesRecoveryReview: Bool)? {
        state.withLock {
            guard revision == $0.revision else { return nil }
            $0.revision &+= 1
            $0.checking = 1
            let carries = $0.recoveryReview == revision
            if carries { $0.recoveryReview = nil }
            return ($0.revision, carries)
        }
    }

    func accepts(_ revision: UInt64) -> Bool { !Task.isCancelled && revision == current }
}

/// A path or wake callback has a known receipt time. For silent changes only
/// the beginning of the check is observable, never the actual route change.
struct GuardCheckStart: Sendable {
    let trigger: RecordTrigger
    let instant: ContinuousClock.Instant

    init(_ trigger: RecordTrigger, at instant: ContinuousClock.Instant = .now) {
        self.trigger = trigger
        self.instant = instant
    }

    func elapsedMS(to time: ContinuousClock.Instant = .now) -> Int {
        Int((time - instant) / .milliseconds(1))
    }
}

struct GuardMonitorHooks: Sendable {
    let context: @MainActor @Sendable (LockReviewTick?) -> (settings: AppSettings, previousIP: String?, inspectCLI: Bool, reviewLock: Bool)
    let cliGate: @MainActor @Sendable (UInt64, GuardCheckStart?) async -> Void
    let anomaly: @MainActor @Sendable (ImmediateAnomalyEvent, UInt64, GuardCheckStart?) async -> GuardActionRecord?
    let recordAction: @MainActor @Sendable (GuardActionRecord, AppSettings, String?) -> Void
    let report: @MainActor @Sendable (StabilityReport, GuardActionRecord?, UInt64, GuardCheckStart?, Bool, UInt64) async -> GuardActionRecord?
    let failure: @MainActor @Sendable (String) -> Void
    let telemetryChanged: @Sendable () -> Void
    let sampler: ProcessGuardManager.ActivitySampler
}

/// Event-driven quick checks can supersede a suspended probe or history write.
/// Periodic guard checks reuse the existing read-only IP probe.
public actor PassiveMonitor {
    public typealias EventHandler = @Sendable (PassiveCheckEvent) async -> Void
    public typealias ImmediateAnomalyHandler = @Sendable (ImmediateAnomalyEvent) async -> GuardActionRecord?

    private let quickProbe: any QuickIPProbing
    private let stabilityProbe: any StabilityProbing
    private let historyStore: HistoryStore
    private let pathDebounceSeconds: TimeInterval
    private let wakeDebounceSeconds: TimeInterval
    private let pathLostDebounceSeconds: TimeInterval
    private let timerLeewaySeconds: Int
    private let timerIntervalOverrideSeconds: TimeInterval?
    private let enableSystemObservers: Bool

    private let resourceBox = SystemResourceBox()
    private let monitorQueue = DispatchQueue(
        label: "com.shadowstable.app.passive-monitor",
        qos: .utility
    )

    private var onEvent: EventHandler?
    private var onImmediateAnomaly: ImmediateAnomalyHandler?
    private var isRunning: Bool = false
    private var intervalMinutes: Int = AppSettings.defaultCheckIntervalMinutes
    nonisolated let revision = GuardRevision()
    private var hooks: GuardMonitorHooks?
    private var lifecycle: UInt64 = 0
    private var samplingStamp: UInt64? {
        didSet { resumeForegroundWaiter() }
    }
    // AppViewModel admits only one foreground task. Allocate a waiter only
    // on overlap; steady-state sampling needs no extra continuation.
    private var foregroundWaiter: CheckedContinuation<Void, Never>?
    private var sampleID: UInt64 = 0
    private var escalatingStamp: UInt64? {
        didSet { resumeForegroundWaiter() }
    }

    private func resumeForegroundWaiter() {
        guard let waiter = foregroundWaiter else { return }
        foregroundWaiter = nil
        waiter.resume()
    }
    private var runningPollFull = false
    private var pendingPollFull: FullSample?
    private var completedFull: (stamp: UInt64, at: ContinuousClock.Instant, periodic: Bool, review: Bool)?
    private var immediateTask: Task<Void, Never>?
    private var immediateStamp: UInt64?
    private var lastConfirmationAt: (stamp: UInt64, at: ContinuousClock.Instant, allowed: Bool)?
    private var lastRestricted = false
    private var fullTask: (stamp: UInt64, trip: UInt64, work: Task<StabilityReport, Never>)?
    private var guardPolling = false
    private var ticksUntilPassive = 0
    private var timerGeneration: UInt64 = 0
    private var checkingTarget = false
    private var idleTicks = 0
    private var seenPath = false
    private var lastPathSequence: UInt64 = 0
    private var lastSampleIP: String?
    private var lastSampleAllowed: Bool?
    private var lastSampleInvalid = false
    private struct Confirmation: Equatable {
        let ip: String?
        let allowed: Bool?
        let restricted: Bool
    }
    private var lastConfirmation: Confirmation?
    private var networkSatisfied: Bool = true
    private var pendingDebounceTask: Task<Void, Never>?
    private var pendingPathLostTask: Task<Void, Never>?
    private var lastEscalatedCountryMismatchKey: String?

    private var routeChangedAt: Date?
    private var reviewingStamp: UInt64?
    private var publishNextQuick = false
    private var lastSuccessfulQuickAt: Date?
    private var lastQuickCheckAt: Date?
    private var lastQuickIP: String?
    private var lastQuickSource: String?
    private var lastQuickColo: String?
    private var lastEscalationAt: Date?

    public init(
        quickProbe: any QuickIPProbing,
        stabilityProbe: any StabilityProbing,
        historyStore: HistoryStore,
        pathDebounceSeconds: TimeInterval = 3.0,
        wakeDebounceSeconds: TimeInterval = 4.0,
        pathLostDebounceSeconds: TimeInterval = 0,
        timerLeewaySeconds: Int = 60,
        timerIntervalOverrideSeconds: TimeInterval? = nil,
        enableSystemObservers: Bool = true,
        onEvent: EventHandler? = nil,
        onImmediateAnomaly: ImmediateAnomalyHandler? = nil
    ) {
        self.quickProbe = quickProbe
        self.stabilityProbe = stabilityProbe
        self.historyStore = historyStore
        self.pathDebounceSeconds = max(0, pathDebounceSeconds)
        self.wakeDebounceSeconds = max(0, wakeDebounceSeconds)
        self.pathLostDebounceSeconds = max(0, pathLostDebounceSeconds)
        self.timerLeewaySeconds = max(0, timerLeewaySeconds)
        self.timerIntervalOverrideSeconds = timerIntervalOverrideSeconds
        self.enableSystemObservers = enableSystemObservers
        self.onEvent = onEvent
        self.onImmediateAnomaly = onImmediateAnomaly
    }

    deinit {
        resourceBox.invalidateAll()
    }

    // MARK: - Lifecycle & Configuration

    public func setEventHandler(_ handler: EventHandler?) {
        self.onEvent = handler
    }

    public func setImmediateAnomalyHandler(_ handler: ImmediateAnomalyHandler?) {
        self.onImmediateAnomaly = handler
    }

    /// Starts passive monitoring using the persisted `AppSettings` in `HistoryStore`.
    public func startFromSettings() async {
        let stamp = revision.current
        let settings = await historyStore.getSettings()
        guard revision.accepts(stamp) else { return }
        await configure(settings, checkImmediately: settings.guardEnabled)
    }

    func connect(_ hooks: GuardMonitorHooks) {
        self.hooks = hooks
    }

    func configure(_ settings: AppSettings, checkImmediately: Bool) async {
        guard !Task.isCancelled else { return }
        let polling = settings.passiveMonitoringEnabled && settings.guardEnabled &&
            settings.hasEffectiveGuardRule && hooks != nil
        let modeChanged = guardPolling != polling
        guardPolling = polling
        idleTicks = 0
        if pendingPollFull?.stamp != revision.current { pendingPollFull = nil }
        if samplingStamp != revision.current { samplingStamp = nil }
        if immediateStamp != revision.current { immediateTask?.cancel() }
        if fullTask?.stamp != revision.current { fullTask?.work.cancel() }
        let resetTimer = isRunning && intervalMinutes == settings.passiveCheckIntervalMinutes && modeChanged
        await updateConfiguration(enabled: settings.passiveMonitoringEnabled,
                                  intervalMinutes: settings.passiveCheckIntervalMinutes)
        guard !Task.isCancelled else { return }
        if resetTimer && isRunning { startPeriodicTimer(intervalMinutes: intervalMinutes) }
        if !polling, modeChanged { await hooks?.sampler.reset() }
        guard !Task.isCancelled else { return }
        if checkImmediately && settings.guardEnabled { requestCheck(trigger: .passiveNetworkChange) }
    }

    func waitForRequestedCheck() async {
        await immediateTask?.value
    }

    // A foreground check joining the same launch must not evaluate an unconfirmed
    // fallback a second time or use its own copy of a report to release a fresh lock.
    func foregroundReview(stamp: UInt64, since start: ContinuousClock.Instant, waitForFull: Bool = false) async
        -> (covered: Bool, confirmedAllowed: Bool) {
        if immediateStamp == stamp { await immediateTask?.value }
        while revision.accepts(stamp), samplingStamp == stamp || (waitForFull && escalatingStamp == stamp) {
            guard foregroundWaiter == nil else { return (true, false) }
            await withCheckedContinuation { foregroundWaiter = $0 }
        }
        let covered = escalatingStamp == stamp ||
            (completedFull.map { $0.stamp == stamp && $0.at >= start } ?? false)
        let confirmed = lastConfirmationAt.map { $0.stamp == stamp && $0.at >= start && $0.allowed } ?? false
        return (covered, confirmed)
    }

    func requestCheck(trigger: RecordTrigger, ifCurrent expected: UInt64? = nil,
                      receivedAt: ContinuousClock.Instant? = nil) {
        guard !Task.isCancelled else { return }
        if let expected {
            let valid = trigger == .launchGate ? revision.acceptsLaunch(since: expected) : expected == revision.current
            guard valid else { return }
        }
        idleTicks = 0
        pendingPollFull = nil
        immediateTask?.cancel()
        fullTask?.work.cancel()
        let stamp = revision.advance(routeChanged: trigger == .passiveNetworkChange || trigger == .passiveWake)
        let begun = revision.beginCheck(stamp)
        immediateStamp = stamp
        reviewingStamp = stamp
        if trigger == .passiveNetworkChange || trigger == .passiveWake {
            routeChangedAt = Date()
        }
        immediateTask = Task(priority: .userInitiated) { [weak self, revision] in
            defer { if begun { revision.endCheck(stamp) } }
            _ = await self?.runCheck(trigger: trigger, stamp: stamp, receivedAt: receivedAt)
            await self?.finishReview(stamp)
        }
        hooks?.telemetryChanged()
    }

    private func finishReview(_ stamp: UInt64) {
        guard reviewingStamp == stamp else { return }
        reviewingStamp = nil
        hooks?.telemetryChanged()
    }

    /// Starts passive monitoring with an explicit polling interval in minutes.
    public func start(intervalMinutes: Int = AppSettings.defaultCheckIntervalMinutes) {
        let sanitized = AppSettings.sanitizeInterval(intervalMinutes)
        if isRunning && self.intervalMinutes == sanitized {
            return
        }

        if isRunning { stop() }
        // A new observer cannot vouch for the route during the unmonitored gap.
        routeChangedAt = Date()
        publishNextQuick = true
        self.intervalMinutes = sanitized
        self.isRunning = true

        if enableSystemObservers {
            startPathMonitor()
            startWakeObserver()
        }
        startPeriodicTimer(intervalMinutes: sanitized)
    }

    /// Stops all passive observers, timers, and pending debounced tasks.
    public func stop() {
        lifecycle &+= 1
        timerGeneration &+= 1
        pendingPollFull = nil
        if let sampler = hooks?.sampler { Task { await sampler.reset() } }
        revision.advance()
        immediateTask?.cancel()
        immediateTask = nil
        immediateStamp = nil
        reviewingStamp = nil
        routeChangedAt = Date()
        samplingStamp = nil
        fullTask?.work.cancel()
        pendingDebounceTask?.cancel()
        pendingDebounceTask = nil
        pendingPathLostTask?.cancel()
        pendingPathLostTask = nil
        resourceBox.invalidateAll()
        seenPath = false
        lastPathSequence = 0
        networkSatisfied = true
        isRunning = false
    }

    /// Dynamically applies updated passive monitoring settings.
    public func updateConfiguration(enabled: Bool, intervalMinutes: Int) async {
        let sanitized = AppSettings.sanitizeInterval(intervalMinutes)
        if !enabled {
            // Interval edits in on-demand mode must preserve the current check.
            if isRunning { stop() }
            self.intervalMinutes = sanitized
            return
        }
        if isRunning {
            if self.intervalMinutes != sanitized {
                publishNextQuick = true
                self.intervalMinutes = sanitized
                startPeriodicTimer(intervalMinutes: sanitized)
            }
        } else {
            start(intervalMinutes: sanitized)
        }
    }

    // Removing the full report must not expose an older quick sample as current.
    // This only clears presentation data, never the active guard decision.
    func clearQuickHistory() -> PassiveMonitorStatus {
        lastQuickCheckAt = nil
        lastQuickIP = nil
        lastQuickSource = nil
        lastQuickColo = nil
        lastSuccessfulQuickAt = nil
        return currentStatus()
    }

    public func currentStatus(afterFullCheck: Bool = false) -> PassiveMonitorStatus {
        if afterFullCheck { publishNextQuick = true }
        return PassiveMonitorStatus(
            isRunning: isRunning,
            intervalMinutes: intervalMinutes,
            lastQuickCheckAt: lastQuickCheckAt,
            lastQuickIP: lastQuickIP,
            lastQuickSource: lastQuickSource,
            lastQuickColo: lastQuickColo,
            lastEscalationAt: lastEscalationAt,
            networkSatisfied: networkSatisfied,
            lastSuccessfulQuickAt: lastSuccessfulQuickAt,
            routeChangedAt: routeChangedAt,
            isRechecking: reviewingStamp == revision.current || escalatingStamp == revision.current
        )
    }

    // Publish transitions only. Identical samples stay on this actor until the
    // UI needs their timestamp. Full checks never masquerade as quick checks.
    private func recordQuick(_ result: QuickIPResult?, observedAt: Date) {
        // The UI stops its expiry timer when a sample goes stale. An identical
        // response after a long gap must be published to clear that state.
        let expired = lastQuickCheckAt.map {
            observedAt.timeIntervalSince($0) >= PassiveMonitorStatus.freshnessWindow(minutes: intervalMinutes)
        } ?? true
        let changed = publishNextQuick || expired || lastQuickIP != result?.ipv4
        publishNextQuick = false
        lastQuickCheckAt = observedAt
        lastQuickIP = result?.ipv4
        lastQuickSource = result?.source
        lastQuickColo = result?.colo
        if result != nil { lastSuccessfulQuickAt = observedAt }
        if changed { hooks?.telemetryChanged() }
    }

    // MARK: - Trigger Execution

    @discardableResult
    public func performCheck(trigger: RecordTrigger) async -> PassiveCheckEvent? {
        guard !Task.isCancelled else { return nil }
        return await runCheck(trigger: trigger, stamp: revision.advance())
    }

    private func context() async -> (settings: AppSettings, previousIP: String?) {
        if let hooks {
            let input = await hooks.context(nil)
            return (input.settings, input.previousIP)
        }
        return (await historyStore.getSettings(), await historyStore.lastRecordedIPv4())
    }

    private func deliver(_ event: ImmediateAnomalyEvent, stamp: UInt64,
                         origin: GuardCheckStart?) async -> GuardActionRecord? {
        guard revision.accepts(stamp) else { return nil }
        if let hooks { return await hooks.anomaly(event, stamp, origin) }
        return await onImmediateAnomaly?(event)
    }

    private func supersedeSample(_ stamp: UInt64) -> (next: UInt64, carriesRecovery: Bool)? {
        guard let result = revision.supersedeFromCheck(stamp) else { return nil }
        pendingPollFull = nil
        fullTask?.work.cancel()
        if immediateStamp == stamp { immediateTask?.cancel() }
        samplingStamp = result.next
        return (result.next, result.carriesRecoveryReview)
    }

    private func runCheck(trigger: RecordTrigger, stamp initial: UInt64, polling: Bool = false,
                          supplemental: Bool = false, reviewLock: Bool = false,
                          receivedAt: ContinuousClock.Instant? = nil) async -> PassiveCheckEvent? {
        // A follow-up tick may sample during a full check, but never supersedes an
        // unresolved quick request or its optional confirmation in the same generation.
        guard !Task.isCancelled, samplingStamp != initial, revision.beginCheck(initial) else { return nil }
        var stamp = initial
        sampleID &+= 1
        let id = sampleID
        samplingStamp = stamp
        defer {
            if sampleID == id {
                samplingStamp = nil
                discardPreparedReview(stamp)
            }
            revision.endCheck(stamp)
        }
        // A live guard must be able to start the request before a UI or store
        // round trip. Standalone and one-shot checks also support a guard.
        let guarding: Bool
        if guardPolling {
            guarding = true
        } else {
            let settings = await context().settings
            guarding = settings.guardEnabled && settings.hasEffectiveGuardRule
        }
        guard revision.accepts(stamp) else { return nil }
        let origin = GuardCheckStart(trigger, at: receivedAt ?? .now)
        let outcome = await quickProbe.fetchQuickIPOutcome(guardEnabled: guarding)
        var observedAt = Date()
        let result = outcome.result
        guard revision.accepts(stamp) else { return nil }
        let (settings, previous) = await context()
        guard revision.accepts(stamp) else { return nil }
        // Compare the first probe with its own previous sample. A fallback with
        // no location is inconclusive, not a new country or a recovered route.
        let ipChanged = result?.ipv4 != lastSampleIP
        let allowed = settings.matchesAllowedCountry(countryCode: result?.loc)
        let countryChanged = allowed != nil && (allowed == false) != (lastSampleAllowed == false)
        let invalid = outcome == .invalidResponse
        // Missing geography isn't evidence of recovery. A newly restricted
        // region at the same IP warrants one review, never a quick-only kill.
        let restricted = result?.loc.map { ProbeConstants.restrictedCountryCodes.contains($0) }
        let riskChanged = settings.guardEnabled && settings.killOnBlockedVerdict &&
            restricted.map { $0 != lastRestricted } == true
        if ipChanged || restricted != nil { lastRestricted = restricted ?? false }
        var reviewRegion = riskChanged && restricted == true
        let newSample = polling && (ipChanged || countryChanged || riskChanged || invalid != lastSampleInvalid)
        lastSampleIP = result?.ipv4
        lastSampleInvalid = invalid
        if ipChanged || allowed != nil { lastSampleAllowed = allowed }
        // A route check that started with no quick result (or an unfinished launch
        // recovery review) still owes a security decision even if a later sample
        // recovers the last recorded IPv4.
        var replacesFullCheck = newSample && escalatingStamp == stamp
        if newSample {
            guard let superseded = supersedeSample(stamp) else { return nil }
            stamp = superseded.next
            if superseded.carriesRecovery { replacesFullCheck = true }
        }
        let eventDriven = (trigger != .passiveIPChange && !polling) || replacesFullCheck
        let checkOtherRisks = settings.guardEnabled && settings.killOnBlockedVerdict && eventDriven
        guard var effective = result, IPAddressValidator.isValidIPv4(effective.ipv4) else {
            lastConfirmation = nil
            var action: GuardActionRecord?
            if outcome == .unreachable && settings.guardEnabled && settings.killOnNetworkUnreachable {
                action = await reportOffline(.egressUnreachable, trigger: trigger, settings: settings, previous: previous, stamp: stamp, origin: origin)
            }
            guard revision.accepts(stamp) else { return nil }
            recordQuick(nil, observedAt: observedAt)
            // A newly IPv6-only or malformed response can still carry independent risk.
            // Check the transition once, without treating it as proof of an outage.
            let reviewInvalid = invalid && newSample && settings.guardEnabled && settings.killOnBlockedVerdict
            guard reviewInvalid || checkOtherRisks || (eventDriven && settings.guardEnabled && settings.killOnBaselineMismatch) else { return nil }
            return await escalate(FullSample(trigger: trigger, settings: settings, previous: previous, stamp: stamp,
                                             origin: origin, effectiveIP: nil, countryKey: nil, action: action,
                                             review: false, confirmedAllowed: false))
        }
        var needsFullConfirmation = false
        var confirmedAllowed = false
        var action: GuardActionRecord?
        let priorConfirmation = lastConfirmation
        lastConfirmation = nil
        if settings.guardEnabled && settings.killOnBaselineMismatch {
            let ipMismatch = settings.matchesAllowedBaseline(ip: effective.ipv4) == false
            let countryMismatch = settings.matchesAllowedCountry(countryCode: effective.loc) == false
            if (ipMismatch || countryMismatch) && settings.confirmBaselineMismatchBeforeKill {
                // Give a fast confirmation the channel to itself. If it stalls,
                // overlap the fallback work without letting it bypass confirmation.
                let confirmStamp = stamp
                let shouldPrepare = !supplemental || newSample
                let prepare = shouldPrepare ? Task { [weak self] in
                    try? await Task.sleep(for: .milliseconds(1500))
                    guard !Task.isCancelled else { return }
                    await self?.prepareReview(trigger: trigger, settings: settings, previous: previous, stamp: confirmStamp)
                } : nil
                let second = await quickProbe.fetchClaudeTraceQuickIP()
                prepare?.cancel()
                // A valid direct answer takes precedence over an earlier speculative
                // report. Any further review must sample the route after this answer.
                if second != nil || !revision.accepts(stamp) {
                    discardPreparedReview(stamp)
                }
                guard revision.accepts(stamp) else { return nil }
                // A stable first hop can hide a changed authoritative route. Invalidate
                // older decisions before signalling, including failed → valid reviews.
                // An unchanged fallback and an empty country allowlist can hide
                // a restricted main-site route. Missing geography is inconclusive.
                let wasRestricted = priorConfirmation?.ip == second?.ipv4 && priorConfirmation?.restricted == true
                let nowRestricted = settings.killOnBlockedVerdict &&
                    (second?.loc.map(ProbeConstants.restrictedCountryCodes.contains) ?? wasRestricted)
                if nowRestricted && !wasRestricted { reviewRegion = true }
                let confirmation = Confirmation(ip: second?.ipv4,
                    allowed: settings.matchesAllowedCountry(countryCode: second?.loc), restricted: nowRestricted)
                if polling && !newSample && priorConfirmation != confirmation {
                    replacesFullCheck = escalatingStamp == stamp
                    guard let superseded = supersedeSample(stamp) else { return nil }
                    stamp = superseded.next
                    if superseded.carriesRecovery { replacesFullCheck = true }
                }
                lastConfirmation = confirmation
                if let second, IPAddressValidator.isValidIPv4(second.ipv4) {
                    effective = second
                    observedAt = Date()
                    confirmedAllowed = settings.allowsLaunch(ip: second.ipv4, country: second.loc)
                    needsFullConfirmation = settings.matchesAllowedBaseline(ip: second.ipv4) != false
                        && countryMismatch && settings.matchesAllowedCountry(countryCode: second.loc) == nil
                } else {
                    needsFullConfirmation = true
                }
            }
            lastConfirmationAt = (stamp, .now, confirmedAllowed)
            let kind: ImmediateAnomalyKind?
            if settings.matchesAllowedBaseline(ip: effective.ipv4) == false {
                kind = .baselineMismatch(detectedIP: effective.ipv4, baselineIP: settings.baselineSummaryText)
            } else if let loc = effective.loc, settings.matchesAllowedCountry(countryCode: loc) == false {
                kind = .countryNotAllowed(detectedCountry: loc, allowedCountries: settings.allowedCountryCodes, detectedIP: effective.ipv4)
            } else {
                kind = nil
            }
            if let kind, !needsFullConfirmation {
                let event = ImmediateAnomalyEvent(kind: kind, trigger: trigger, detectedIP: effective.ipv4,
                                                  previousIP: previous, baselineIP: settings.baselineIP)
                action = await deliver(event, stamp: stamp, origin: origin)
                guard revision.accepts(stamp) else { return nil }
            }
        }

        recordQuick(effective, observedAt: observedAt)
        let countryMismatch = settings.matchesAllowedCountry(countryCode: effective.loc) == false
        let countryKey = countryMismatch ? "\(effective.ipv4)|\(effective.loc ?? "")" : nil
        if !countryMismatch && effective.loc != nil { lastEscalatedCountryMismatchKey = nil }
        let acted = action.map { !$0.terminatedApps.isEmpty || !$0.failedApps.isEmpty } ?? false
        let locationUnknown = settings.hasAllowedCountries && settings.matchesAllowedCountry(countryCode: effective.loc) == nil
        // An earlier full check only records its own intervention. A later
        // restart on the same route needs a receipt, not another full check.
        if acted, let action, escalatingStamp == stamp || (supplemental && completedFull?.stamp == stamp) {
            await hooks?.recordAction(action, settings, previous)
            return nil
        }
        // Supplementary samples always evaluate enforcement above. A failed write
        // or a different egress observed by the full probe must not trigger 22
        // checks every second. Retry an unresolved review after a short interval.
        if supplemental, let completedFull {
            let recent = ContinuousClock.now - completedFull.at < .seconds(5)
            if completedFull.stamp == stamp {
                if !needsFullConfirmation || (completedFull.review && recent) { return nil }
            } else if completedFull.periodic && recent && !acted && !needsFullConfirmation && !replacesFullCheck && !reviewRegion {
                // Flapping between healthy addresses should not write a report
                // every second. A sustained change remains different from history.
                return nil
            }
        }
        // Ordinary checks and the two bounded outage retries may escalate at
        // the same address. A quick sample alone cannot prove recovery.
        let dueReview = reviewLock && !runningPollFull && escalatingStamp == nil &&
            settings.matchesAllowedBaseline(ip: effective.ipv4) != false &&
            settings.matchesAllowedCountry(countryCode: effective.loc) != false
        guard previous != effective.ipv4 || acted || needsFullConfirmation || checkOtherRisks || reviewRegion || replacesFullCheck || dueReview ||
              ((eventDriven || replacesFullCheck) && settings.guardEnabled && settings.killOnBaselineMismatch && locationUnknown) ||
              (countryKey != nil && countryKey != lastEscalatedCountryMismatchKey) else { return nil }
        return await escalate(FullSample(trigger: trigger, settings: settings, previous: previous, stamp: stamp,
                                         origin: origin, effectiveIP: effective.ipv4, countryKey: countryKey,
                                         action: action, review: needsFullConfirmation, confirmedAllowed: confirmedAllowed))
    }

    private struct FullSample {
        let trigger: RecordTrigger
        let settings: AppSettings
        let previous: String?
        let stamp: UInt64
        let origin: GuardCheckStart?
        let effectiveIP: String?
        let countryKey: String?
        let action: GuardActionRecord?
        let review: Bool
        let confirmedAllowed: Bool
    }

    private func escalate(_ sample: FullSample) async -> PassiveCheckEvent? {
        guard revision.accepts(sample.stamp), escalatingStamp != sample.stamp else { return nil }
        samplingStamp = nil
        escalatingStamp = sample.stamp
        hooks?.telemetryChanged()
        // Only timer work is coalesced. A path event, wake or launch still has
        // its own immediate full check even when an old probe will not return.
        guard sample.trigger == .passiveIPChange else { return await finishFull(sample) }
        if runningPollFull {
            // Keep the launch gate closed while the latest review is queued.
            if revision.beginCheck(sample.stamp) { pendingPollFull = sample }
            return nil
        }
        runningPollFull = true
        defer { runningPollFull = false }
        let result = await finishFull(sample)
        while let next = pendingPollFull {
            pendingPollFull = nil
            if revision.accepts(next.stamp) { _ = await finishFull(next) }
            revision.endCheck(next.stamp)
        }
        return result
    }

    private func prepareReview(trigger: RecordTrigger, settings: AppSettings, previous: String?,
                               stamp: UInt64) {
        guard revision.accepts(stamp), samplingStamp == stamp, escalatingStamp == nil, !runningPollFull else { return }
        startFull(trigger: trigger, settings: settings, previous: previous, stamp: stamp)
    }

    private func discardPreparedReview(_ stamp: UInt64) {
        guard fullTask?.stamp == stamp, escalatingStamp != stamp else { return }
        fullTask?.work.cancel()
        fullTask = nil
    }

    private func startFull(trigger: RecordTrigger, settings: AppSettings, previous: String?,
                           stamp: UInt64) {
        let trip = revision.tripSequence
        let context = FullCheckPolicyContext(settings: settings, previousIP: previous,
                                             guardRevision: stamp, tripSequence: trip)
        fullTask = (stamp, trip, Task { [stabilityProbe] in
            await stabilityProbe.runFullCheck(trigger: trigger, context: context)
        })
    }

    private func finishFull(_ sample: FullSample) async -> PassiveCheckEvent? {
        let stamp = sample.stamp
        let trigger = sample.trigger
        var action = sample.action
        defer {
            if escalatingStamp == stamp {
                escalatingStamp = nil
                hooks?.telemetryChanged()
            }
        }
        if fullTask?.stamp != stamp || fullTask?.work.isCancelled != false {
            startFull(trigger: trigger, settings: sample.settings, previous: sample.previous, stamp: stamp)
        }
        guard let pending = fullTask else { return nil }
        let task = pending.work
        let report = await withTaskCancellationHandler { await task.value } onCancel: { task.cancel() }
        if fullTask?.stamp == stamp { fullTask = nil }
        guard !task.isCancelled, revision.accepts(stamp) else { return nil }
        // A failed optional confirmation still gets a decision from this fresh full report.
        // Keep both policy paths ahead of persistence, even when history storage is unavailable.
        if let hooks {
            action = await hooks.report(report, action, stamp, sample.origin, sample.confirmedAllowed, pending.trip)
            guard revision.accepts(stamp) else { return nil }
        }
        publishNextQuick = true
        completedFull = (stamp, .now, trigger == .passiveIPChange, sample.review)
        do {
            let note = report.automaticDiagnosticNote(guardAction: action)
            let (saved, entry) = try await historyStore.recordReport(report, note: note, guardActionID: action?.receiptID)
            guard revision.accepts(stamp) else { return nil }
            lastEscalationAt = Date()
            lastEscalatedCountryMismatchKey = sample.countryKey
            let event = PassiveCheckEvent(report: saved, entry: entry, previousIP: sample.previous,
                                          newIP: saved.snapshot.ipv4 ?? sample.effectiveIP, trigger: trigger)
            await onEvent?(event)
            return event
        } catch {
            // An offline quick check already queued its own receipt. All
            // other actions, including ones first taken by the full check,
            // would otherwise be lost with the failed report.
            let alreadyRecorded = sample.effectiveIP == nil && sample.action != nil
            if let action, !alreadyRecorded {
                await hooks?.recordAction(action, sample.settings, sample.previous)
            }
            guard revision.accepts(stamp) else { return nil }
            AppLogger.monitor.error("Failed to record passive report: \(error.localizedDescription, privacy: .public)")
            await hooks?.failure(error.localizedDescription)
            return nil
        }
    }

    @discardableResult
    private func reportOffline(_ kind: ImmediateAnomalyKind, trigger: RecordTrigger, settings: AppSettings,
                               previous: String?, stamp: UInt64, origin: GuardCheckStart?) async -> GuardActionRecord? {
        // A previous signal says nothing about a CLI that has since restarted.
        // Deduplicate notifications in the UI, never future enforcement attempts.
        guard revision.accepts(stamp), settings.guardEnabled, settings.killOnNetworkUnreachable else { return nil }
        let event = ImmediateAnomalyEvent(kind: kind, trigger: trigger, previousIP: previous, baselineIP: settings.baselineIP)
        return await deliver(event, stamp: stamp, origin: origin)
    }

    /// Schedules a debounced network-change check (useful both internally and in tests).
    public func scheduleDebouncedCheck(trigger: RecordTrigger, delaySeconds: TimeInterval) {
        scheduleDebouncedCheck(trigger: trigger, delaySeconds: delaySeconds, receivedAt: nil)
    }

    private func scheduleDebouncedCheck(trigger: RecordTrigger, delaySeconds: TimeInterval,
                                        receivedAt: ContinuousClock.Instant?) {
        pendingDebounceTask?.cancel()
        let nanos = UInt64(max(0, delaySeconds) * 1_000_000_000)
        let stamp = revision.current
        pendingDebounceTask = Task { [weak self] in
            if nanos > 0 {
                try? await Task.sleep(nanoseconds: nanos)
            }
            guard let self, self.revision.accepts(stamp) else { return }
            // Trailing sample only checks for drift after the route settles.
            _ = await self.runCheck(trigger: trigger, stamp: stamp, polling: true, receivedAt: receivedAt)
        }
    }

    // MARK: - Private System Observer Wiring

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        let session = lifecycle
        let sequence = OSAllocatedUnfairLock(initialState: UInt64(0))
        monitor.pathUpdateHandler = { [weak self] path in
            let receivedAt = ContinuousClock.now
            let satisfied = path.status == .satisfied
            let order = sequence.withLock { value in
                value &+= 1
                return value
            }
            Task { await self?.handlePathUpdate(satisfied: satisfied, session: session, order: order, receivedAt: receivedAt) }
        }
        resourceBox.setPathMonitor(monitor)
        monitor.start(queue: monitorQueue)
    }

    private func startWakeObserver() {
        let center = NSWorkspace.shared.notificationCenter
        let session = lifecycle
        let token = center.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: nil) { [weak self] _ in
            let receivedAt = ContinuousClock.now
            Task { await self?.handleSystemWake(session: session, receivedAt: receivedAt) }
        }
        resourceBox.setWakeObserver(token, center: center)
    }

    private func startPeriodicTimer(intervalMinutes: Int) {
        let seconds = timerIntervalOverrideSeconds ?? (guardPolling ? 1 : TimeInterval(intervalMinutes * 60))
        ticksUntilPassive = guardPolling ? intervalMinutes * 60 : 1
        idleTicks = 0
        let timer = DispatchSource.makeTimerSource(queue: monitorQueue)
        let leeway = min(timerLeewaySeconds, max(1, intervalMinutes * 10))
        timer.schedule(deadline: .now() + seconds, repeating: seconds,
                       leeway: guardPolling ? .milliseconds(50) : .seconds(leeway))
        timerGeneration &+= 1
        let session = timerGeneration
        timer.setEventHandler { [weak self] in
            guard let monitor = self else { return }
            Task { await monitor.handleTimerTick(session: session) }
        }
        resourceBox.setTimer(timer)
        timer.resume()
    }

    func handlePathUpdate(satisfied: Bool, session: UInt64? = nil, order: UInt64? = nil,
                          receivedAt: ContinuousClock.Instant = .now) {
        guard isRunning, session == nil || lifecycle == session else { return }
        // Tasks dispatched from the serial NWPath queue can reach the actor out of order.
        if let order {
            guard order > lastPathSequence else { return }
            lastPathSequence = order
        }
        let initial = !seenPath && (order == nil || order == 1)
        seenPath = true
        let restored = !networkSatisfied
        networkSatisfied = satisfied
        pendingPathLostTask?.cancel()
        pendingDebounceTask?.cancel()
        if satisfied {
            // Even two successive satisfied callbacks on en0 can represent different routes.
            if initial && !restored { return }
            requestCheck(trigger: .passiveNetworkChange, receivedAt: receivedAt)
            scheduleDebouncedCheck(trigger: .passiveNetworkChange, delaySeconds: pathDebounceSeconds, receivedAt: receivedAt)
        } else {
            immediateTask?.cancel()
            fullTask?.work.cancel()
            samplingStamp = nil
            pendingPollFull = nil
            let stamp = revision.advance(routeChanged: true)
            routeChangedAt = Date()
            reviewingStamp = nil
            hooks?.telemetryChanged()
            pendingPathLostTask = Task { [weak self, pathLostDebounceSeconds] in
                if pathLostDebounceSeconds > 0 {
                    try? await Task.sleep(for: .seconds(pathLostDebounceSeconds))
                }
                guard let self, self.revision.accepts(stamp) else { return }
                let (settings, previous) = await self.context()
                await self.reportOffline(.networkPathLost, trigger: .passiveNetworkChange,
                                         settings: settings, previous: previous, stamp: stamp,
                                         origin: GuardCheckStart(.passiveNetworkChange, at: receivedAt))
            }
        }
    }

    func handleSystemWake(session: UInt64? = nil, receivedAt: ContinuousClock.Instant = .now) {
        guard isRunning, session == nil || session == lifecycle else { return }
        requestCheck(trigger: .passiveWake, receivedAt: receivedAt)
        scheduleDebouncedCheck(trigger: .passiveWake, delaySeconds: wakeDebounceSeconds, receivedAt: receivedAt)
    }

    func handleTimerTick(session: UInt64? = nil, now: ContinuousClock.Instant = .now) async {
        guard isRunning, !Task.isCancelled, session == nil || session == timerGeneration else { return }
        let stamp = revision.current
        ticksUntilPassive -= 1
        let ordinary = ticksUntilPassive <= 0
        if ordinary { ticksUntilPassive = guardPolling ? intervalMinutes * 60 : 1 }
        guard !checkingTarget else { return }
        var reviewLock = false
        if guardPolling, let hooks {
            // A GUI launch and actual network events bypass the idle backoff.
            if !ordinary && idleTicks > 0 { idleTicks -= 1; return }
            checkingTarget = true
            defer { checkingTarget = false }
            let origin = GuardCheckStart(.passiveIPChange)
            let available = networkSatisfied && samplingStamp != stamp && !runningPollFull && escalatingStamp == nil
            let input = await hooks.context(available ? LockReviewTick(regular: ordinary, now: now) : nil)
            let settings = input.settings
            reviewLock = input.reviewLock
            guard settings.guardEnabled, settings.hasEffectiveGuardRule, settings.passiveMonitoringEnabled,
                  revision.accepts(stamp) || (input.inspectCLI && revision.acceptsLaunch(since: stamp, underIndependentLock: true))
            else { return }
            // A pending network probe must not block a previously established
            // relaunch lock. A baseline-only trip still needs fresh evidence.
            if input.inspectCLI || (!ordinary && samplingStamp != stamp) {
                let sample = await hooks.sampler.sample(settings.guardTargetApps, inspectCLI: input.inspectCLI)
                if sample.cli && revision.acceptsLaunch(since: stamp, underIndependentLock: true) {
                    await hooks.cliGate(stamp, origin)
                }
                // The CLI gate can survive a route event. The old network
                // sample and its idle hints cannot.
                guard revision.accepts(stamp), session == nil || session == timerGeneration else { return }
                if !ordinary && !sample.active && !reviewLock {
                    idleTicks = settings.guardTargetApps.contains { $0.isEnabled && $0.isCommandLine } ? 0 : 4
                    return
                }
            }
        }
        guard samplingStamp != stamp, ordinary || guardPolling else { return }
        if networkSatisfied {
            _ = await runCheck(trigger: .passiveIPChange, stamp: stamp, polling: true,
                               supplemental: !ordinary && !reviewLock, reviewLock: reviewLock)
        } else if guardPolling {
            checkingTarget = true
            defer { checkingTarget = false }
            let origin = GuardCheckStart(.passiveIPChange)
            let (settings, previous) = await context()
            await reportOffline(.networkPathLost, trigger: .passiveIPChange, settings: settings,
                                previous: previous, stamp: stamp, origin: origin)
        }
    }
}

/// Lock-protected box owning non-Sendable OS observer handles so `PassiveMonitor.deinit`
/// can release everything cleanly under Swift 6 strict concurrency.
private final class SystemResourceBox: @unchecked Sendable {
    private let lock = NSLock()
    private var pathMonitor: NWPathMonitor?
    private var timer: DispatchSourceTimer?
    private var wakeObserver: NSObjectProtocol?
    private weak var notificationCenter: NotificationCenter?

    func setPathMonitor(_ monitor: NWPathMonitor) {
        lock.lock()
        let old = pathMonitor
        pathMonitor = monitor
        lock.unlock()
        old?.cancel()
    }

    func setTimer(_ newTimer: DispatchSourceTimer) {
        lock.lock()
        let old = timer
        timer = newTimer
        lock.unlock()
        old?.cancel()
    }

    func setWakeObserver(_ token: NSObjectProtocol, center: NotificationCenter) {
        lock.lock()
        let oldToken = wakeObserver
        let oldCenter = notificationCenter
        wakeObserver = token
        notificationCenter = center
        lock.unlock()
        if let oldToken {
            oldCenter?.removeObserver(oldToken)
        }
    }

    func invalidateAll() {
        lock.lock()
        let oldMonitor = pathMonitor
        let oldTimer = timer
        let oldToken = wakeObserver
        let oldCenter = notificationCenter
        pathMonitor = nil
        timer = nil
        wakeObserver = nil
        notificationCenter = nil
        lock.unlock()

        oldMonitor?.cancel()
        oldTimer?.cancel()
        if let oldToken {
            oldCenter?.removeObserver(oldToken)
        }
    }

    deinit {
        invalidateAll()
    }
}
