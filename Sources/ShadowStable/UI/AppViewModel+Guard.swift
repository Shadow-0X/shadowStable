import AppKit
import Foundation
import UniformTypeIdentifiers

// MARK: - Anomaly Kill-Switch Guard, Launch Gate & Target Management

extension AppViewModel {
    internal func accepts(_ stamp: UInt64) -> Bool {
        !isShuttingDown && passiveMonitor.revision.accepts(stamp)
    }

    private var hasIndependentLaunchLock: Bool {
        settings.guardEnabled && settings.blockRelaunchWhileTripped &&
            (tripReasons.risk != nil || tripReasons.disconnect != nil ||
             (tripReasons.baseline != nil && settings.recoveryMode != .byCause))
    }

    internal func acceptsLaunch(since stamp: UInt64) -> Bool {
        !isShuttingDown && passiveMonitor.revision.acceptsLaunch(since: stamp, underIndependentLock: hasIndependentLaunchLock)
    }

    private func enforce(reason: String, trigger: RecordTrigger, ip: String?, stamp: UInt64,
                         cause: GuardReceipt.Reason,
                         origin: GuardCheckStart? = nil,
                         launchedProcess: RunningProcessSnapshot? = nil,
                         lockedCLIOnly: Bool = false) async -> GuardActionRecord? {
        let isLaunch = launchedProcess != nil || lockedCLIOnly
        guard (isLaunch ? acceptsLaunch(since: stamp) : accepts(stamp)), settings.guardEnabled else { return nil }
        // Repeated path-loss events can arrive outside the quick-probe task.
        // Revoke recovery while the signal backend is still checking identities.
        let newDecision = !isLaunch
        if newDecision {
            pendingRiskDecisions += 1
            verifiedRevision = nil
            verifiedReportID = nil
        }
        defer { if newDecision { pendingRiskDecisions -= 1 } }
        let decision = ContinuousClock.now
        let decisionAt = Date()
        let revision = passiveMonitor.revision
        let gate = launchGateRevision
        let gateStamp = gate.current
        let independentLock = isLaunch && hasIndependentLaunchLock
        let manager = processGuard
        let targets = settings.guardTargetApps
        let baseline = settings.baselineIP
        let work = Task.detached(priority: .userInitiated) {
            manager.sendSignals(targets, reason: reason, trigger: trigger, detectedIP: ip,
                                baselineIP: baseline, launchedProcess: launchedProcess, lockedCLIOnly: lockedCLIOnly) {
                let revisionOK = isLaunch
                    ? revision.acceptsLaunch(since: stamp, underIndependentLock: independentLock)
                    : revision.accepts(stamp)
                return revisionOK && (trigger != .launchGate || gate.accepts(gateStamp))
            }
        }
        let (record, signals) = await withTaskCancellationHandler {
            await work.value
        } onCancel: {
            work.cancel()
        }
        // A pause can revoke future signals, but cannot undo one already sent.
        // The backend may finish out of order. Never replace a newer observation.
        let current = isLaunch ? (acceptsLaunch(since: stamp) && gate.accepts(gateStamp)) : accepts(stamp)
        if !isShuttingDown, current || signals.firstAt != nil,
           !record.terminatedApps.isEmpty || !record.failedApps.isEmpty {
            if let receipt = GuardReceipt(record: record, reason: cause, signals: signals,
                                          origin: origin, decision: decision, at: decisionAt) {
                queueReceipt(.attempt(receipt))
            }
            if lastActionInstant.map({ $0 <= decision }) ?? true {
                lastActionInstant = decision
                lastGuardAction = record
                if let origin {
                    observeExits(record, signals: signals, origin: origin, decision: decision)
                }
            }
            guard current else { return nil }
            if !record.failedApps.isEmpty {
                let closed = record.terminatedApps.isEmpty ? "" : L10n.text("event.closedPrefix", record.terminatedSummary)
                showToast(L10n.text("event.quitManually", closed, record.failedSummary), style: .error)
            } else {
                showToast(L10n.text("event.closed", record.terminatedSummary), style: .error)
            }
            if trigger != .launchGate || !record.failedApps.isEmpty {
                notifyGuardKillIfAppropriate(record: record, settings: settings)
            }
            scheduleFollowUpGuardStatusRefresh()
        }
        return record
    }

    internal var needsCLIGate: Bool {
        hasIndependentLaunchLock && settings.passiveMonitoringEnabled
            && settings.guardTargetApps.contains { $0.isEnabled && $0.isCommandLine }
    }

    func takeLockReview(_ tick: LockReviewTick) -> Bool {
        guard isGuardTripped, settings.guardEnabled, settings.passiveMonitoringEnabled,
              settings.recoveryMode != .manual, !isChecking, pendingRiskDecisions == 0 else { return false }
        // A scheduled check that falls in a retry slot also consumes that slot.
        let early = outageReview?.take(at: tick.now) == true
        return tick.regular || early
    }

    internal func enforceCLIGate(stamp: UInt64, origin: GuardCheckStart?) async {
        guard needsCLIGate, acceptsLaunch(since: stamp), let reason = guardTripReason else { return }
        _ = await enforce(reason: L10n.text("event.relaunch", reason), trigger: .launchGate,
                          ip: nil, stamp: stamp, cause: .relaunch, origin: origin, lockedCLIOnly: true)
    }

    private func observeExits(_ record: GuardActionRecord, signals: GuardSignals,
                              origin: GuardCheckStart, decision: ContinuousClock.Instant) {
        let initial = GuardObservation(
            actionID: record.id, trigger: origin.trigger, decisionMS: origin.elapsedMS(to: decision),
            signalMS: signals.firstAt.map { origin.elapsedMS(to: $0) }, exitMS: nil,
            sentCount: record.terminatedApps.count, failedCount: record.failedApps.count,
            confirmedCount: 0, finished: signals.instances.isEmpty
        )
        lastGuardObservation = initial
        guard !initial.finished else { return }
        guardObservationTask = Task(priority: .utility) { [weak self, processGuard] in
            guard let result = await processGuard.confirmExits(signals, from: origin, initial: initial),
                  !Task.isCancelled, let self, !self.isShuttingDown,
                  self.lastGuardAction?.id == result.actionID else { return }
            self.lastGuardObservation = result
            self.queueReceipt(.observation(result))
            self.guardObservationTask = nil
        }
    }

    internal func handleImmediateAnomaly(_ event: ImmediateAnomalyEvent, stamp: UInt64,
                                         origin: GuardCheckStart? = nil) async -> GuardActionRecord? {
        guard accepts(stamp), settings.guardEnabled else { return nil }
        let baselineOnly: Bool
        let cause: GuardReceipt.Reason
        switch event.kind {
        case .baselineMismatch(let ip, _):
            guard settings.killOnBaselineMismatch, settings.matchesAllowedBaseline(ip: ip) == false else { return nil }
            baselineOnly = true
            cause = .address
        case .countryNotAllowed(let country, _, _):
            guard settings.killOnBaselineMismatch, settings.matchesAllowedCountry(countryCode: country) == false else { return nil }
            baselineOnly = true
            cause = .region
        case .egressUnreachable, .networkPathLost:
            guard settings.killOnNetworkUnreachable else { return nil }
            baselineOnly = false
            cause = event.kind == .networkPathLost ? .pathLost : .disconnect
        }
        let reason = event.kind.reasonDescription
        guard let record = await enforce(reason: reason, trigger: event.trigger, ip: event.detectedIP,
                                         stamp: stamp, cause: cause, origin: origin),
              accepts(stamp) else { return nil }
        recordTrip(baselineOnly ? TripReasons(baseline: reason) : TripReasons(disconnect: reason),
                   at: event.timestamp)

        if !baselineOnly { recordImmediateAction(record, settings: settings, previousIP: event.previousIP) }
        return record
    }

    internal func recordImmediateAction(_ record: GuardActionRecord, settings: AppSettings, previousIP: String?) {
        guard !isShuttingDown, !record.terminatedApps.isEmpty || !record.failedApps.isEmpty else { return }
        var details = [L10n.text("ui.receipt.title"), L10n.serviceText(record.reason)]
        if !record.terminatedApps.isEmpty { details.append(L10n.text("note.closed", record.terminatedSummary)) }
        if !record.failedApps.isEmpty { details.append(L10n.text("note.failed", record.failedSummary)) }
        // Keep the exported timeline ID independent of the private action ID.
        var entry = IPHistoryEntry(timestamp: record.timestamp, trigger: record.trigger,
            ipv4: record.detectedIP, verdict: .blocked, baselineIP: record.baselineIP,
            matchesBaseline: settings.matchesAllowedBaseline(ip: record.detectedIP),
            ipChangedFromPrevious: StabilityReport.computeIPChange(currentIP: record.detectedIP, previousIP: previousIP),
            note: details.joined(separator: " · "))
        entry.guardActionID = record.id

        // One active write and one waiting batch, capped at the history retention
        // limit. Clear and shutdown can await the current tail without an open-ended drain.
        let schedule = pendingGuardHistory.isEmpty
        if pendingGuardHistory.count == historyStore.maxEntries { pendingGuardHistory.removeFirst() }
        pendingGuardHistory.append(entry)
        guard schedule else { return }
        let previous = guardHistoryTask
        guardHistoryTask = Task(priority: .utility) { [weak self] in
            await previous?.value
            guard let self else { return }
            let entries = self.pendingGuardHistory
            self.pendingGuardHistory = []
            do {
                self.historyEntries = try await self.historyStore.appendGuardActions(entries)
            } catch {
                self.lastErrorMessage = error.localizedDescription
            }
        }
    }

    /// Both passive and active reports reach this point before any history write.
    internal func acceptReport(_ report: StabilityReport, priorAction: GuardActionRecord?,
                               stamp: UInt64, origin: GuardCheckStart? = nil,
                               confirmedAllowed: Bool = false, tripAtStart: UInt64? = nil) async -> GuardActionRecord? {
        guard accepts(stamp) else { return nil }
        // A fallback exit cannot reverse an explicit main-site confirmation.
        // Independent failures and a fresh main-site verdict still apply.
        var policy = settings
        policy.guardPausedUntil = nil
        let reasons = GuardPolicyEvaluator.triggerReasons(
            for: report, settings: policy, skipFallbackBaselineMismatch: confirmedAllowed
        )
        var trip = TripReasons(baseline: reasons.baseline, risk: reasons.risk, disconnect: reasons.disconnect)
        var action = priorAction
        if action == nil, settings.guardEnabled, let reason = reasons.baseline ?? reasons.risk ?? reasons.disconnect {
            let cause: GuardReceipt.Reason = if reasons.baseline != nil {
                settings.matchesAllowedBaseline(ip: reasons.detectedIP) == false ? .address : .region
            } else { reasons.risk == nil ? .disconnect : .risk }
            action = await enforce(reason: reason, trigger: report.trigger, ip: reasons.detectedIP,
                                   stamp: stamp, cause: cause, origin: origin)
        }
        guard accepts(stamp) else { return nil }
        latestReport = report
        // A check that just enforced a trip cannot also certify recovery.
        let mayRecover = action == nil && trip.reason == nil && pendingRiskDecisions == 0 &&
            (tripAtStart == nil || tripAtStart == passiveMonitor.revision.tripSequence)
        lastRecoveryReview = mayRecover ? RecoveryReview.evaluate(
            report, settings: settings, failedChecks: tripReasons.failedChecks
        ) : .recheck
        verifiedRevision = mayRecover ? stamp : nil
        verifiedReportID = mayRecover ? report.id : nil
        if trip.reason != nil, settings.guardEnabled {
            // Record evidence only after the enforcement path. Never delay a signal for presentation.
            if trip.risk != nil {
                for check in report.checks where check.status == .fail && check.id != "local.gateway_dns" {
                    trip.failedChecks.insert(check.id)
                }
            }
            recordTrip(trip, at: report.timestamp, report: report)
        } else if mayRecover, isGuardTripped, settings.recoveryMode != .manual,
                  lastRecoveryReview.allowsLaunch, accepts(stamp) {
            clearGuardTripState()
        }
        if mayRecover && !isGuardTripped { scheduleWarningReview(for: report, stamp: stamp) }
        notifyStatusBar()
        return action
    }

    // A newly confirmed failure can trip the existing risk rule. No other policy decision
    // (including release, baseline changes or safe launch) can be made from a partial sample.
    func enforceReviewedFailure(_ report: StabilityReport, checkID: String, stamp: UInt64,
                                origin: GuardCheckStart?) async {
        guard accepts(stamp), settings.guardEnabled, !isGuardTripped,
              let reason = GuardPolicyEvaluator.triggerReasons(
                for: report, settings: settings, skipBaselineMismatch: true
              ).risk else { return }
        let record = await enforce(reason: reason, trigger: .passiveIPChange, ip: report.snapshot.ipv4,
                                   stamp: stamp, cause: .risk, origin: origin)
        guard accepts(stamp) else { return }
        recordTrip(TripReasons(risk: reason, failedChecks: [checkID]), at: Date())
        if let record { recordImmediateAction(record, settings: settings, previousIP: report.snapshot.ipv4) }
    }

    internal func handlePassiveEvent(_ event: PassiveCheckEvent) async {
        let entries = await historyStore.getHistory()
        guard !isShuttingDown else { return }
        historyEntries = entries
        passiveStatus = await passiveMonitor.currentStatus()
        refreshGuardTargetsStatus()
        notifyStatusBar()
        if settings.notifyOnIPChange, event.hasIPChange {
            notificationService.postIPChangeNotification(event: event)
        }
    }

    internal func markGuardTripped(reason: String, at timestamp: Date = Date(), baselineOnly: Bool) {
        recordTrip(baselineOnly ? TripReasons(baseline: reason) : TripReasons(risk: reason), at: timestamp)
    }

    private func recordTrip(_ reasons: TripReasons, at timestamp: Date, report: StabilityReport? = nil) {
        // Only a new, isolated reachability failure gets a short review window.
        // A repeated failure cannot replenish it. Independent risks retire it.
        if reasons.baseline == nil, reasons.disconnect == nil, reasons.risk != nil,
           let report, let review = CoreOutageReview(report: report) {
            if !isGuardTripped { outageReview = review }
        } else {
            outageReview = nil
        }
        passiveMonitor.revision.invalidateRecovery()
        verifiedRevision = nil
        verifiedReportID = nil
        if let reason = reasons.baseline { tripReasons.baseline = reason }
        if let reason = reasons.risk {
            tripReasons.risk = reason
            tripReasons.failedChecks.formUnion(reasons.failedChecks)
        }
        if let reason = reasons.disconnect { tripReasons.disconnect = reason }
        guardTrippedAt = timestamp
        notifyStatusBar()
    }

    internal func clearGuardTripState() {
        outageReview = nil
        launchGateRevision.advance()
        tripReasons = TripReasons()
        guardTrippedAt = nil
        notifyStatusBar()
    }

    public func releaseGuardTripManually() {
        guard isGuardTripped else { return }
        passiveMonitor.revision.advance()
        clearGuardTripState()
        showToast(L10n.text("event.unlock"), style: .info)
    }

    /// Installs the `NSWorkspace.didLaunchApplicationNotification` Launch Gate observer.
    internal func installLaunchGateObserver() {
        guard launchGateObserverToken == nil else { return }
        let center = NSWorkspace.shared.notificationCenter
        launchGateObserverToken = center.addObserver(
            forName: NSWorkspace.didLaunchApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else {
                return
            }
            let pid = app.processIdentifier
            let bundleID = app.bundleIdentifier
            let execPath = app.executableURL?.standardizedFileURL.path
            let bundlePath = app.bundleURL?.standardizedFileURL.path
            guard let birth = DarwinProcessControlBackend.launchStartTime(pid: pid), !app.isTerminated else { return }
            Task { @MainActor [weak self] in
                _ = await self?.handleLaunchedApplication(
                    pid: pid,
                    bundleIdentifier: bundleID,
                    executablePath: execPath,
                    bundlePath: bundlePath,
                    startTimeMicros: birth
                )
            }
        }
    }

    internal func removeLaunchGateObserver() {
        if let token = launchGateObserverToken {
            NSWorkspace.shared.notificationCenter.removeObserver(token)
            launchGateObserverToken = nil
        }
    }

    /// Anti-relaunch Launch Gate handler (directly callable in unit tests).
    @discardableResult
    public func handleLaunchedApplication(
        pid: Int32,
        bundleIdentifier: String?,
        executablePath: String?,
        bundlePath: String?,
        startTimeMicros: UInt64? = nil
    ) async -> Bool {
        let launchStart = GuardCheckStart(.launchGate)
        let initial = passiveMonitor.revision.current
        let gateStamp = launchGateRevision.current
        let lockedAtLaunch = hasIndependentLaunchLock
        guard accepts(initial), settings.guardEnabled, settings.hasEffectiveGuardRule,
              !launchGateInFlightPIDs.contains(pid) else { return false }

        launchGateInFlightPIDs.insert(pid)
        defer { launchGateInFlightPIDs.remove(pid) }
        let manager = processGuard
        // Preserve all enabled and disabled identities. sendSignals narrows the
        // fresh match set to the verified instance and its matched descendants.
        let launchTargets = settings.guardTargetApps
        let match = await Task.detached(priority: .userInitiated) {
            manager.matchedLaunch(pid: pid, bundleIdentifier: bundleIdentifier, executablePath: executablePath,
                                  bundlePath: bundlePath, startTimeMicros: startTimeMicros, against: launchTargets)
        }.value
        guard launchGateRevision.accepts(gateStamp),
              let refreshed = passiveMonitor.revision.launchRevision(
                since: initial, underIndependentLock: lockedAtLaunch && hasIndependentLaunchLock
              ),
              accepts(refreshed), settings.guardEnabled, settings.guardTargetApps == launchTargets,
              let (target, instance) = match else { return false }
        var stamp = refreshed
        if !isGuardTripped || !settings.blockRelaunchWhileTripped {
            await passiveMonitor.requestCheck(trigger: .launchGate, ifCurrent: stamp, receivedAt: launchStart.instant)
            return false
        }

        var checkedIP: String?
        if isGuardTrippedByBaselineOnly, settings.recoveryMode == .byCause {
            let trip = passiveMonitor.revision.tripSequence
            let fresh = await quickProbe.fetchClaudeTraceQuickIP()
            guard let latestStamp = passiveMonitor.revision.launchRevision(since: stamp),
                  accepts(latestStamp), isGuardTripped, settings.guardEnabled, settings.blockRelaunchWhileTripped,
                  settings.enabledGuardTargets.contains(target) else { return false }
            stamp = latestStamp
            checkedIP = fresh?.ipv4
            if settings.recoveryMode == .byCause, !isChecking, !passiveMonitor.revision.isChecking,
               pendingRiskDecisions == 0, isGuardTrippedByBaselineOnly,
               trip == passiveMonitor.revision.tripSequence, let fresh,
               settings.allowsLaunch(ip: fresh.ipv4, country: fresh.loc) {
                clearGuardTripState()
                showToast(L10n.text("event.recovery", fresh.ipv4, target.displayName), style: .success)
                if settings.notifyOnIPChange && NSApp?.isActive == false {
                    notificationService.postLaunchGateRecoveredNotification(targetName: target.displayName, recoveredIP: fresh.ipv4)
                }
                passiveMonitor.revision.expectRecoveryReview(at: stamp)
                triggerActiveCheck(.passiveIPChange, launchConfirmation: stamp)
                return false
            }
        }

        let reason = L10n.text("event.relaunch", guardTripReason ?? L10n.text("event.unresolved"))
        guard let record = await enforce(reason: reason, trigger: .launchGate, ip: checkedIP,
                                         stamp: stamp, cause: .relaunch, origin: launchStart, launchedProcess: instance),
              acceptsLaunch(since: stamp), record.terminatedApps.contains(where: { $0.pid == pid }) else { return false }
        if settings.notifyOnIPChange && record.failedApps.isEmpty {
            notificationService.postLaunchGateBlockedNotification(targetName: target.displayName, reason: reason)
        }
        notifyStatusBar()
        return true
    }

    /// Never launch automatically on recovery. Recheck authorization at the actual click.
    public func safelyLaunchGuardTarget(_ target: GuardTargetApp) {
        guard settings.enabledGuardTargets.contains(target), !ProcessGuardManager.isProtectedTarget(target) else { return }
        guard canSafelyLaunchProtectedApps else {
            if !isChecking { triggerActiveCheck(.manualClick) }
            showToast(L10n.text("event.blocked", target.displayName), style: .warning)
            return
        }
        guard let path = target.appBundlePath else {
            showToast(L10n.text("event.noPath"), style: .info)
            return
        }
        let appURL = URL(fileURLWithPath: path)
        guard let installed = ProcessGuardManager.targetFromAppBundle(at: appURL),
              target.bundleIdentifier == nil || installed.bundleIdentifier == target.bundleIdentifier else {
            showToast(L10n.text("target.identity"), style: .error)
            return
        }
        let config = NSWorkspace.OpenConfiguration()
        config.activates = true
        NSWorkspace.shared.openApplication(at: appURL, configuration: config) { [weak self] _, error in
            Task { @MainActor [weak self] in
                if let error {
                    self?.showToast(L10n.text("event.launchFailed", target.displayName, error.localizedDescription), style: .error)
                } else {
                    self?.showToast(L10n.text("event.launched", target.displayName), style: .success)
                    self?.scheduleFollowUpGuardStatusRefresh()
                }
            }
        }
    }

    internal func notifyGuardKillIfAppropriate(record: GuardActionRecord, settings currentSettings: AppSettings) {
        guard currentSettings.notifyOnIPChange else { return }
        let now = Date()
        if let last = lastGuardNotificationAt, now.timeIntervalSince(last) < 2.0 {
            return
        }
        lastGuardNotificationAt = now
        notificationService.postGuardKillNotification(record: record)
    }

    public func dismissLastGuardAction() {
        lastActionInstant = .now
        lastGuardAction = nil
    }

    // MARK: - Timed Pause for Kill-Switch Guard

    public func pauseGuard(minutes: Int) {
        let clampedMinutes = max(1, minutes)
        let until = Date().addingTimeInterval(TimeInterval(clampedMinutes * 60))
        var next = settings
        next.guardPausedUntil = until
        applySettings(next, updatePassiveMonitor: false)
        scheduleGuardAutoResumeIfNeeded()
        showToast(L10n.text("event.paused", clampedMinutes, UIFormatters.shortHourMinute(until)), style: .warning)
    }

    public func resumeGuardImmediately() {
        guardPauseResumeTask?.cancel()
        guardPauseResumeTask = nil
        var next = settings
        next.guardPausedUntil = nil
        applySettings(next, updatePassiveMonitor: false)
        showToast(L10n.text("event.resumed"), style: .success)
    }

    internal func scheduleGuardAutoResumeIfNeeded() {
        guardPauseResumeTask?.cancel()
        guardPauseResumeTask = nil

        guard let until = settings.guardPausedUntil else { return }
        let remaining = until.timeIntervalSinceNow
        if remaining <= 0 {
            var next = settings
            next.guardPausedUntil = nil
            applySettings(next, updatePassiveMonitor: false)
            return
        }

        let nanos = UInt64(min(remaining, 86_400) * 1_000_000_000)
        guardPauseResumeTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: nanos)
            guard !Task.isCancelled, let self else { return }
            if let currentUntil = self.settings.guardPausedUntil {
                guard currentUntil <= Date() else {
                    self.scheduleGuardAutoResumeIfNeeded()
                    return
                }
                var next = self.settings
                next.guardPausedUntil = nil
                self.applySettings(next, updatePassiveMonitor: false)
                self.showToast(L10n.text("event.expired"), style: .success)
                if self.settings.notifyOnIPChange && NSApp?.isActive == false {
                    self.notificationService.postGuardAutoResumedNotification()
                }
            }
        }
    }

    // MARK: - Guard Target Status & CRUD

    /// Refreshes running PIDs off the main thread to avoid stalling UI interaction on full process scans.
    public func refreshGuardTargetsStatus() {
        if enableLaunchGateObserver { runningUserApps = ProcessGuardManager.discoverRunningUserApps() }
        guardScanGeneration &+= 1
        // Cancelling the UI task cannot stop an already running detached scan.
        // Keep one scan in flight and coalesce refreshes to the latest request.
        guard !isShuttingDown, guardStatusScanTask == nil else { return }
        guardStatusScanTask = Task { [weak self] in
            guard let self else { return }
            defer { self.guardStatusScanTask = nil }
            while !Task.isCancelled && !self.isShuttingDown {
                let generation = self.guardScanGeneration
                let targets = self.settings.guardTargetApps
                let manager = self.processGuard
                let scanned = await Task.detached(priority: .utility) {
                    manager.runningPIDsByTarget(targets)
                }.value
                guard !Task.isCancelled, !self.isShuttingDown else { return }
                guard self.guardScanGeneration == generation else { continue }
                self.guardTargetRunningPIDs = scanned
                return
            }
        }
    }

    public func toggleGuardTarget(id: UUID, enabled: Bool) {
        var next = settings
        guard let idx = next.guardTargetApps.firstIndex(where: { $0.id == id }) else { return }
        next.guardTargetApps[idx].isEnabled = enabled
        applySettings(next, updatePassiveMonitor: false)
        refreshGuardTargetsStatus()
    }

    public func removeGuardTarget(id: UUID) {
        var next = settings
        let removedName = next.guardTargetApps.first(where: { $0.id == id })?.displayName
        next.guardTargetApps.removeAll { $0.id == id }
        applySettings(next, updatePassiveMonitor: false)
        refreshGuardTargetsStatus()
        if let removedName {
            showToast(L10n.text("event.removed", removedName), style: .info)
        }
    }

    public func addGuardTarget(_ target: GuardTargetApp) {
        guard target.hasValidIdentity else {
            guardInputError = L10n.text("target.invalid")
            return
        }
        guard !ProcessGuardManager.isProtectedTarget(target) else {
            guardInputError = L10n.text("target.excluded")
            showToast(L10n.text("target.denied"), style: .warning)
            return
        }
        if settings.guardTargetApps.contains(where: { $0.id == target.id || $0.matchesSameIdentity(as: target) }) {
            guardInputError = L10n.text("target.duplicate")
            showToast(L10n.text("target.alreadyAdded", target.displayName), style: .info)
            return
        }
        guardInputError = nil
        var next = settings
        next.guardTargetApps.append(target)
        applySettings(next, updatePassiveMonitor: false)
        refreshGuardTargetsStatus()
        showToast(L10n.text("target.added", target.displayName), style: .success)
    }

    public func addGuardTargetFromAppPicker() {
        let panel = NSOpenPanel()
        panel.title = L10n.text("target.picker")
        panel.message = L10n.text("target.pickerHint")
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)

        guard panel.runModal() == .OK else { return }

        var addedNames: [String] = []
        var next = settings
        for url in panel.urls {
            guard let target = ProcessGuardManager.targetFromAppBundle(at: url), target.hasValidIdentity else {
                continue
            }
            if !next.guardTargetApps.contains(where: { $0.matchesSameIdentity(as: target) }) {
                next.guardTargetApps.append(target)
                addedNames.append(target.displayName)
            }
        }

        if addedNames.isEmpty {
            showToast(L10n.text("target.noChange"), style: .info)
        } else {
            guardInputError = nil
            applySettings(next, updatePassiveMonitor: false)
            refreshGuardTargetsStatus()
            showToast(L10n.text("target.new", addedNames.joined(separator: L10n.text("list.separator"))), style: .success)
        }
    }

    public func addCustomProcessTarget() {
        let procName = customGuardProcessInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !procName.isEmpty else {
            guardInputError = L10n.text("target.missing")
            return
        }
        guard !procName.contains("/") else {
            guardInputError = L10n.text("target.invalid")
            return
        }

        let displayName = customGuardDisplayNameInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let target = GuardTargetApp(
            displayName: displayName.isEmpty ? procName : displayName,
            bundleIdentifier: nil,
            processName: procName,
            appBundlePath: nil,
            isEnabled: true
        )

        guard !ProcessGuardManager.isProtectedTarget(target) else {
            guardInputError = L10n.text("target.excluded")
            return
        }
        if settings.guardTargetApps.contains(where: { $0.matchesSameIdentity(as: target) }) {
            guardInputError = L10n.text("target.listed")
            return
        }

        guardInputError = nil
        customGuardProcessInput = ""
        customGuardDisplayNameInput = ""
        addGuardTarget(target)
    }

    public func resetDefaultGuardTargets() {
        var next = settings
        next.guardTargetApps = GuardTargetApp.defaultTargets
        applySettings(next, updatePassiveMonitor: false)
        refreshGuardTargetsStatus()
        showToast(L10n.text("target.defaults"), style: .info)
    }

    // Disabled entries are exclusions. They are part of the scope the user reviewed.
    struct ManualQuitRequest {
        let targets: [GuardTargetApp]
        var warning: String {
            let names = targets.filter(\.isEnabled).map { target in
                "\(target.displayName) · \(target.identifierSummary)"
            }
            return L10n.text("force.warning", names.joined(separator: "\n"))
        }
    }

    var manualQuitRequest: ManualQuitRequest? {
        canExecuteManualEmergencyKill ? ManualQuitRequest(targets: settings.guardTargetApps) : nil
    }

    func executeManualEmergencyKill(_ confirmed: ManualQuitRequest, fromMenuBar: Bool = false) {
        guard canExecuteManualEmergencyKill, settings.guardTargetApps == confirmed.targets else {
            if !isShuttingDown { showToast(L10n.text("force.changed"), style: .warning) }
            notifyStatusBar()
            return
        }
        let decision = ContinuousClock.now
        let decisionAt = Date()
        let (record, signals) = processGuard.sendSignals(
            confirmed.targets,
            reason: fromMenuBar ? L10n.text("event.menu") : L10n.text("event.test"),
            trigger: .manualClick,
            detectedIP: currentIPv4,
            baselineIP: settings.baselineIP, launchedProcess: nil, ifCurrent: { true }
        )
        if let receipt = GuardReceipt(record: record, reason: .manual, signals: signals,
                                      origin: nil, decision: decision, at: decisionAt) {
            queueReceipt(.attempt(receipt))
        }
        refreshGuardTargetsStatus()
        scheduleFollowUpGuardStatusRefresh()

        lastActionInstant = .now
        if !record.failedApps.isEmpty && record.terminatedApps.isEmpty {
            lastGuardAction = record
            showToast(L10n.text("event.failed", record.failedSummary), style: .error)
        } else if !record.failedApps.isEmpty {
            lastGuardAction = record
            showToast(L10n.text("event.partial", record.terminatedSummary, record.failedSummary), style: .warning)
        } else if record.terminatedApps.isEmpty {
            showToast(L10n.text("event.none"), style: .info)
        } else {
            lastGuardAction = record
            showToast(L10n.text("event.closed", record.terminatedSummary), style: .warning)
        }

        if fromMenuBar && NSApp?.isActive == false {
            notificationService.postManualKillNotification(record: record)
        }
        notifyStatusBar()
    }

    internal func scheduleFollowUpGuardStatusRefresh() {
        guardStatusRefreshTask?.cancel()
        guardStatusRefreshTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 350_000_000)
            guard !Task.isCancelled, let self else { return }
            self.refreshGuardTargetsStatus()
            self.notifyStatusBar()
        }
    }
}
