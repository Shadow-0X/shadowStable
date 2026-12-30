import Foundation

// MARK: - Baseline IP, Country Allowlist & Serialized Settings Mutations

extension AppViewModel {
    var canEditCheckAlerts: Bool { hasBootstrapped && !settingsLoadFailed && !isShuttingDown }

    @discardableResult
    func setCheckAlert(_ rule: CheckAlertRule, for id: String) -> Task<Bool, Never>? {
        guard canEditCheckAlerts, L10n.checkIDs.contains(id), rule.valid,
              rule.overMS == nil || CheckAlertRule.supportsDuration(id) else { return nil }
        var next = settings
        next.checkAlerts[id] = rule == CheckAlertRule() ? nil : rule
        guard next.checkAlerts != settings.checkAlerts else { return nil }
        applySettings(next, updatePassiveMonitor: false, editedAlert: id)
        return settingsSaveTask
    }

    // MARK: - Baseline IP & Country Allowlist Management

    // A route change can arrive between rendering the button and clicking it.
    @discardableResult
    func pinCurrentIPAsBaseline(displayed ip: String) async -> Bool {
        let revision = passiveMonitor.revision.current
        await refreshPassiveStatus()
        guard accepts(revision), !recheckingEgress, currentIPv4 == ip else {
            showToast(L10n.text("egress.changed"), style: .warning)
            return false
        }
        return pinBaselineIP(ip)
    }

    @discardableResult
    public func pinBaselineIP(_ rawIP: String) -> Bool {
        let trimmed = rawIP.trimmingCharacters(in: .whitespacesAndNewlines)
        guard UIFormatters.isValidIPv4(trimmed) else {
            showToast(L10n.text("settings.invalid"), style: .warning)
            return false
        }

        var next = settings
        next.baselineIP = trimmed
        // The last report keeps the baseline observed at check time. Only liveMatchesBaseline
        // follows edits to the current allowlist.
        applySettings(next, updatePassiveMonitor: false)
        showToast(L10n.text("settings.saved", trimmed), style: .success)
        return true
    }

    public func clearBaselineIP() {
        var next = settings
        next.baselineIP = nil
        applySettings(next, updatePassiveMonitor: false)
        showToast(L10n.text("settings.cleared"), style: .info)
    }

    @discardableResult
    public func addAdditionalBaselineIP(_ rawIP: String) -> Bool {
        let trimmed = rawIP.trimmingCharacters(in: .whitespacesAndNewlines)
        guard UIFormatters.isValidIPv4(trimmed) else {
            allowlistInputError = L10n.text("settings.backupInvalid")
            return false
        }
        if settings.allBaselineIPs.contains(trimmed) {
            allowlistInputError = L10n.text("settings.duplicate")
            return false
        }
        allowlistInputError = nil
        additionalBaselineInput = ""

        var next = settings
        if next.baselineIP == nil {
            next.baselineIP = trimmed
        } else {
            next.additionalBaselineIPs.append(trimmed)
        }
        applySettings(next, updatePassiveMonitor: false)
        showToast(L10n.text("settings.added", trimmed), style: .success)
        return true
    }

    public func removeAdditionalBaselineIP(_ ip: String) {
        var next = settings
        next.additionalBaselineIPs.removeAll { $0 == ip }
        applySettings(next, updatePassiveMonitor: false)
        showToast(L10n.text("settings.removed", ip), style: .info)
    }

    @discardableResult
    public func addAllowedCountryCode(_ rawCode: String) -> Bool {
        let clean = rawCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let sanitized = AppSettings.sanitizeCountryCodes([clean])
        guard let validCode = sanitized.first else {
            allowlistInputError = L10n.text("settings.regionInvalid")
            return false
        }
        if settings.allowedCountryCodes.contains(validCode) {
            allowlistInputError = L10n.text("settings.regionDuplicate", validCode)
            return false
        }
        allowlistInputError = nil
        allowedCountryInput = ""

        var next = settings
        next.allowedCountryCodes.append(validCode)
        applySettings(next, updatePassiveMonitor: false)
        showToast(L10n.text("settings.regionAdded", validCode), style: .success)
        return true
    }

    public func removeAllowedCountryCode(_ code: String) {
        var next = settings
        next.allowedCountryCodes.removeAll { $0 == code.uppercased() }
        applySettings(next, updatePassiveMonitor: false)
        showToast(L10n.text("settings.regionRemoved", code), style: .info)
    }

    public func clearAllowedCountryCodes() {
        var next = settings
        next.allowedCountryCodes = []
        applySettings(next, updatePassiveMonitor: false)
        showToast(L10n.text("settings.regionsCleared"), style: .info)
    }

    // MARK: - Settings Toggles

    public func setPassiveMonitoringEnabled(_ enabled: Bool) {
        var next = settings
        next.passiveMonitoringEnabled = enabled
        applySettings(next, updatePassiveMonitor: true)
    }

    public func setPassiveCheckIntervalMinutes(_ minutes: Int) {
        var next = settings
        next.passiveCheckIntervalMinutes = AppSettings.sanitizeInterval(minutes)
        applySettings(next, updatePassiveMonitor: true)
    }

    public func setNotifyOnIPChange(_ enabled: Bool) {
        if enabled {
            notificationService.requestAuthorizationIfNeeded()
        }
        var next = settings
        next.notifyOnIPChange = enabled
        applySettings(next, updatePassiveMonitor: false)
    }

    public func setKeepRunningInMenuBar(_ enabled: Bool) {
        var next = settings
        next.keepRunningInMenuBar = enabled
        applySettings(next, updatePassiveMonitor: false)
    }

    func setRecoveryMode(_ mode: GuardRecoveryMode) {
        var next = settings
        next.recoveryMode = mode
        applySettings(next, updatePassiveMonitor: false)
    }

    func setExpectPublicUDPBlocked(_ expected: Bool) {
        var next = settings
        next.expectPublicUDPBlocked = expected
        applySettings(next, updatePassiveMonitor: false)
    }

    public func setIgnoreStripeDependencyWarning(_ enabled: Bool) {
        var next = settings
        next.ignoreStripeDependencyWarning = enabled
        applySettings(next, updatePassiveMonitor: false)
    }

    public func setAutoKillOnAnomalyEnabled(_ enabled: Bool) {
        if !enabled { clearGuardTripState() }
        var next = settings
        next.autoKillOnAnomalyEnabled = enabled
        applySettings(next, updatePassiveMonitor: false)
        if enabled && next.notifyOnIPChange { notificationService.requestAuthorizationIfNeeded() }
    }

    public func setKillOnBaselineMismatch(_ enabled: Bool) {
        var next = settings
        next.killOnBaselineMismatch = enabled
        applySettings(next, updatePassiveMonitor: false)
    }

    public func setKillOnBlockedVerdict(_ enabled: Bool) {
        var next = settings
        next.killOnBlockedVerdict = enabled
        applySettings(next, updatePassiveMonitor: false)
    }

    public func setKillOnNetworkUnreachable(_ enabled: Bool) {
        var next = settings
        next.killOnNetworkUnreachable = enabled
        applySettings(next, updatePassiveMonitor: false)
    }

    public func setConfirmBaselineMismatchBeforeKill(_ enabled: Bool) {
        var next = settings
        next.confirmBaselineMismatchBeforeKill = enabled
        applySettings(next, updatePassiveMonitor: false)
    }

    public func setBlockRelaunchWhileTripped(_ enabled: Bool) {
        var next = settings
        next.blockRelaunchWhileTripped = enabled
        applySettings(next, updatePassiveMonitor: false)
    }

    public func setLaunchAtLogin(_ enabled: Bool) {
        do {
            try launchAtLoginManager.setEnabled(enabled)
            launchAtLoginStatus = launchAtLoginManager.status
            guard launchAtLoginInstalled == enabled, launchAtLoginStatus != .conflict else {
                throw LaunchAtLoginError.conflictingItem
            }
            var next = settings
            next.launchAtLogin = launchAtLoginInstalled
            applySettings(next, updatePassiveMonitor: false)
            showToast(
                launchAtLoginInstalled ? L10n.text("settings.loginOn") : L10n.text("settings.loginOff"),
                style: .success
            )
        } catch {
            launchAtLoginStatus = launchAtLoginManager.status
            lastErrorMessage = error.localizedDescription
            showToast(error.localizedDescription, style: .error)
        }
    }

    // MARK: - Serialized Persistence (Prevents Out-of-Order Overwrites on Rapid Toggles)

    func retrySavingSettings() async {
        guard settingsSaveFailed, hasBootstrapped, !isShuttingDown else { return }
        // Persist the current choice without reapplying a stale authorization or starting a check.
        applySettings(settings, updatePassiveMonitor: false)
        _ = await settingsSaveTask?.value
    }

    internal func applySettings(_ newSettings: AppSettings, updatePassiveMonitor: Bool, editedAlert: String? = nil) {
        guard !isShuttingDown else { return }
        let sanitized = newSettings.sanitized
        let previous = settings
        let guardChanged = previous.autoKillOnAnomalyEnabled != sanitized.autoKillOnAnomalyEnabled
            || previous.guardPausedUntil != sanitized.guardPausedUntil
            || previous.guardTargetApps != sanitized.guardTargetApps
            || previous.killOnBaselineMismatch != sanitized.killOnBaselineMismatch
            || previous.killOnNetworkUnreachable != sanitized.killOnNetworkUnreachable
            || previous.killOnBlockedVerdict != sanitized.killOnBlockedVerdict
            || previous.confirmBaselineMismatchBeforeKill != sanitized.confirmBaselineMismatchBeforeKill
            || previous.blockRelaunchWhileTripped != sanitized.blockRelaunchWhileTripped
            || previous.allBaselineIPs != sanitized.allBaselineIPs
            || previous.allowedCountryCodes != sanitized.allowedCountryCodes
        if previous.recoveryMode != sanitized.recoveryMode ||
            previous.expectPublicUDPBlocked != sanitized.expectPublicUDPBlocked ||
            previous.ignoreStripeDependencyWarning != sanitized.ignoreStripeDependencyWarning {
            // An older full check may still enforce a risk, but cannot authorize a launch
            // under a policy that did not exist when it started.
            passiveMonitor.revision.invalidateRecovery()
            lastRecoveryReview = .recheck
            verifiedReportID = nil
            verifiedRevision = nil
        }
        let monitoringChanged = previous.passiveMonitoringEnabled != sanitized.passiveMonitoringEnabled
        if guardChanged || monitoringChanged || previous.ignoreStripeDependencyWarning != sanitized.ignoreStripeDependencyWarning {
            cancelWarningReview()
        }
        let wasChecking = passiveMonitor.revision.isChecking
        if guardChanged || monitoringChanged {
            // Revoke removed targets immediately. A retained target still needs a
            // current decision, even if its public IP has not changed or monitoring is off.
            let stamp = passiveMonitor.revision.advance()
            let justEnabled = !previous.guardEnabled && sanitized.guardEnabled
            // A partial revocation needs its own review even after the startup
            // check ends or while a foreground report is about to be retired.
            let remaining = Set(sanitized.enabledGuardTargets.map(\.id))
            let revoked = previous.guardTargetApps.contains { $0.isEnabled && !remaining.contains($0.id) }
            let keepOneShot = !monitoringChanged && (revoked || wasChecking || pendingGuardCheckRevision != nil)
            pendingGuardCheckRevision = sanitized.guardEnabled && sanitized.hasEffectiveGuardRule &&
                (sanitized.passiveMonitoringEnabled || justEnabled || keepOneShot) ? stamp : nil
        }
        settings = sanitized
        if updatePassiveMonitor || guardChanged {
            if isGuardTripped {
                // Removing one rule must never revoke another rule's launch lock.
                if !sanitized.killOnBaselineMismatch || (!sanitized.hasBaselineIPs && !sanitized.hasAllowedCountries) {
                    tripReasons.baseline = nil
                }
                if !sanitized.killOnBlockedVerdict {
                    tripReasons.risk = nil
                    tripReasons.failedChecks.removeAll()
                }
                if !sanitized.killOnNetworkUnreachable { tripReasons.disconnect = nil }
                if !isGuardTripped || !sanitized.autoKillOnAnomalyEnabled || sanitized.enabledGuardTargets.isEmpty {
                    clearGuardTripState()
                }
            }
            // An interval edit may coalesce with a pending policy update. Preserve
            // that check without retiring any check already in progress.
            monitorUpdateTask?.cancel()
            monitorUpdateTask = Task { [weak self] in
                guard let self, !Task.isCancelled, !self.isShuttingDown else { return }
                let check = self.pendingGuardCheckRevision == self.passiveMonitor.revision.current
                await self.passiveMonitor.configure(sanitized, checkImmediately: check)
                guard !Task.isCancelled, !self.isShuttingDown else { return }
                self.pendingGuardCheckRevision = nil
                self.passiveStatus = await self.passiveMonitor.currentStatus()
                self.notifyStatusBar()
            }
        }
        settingsSaveRevision &+= 1
        let revision = settingsSaveRevision
        notifyStatusBar()

        settingsSavePending = true
        let previousTask = settingsSaveTask
        settingsSaveTask = Task { [weak self] in
            _ = await previousTask?.value
            guard let self else { return false }
            defer {
                if self.settingsSaveRevision == revision { self.settingsSavePending = false }
            }
            do {
                // A queued pause/target edit may have captured an optimistic alert
                // that subsequently failed to save. Apply only this edit to the stored rules.
                let saved = try await self.historyStore.updateSettings { stored in
                    var alerts = stored.checkAlerts
                    if let editedAlert { alerts[editedAlert] = sanitized.checkAlerts[editedAlert] }
                    stored = sanitized
                    stored.checkAlerts = alerts
                }
                if self.settingsSaveRevision == revision {
                    self.settings = saved
                    self.settingsLoadFailed = false
                    self.settingsSaveFailed = false
                }
                self.notifyStatusBar()
                return true
            } catch {
                // Preserve the draft in its sheet. Never roll back another edit or a guard decision.
                if let editedAlert {
                    let stored = await self.historyStore.getSettings().checkAlerts[editedAlert]
                    if self.settings.checkAlerts[editedAlert] == sanitized.checkAlerts[editedAlert] {
                        self.settings.checkAlerts[editedAlert] = stored
                    }
                } else {
                    self.settingsSaveFailed = true
                }
                guard self.settingsSaveRevision == revision else { return false }
                self.lastErrorMessage = error.localizedDescription
                self.showToast(L10n.text("settings.saveFailed", error.localizedDescription), style: .error)
                self.notifyStatusBar()
                return false
            }
        }
    }
}
