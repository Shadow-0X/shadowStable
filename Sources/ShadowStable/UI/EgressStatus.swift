import Foundation

struct EgressReading: Equatable {
    let ip: String
    let at: Date
    let colo: String?
    let isQuick: Bool
}

enum EgressStatus: Equatable {
    case waiting, offline, failed, expired
    case verified(EgressReading)

    var reading: EgressReading? {
        if case .verified(let value) = self { return value }
        return nil
    }

    var label: String {
        switch self {
        case .waiting: L10n.text("egress.wait")
        case .offline: L10n.text("network.offline")
        case .failed: L10n.text("egress.failed")
        case .expired: L10n.text("egress.expired")
        case .verified(let value): L10n.text(value.isQuick ? "egress.quick" : "egress.full")
        }
    }
}

extension AppViewModel {
    var recheckingEgress: Bool { isChecking || passiveStatus.isRechecking }

    var egress: EgressStatus {
        // Recheck age at the instant of a user action, even if the expiry
        // callback is still queued on the main actor after sleep.
        if let reading = displayedEgress.reading,
           !(0..<egressLifetime).contains(-reading.at.timeIntervalSinceNow) { return .expired }
        return displayedEgress
    }

    // Allow one scheduled sample, its timer leeway and probe budget. A manual
    // result cannot stay "current" for an hour with the path observer stopped.
    var egressLifetime: TimeInterval {
        guard passiveStatus.isRunning && settings.passiveMonitoringEnabled else { return 60 }
        return PassiveMonitorStatus.freshnessWindow(minutes: passiveStatus.intervalMinutes)
    }

    func egressStatus(at now: Date) -> EgressStatus {
        let status = passiveStatus
        guard status.networkSatisfied else { return .offline }
        let report = latestReport?.id == restoredReportID ? nil : latestReport
        let fullAt = report?.egressObservedAt ?? report?.timestamp
        let quickAt = status.lastQuickCheckAt
        let quick = quickAt.map { sample in fullAt.map { sample >= $0 } ?? true } ?? false
        guard let date = quick ? quickAt : fullAt,
              status.routeChangedAt.map({ date >= $0 }) ?? true else { return .waiting }
        guard date > (expiredThrough ?? .distantPast),
              (0..<egressLifetime).contains(now.timeIntervalSince(date)) else { return .expired }
        // A newer failed attempt invalidates the older address as well.
        let snapshot = report?.snapshot
        let latestFullIP = snapshot?.mainSiteRetestIPv4 ?? snapshot?.ipv4
        guard let ip = quick ? status.lastQuickIP : latestFullIP,
              IPAddressValidator.isValidIPv4(ip) else { return .failed }
        let fullColo = snapshot?.ipv4 == ip ? snapshot?.cloudflareColo : nil
        return .verified(EgressReading(ip: ip, at: date,
                                       colo: quick ? status.lastQuickColo : fullColo,
                                       isQuick: quick))
    }

    // Share one wake-up between the menu approval and the longer egress display
    // lifetime. Expiring a shortcut must not expire the exit or start a probe.
    func scheduleEvidenceExpiry() {
        expiryTask?.cancel()
        expiryTask = nil
        guard !isShuttingDown else { return }
        let now = Date()
        let launchDeadline = latestReport.map(RecoveryReview.deadline)
        launchReviewExpired = launchDeadline.map { now > $0 } ?? false
        displayedEgress = egressStatus(at: now)
        guard let sample = displayedEgress.reading else { return }
        var expires = sample.at.addingTimeInterval(egressLifetime)
        if let launchDeadline, !launchReviewExpired,
           settings.guardTargetApps.contains(where: { $0.isEnabled && !$0.isCommandLine }) {
            expires = min(expires, launchDeadline.addingTimeInterval(0.01))
        }
        let delay = expires.timeIntervalSinceNow
        expiryTask = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(max(0, delay))) } catch { return }
            guard let self else { return }
            let status = await self.passiveMonitor.currentStatus()
            guard !Task.isCancelled, !self.isShuttingDown else { return }
            if self.passiveStatus == status {
                self.scheduleEvidenceExpiry()
            } else {
                self.passiveStatus = status
            }
            self.notifyStatusBar()
        }
    }

    var egressLabel: String {
        recheckingEgress ? L10n.text("egress.checking") : egress.label
    }

    var effectiveRuleNames: [String] {
        [
            settings.killOnBaselineMismatch && (settings.hasBaselineIPs || settings.hasAllowedCountries)
                ? L10n.text("ui.menu.mismatch") : nil,
            settings.killOnBlockedVerdict ? L10n.text("ui.menu.risk") : nil,
            settings.killOnNetworkUnreachable ? L10n.text("ui.menu.disconnect") : nil
        ].compactMap { $0 }
    }

    var loginSummary: String {
        switch launchAtLoginStatus {
        case .matching: L10n.text("health.loginOK")
        case .missing: L10n.text(settings.launchAtLogin ? "health.loginMissing" : "health.off")
        case .conflict: L10n.text("login.conflict")
        }
    }

    func refreshHealth() async {
        await refreshPassiveStatus()
        launchAtLoginStatus = launchAtLoginManager.status
    }
}
