import AppKit
import Foundation

/// Manages the persistent macOS menu bar `NSStatusItem` and its live `NSMenu`.
///
/// Updates strictly on ViewModel state changes and `menuNeedsUpdate` (zero background timers).
@MainActor
public final class StatusBarController: NSObject, NSMenuDelegate {
    private let viewModel: AppViewModel
    private let onOpenMainWindow: @MainActor () -> Void
    private let onQuitApp: @MainActor () -> Void
    var onInformation: (@MainActor (InformationSheet) -> Void)?
    private let updateItem = NSMenuItem(title: L10n.text("updates.check"), action: #selector(handleUpdate), keyEquivalent: "")

    enum StatusButtonVisualState: Equatable {
        case checking
        case guardTripped
        case triggeredWithoutGate
        case paused, off, limited, monitorOnlyClear
        case verdict(OverallVerdict)
        case idle
    }

    private var statusItem: NSStatusItem?
    private let menu = NSMenu()
    private var isMenuOpen: Bool = false
    private var hasPendingButtonDetails = false
    private var lastButtonIcon: (state: StatusButtonVisualState, dark: Bool)?
    private var appearanceObservation: NSKeyValueObservation?
    private var lastAccessibilityLabel: String?
    private var menuRefreshTask: Task<Void, Never>?

    // Dynamic menu items
    private let verdictItem = NSMenuItem(title: L10n.text("menu.ready"), action: nil, keyEquivalent: "")
    private let alertSummaryItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let flagItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let ipItem = NSMenuItem(title: L10n.text("menu.checkingIP"), action: #selector(handleCopyIP), keyEquivalent: "")
    private let detailItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let baselineItem = NSMenuItem(title: L10n.text("menu.noBaseline"), action: nil, keyEquivalent: "")
    private let guardItem = NSMenuItem(title: L10n.text("menu.initial"), action: nil, keyEquivalent: "")
    private let guardDetailItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let monitorItem = NSMenuItem(title: L10n.text("menu.starting"), action: nil, keyEquivalent: "")
    private let unsavedItem = NSMenuItem(title: L10n.text("settings.unsavedMenu"), action: nil, keyEquivalent: "")
    private let checkNowItem = NSMenuItem(title: L10n.text("check.record"), action: #selector(handleManualCheck), keyEquivalent: "")
    private let safeLaunchMenuItem = NSMenuItem(title: L10n.text("menu.launch"), action: nil, keyEquivalent: "")
    private let safeLaunchSubmenu = NSMenu()
    private let guardControlsDivider = NSMenuItem.separator()
    private let pauseGuardMenuItem = NSMenuItem(title: L10n.text("menu.pause"), action: nil, keyEquivalent: "")
    private let pauseGuardSubmenu = NSMenu()
    private let resumeGuardItem = NSMenuItem(title: L10n.text("menu.resume"), action: #selector(handleResumeGuard), keyEquivalent: "")
    private let releaseTripItem = NSMenuItem(title: L10n.text("ui.menu.manage"), action: #selector(handleReleaseTrip), keyEquivalent: "")
    private let emergencyKillItem = NSMenuItem(title: L10n.text("menu.force"), action: #selector(handleEmergencyKill), keyEquivalent: "")
    private let openWindowItem = NSMenuItem(title: L10n.text("menu.open"), action: #selector(handleOpenMainWindow), keyEquivalent: "")
    private let quitItem = NSMenuItem(title: L10n.text("menu.quit"), action: #selector(handleQuit), keyEquivalent: "")

    public init(
        viewModel: AppViewModel,
        onOpenMainWindow: @escaping @MainActor () -> Void,
        onQuitApp: @escaping @MainActor () -> Void
    ) {
        self.viewModel = viewModel
        self.onOpenMainWindow = onOpenMainWindow
        self.onQuitApp = onQuitApp
        super.init()
        emergencyKillItem.isEnabled = viewModel.canExecuteManualEmergencyKill
    }

    public func install() {
        guard statusItem == nil else { return }

        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem = item

        menu.autoenablesItems = false
        menu.delegate = self

        verdictItem.isEnabled = false
        flagItem.isEnabled = false
        flagItem.isHidden = true
        alertSummaryItem.isEnabled = false
        alertSummaryItem.isHidden = true
        detailItem.isEnabled = false
        baselineItem.isEnabled = false
        guardItem.isEnabled = false
        guardDetailItem.isEnabled = false
        monitorItem.isEnabled = false
        unsavedItem.isEnabled = false
        unsavedItem.isHidden = true
        unsavedItem.image = symbolImage("exclamationmark.triangle.fill", color: .systemRed)

        ipItem.target = self
        checkNowItem.target = self
        resumeGuardItem.target = self
        releaseTripItem.target = self
        emergencyKillItem.target = self
        openWindowItem.target = self
        quitItem.target = self

        checkNowItem.image = symbolImage("arrow.clockwise", color: nil)
        safeLaunchMenuItem.image = symbolImage("checkmark.shield", color: .systemGreen)
        pauseGuardMenuItem.image = symbolImage("pause.circle", color: .systemOrange)
        resumeGuardItem.image = symbolImage("play.circle.fill", color: .systemGreen)
        releaseTripItem.image = symbolImage("lock.open.fill", color: .systemOrange)
        emergencyKillItem.image = symbolImage("bolt.shield.fill", color: .systemRed)
        openWindowItem.image = symbolImage("macwindow", color: nil)
        quitItem.image = symbolImage("power", color: nil)

        pauseGuardSubmenu.autoenablesItems = false
        for minutes in AppSettings.validPauseDurationsMinutes {
            let item = NSMenuItem(
                title: L10n.text("menu.pauseFor", minutes),
                action: #selector(handlePauseGuard(_:)),
                keyEquivalent: ""
            )
            item.target = self
            item.tag = minutes
            pauseGuardSubmenu.addItem(item)
        }
        pauseGuardMenuItem.submenu = pauseGuardSubmenu

        safeLaunchSubmenu.autoenablesItems = false
        safeLaunchMenuItem.submenu = safeLaunchSubmenu

        menu.addItem(guardItem)
        menu.addItem(guardDetailItem)
        menu.addItem(unsavedItem)
        menu.addItem(monitorItem)
        menu.addItem(checkNowItem)
        menu.addItem(safeLaunchMenuItem)
        menu.addItem(.separator())
        menu.addItem(verdictItem)
        menu.addItem(alertSummaryItem)
        menu.addItem(flagItem)
        menu.addItem(ipItem)
        menu.addItem(detailItem)
        menu.addItem(baselineItem)
        menu.addItem(guardControlsDivider)
        menu.addItem(pauseGuardMenuItem)
        menu.addItem(resumeGuardItem)
        menu.addItem(releaseTripItem)
        menu.addItem(.separator())
        menu.addItem(emergencyKillItem)
        menu.addItem(.separator())
        menu.addItem(openWindowItem)
        updateItem.target = self
        menu.addItem(updateItem)
        let about = menu.addItem(withTitle: L10n.text("about.title"), action: #selector(handleAbout), keyEquivalent: "")
        about.target = self
        about.image = ApplicationMark.menuIcon()
        menu.addItem(.separator())
        menu.addItem(quitItem)

        item.menu = menu
        // Never attach a native AppKit tooltip to NSStatusBarButton: on modern macOS
        // (Sequoia/Tahoe+), status-bar NSToolTipWindow instances at window layer 103
        // can become orphaned and stay stuck always-on-top when menus open, activation
        // policy switches (.regular <-> .accessory), or background refreshes occur.
        if let button = item.button {
            button.toolTip = nil
            button.removeAllToolTips()
            button.imageScaling = .scaleNone
            appearanceObservation = button.observe(\.effectiveAppearance) { [weak self] _, _ in
                Task { @MainActor [weak self] in
                    guard let self, self.statusItem != nil else { return }
                    self.updateStatusButton(self.menuAlerts)
                }
            }
        }
        refresh()
    }

    public func remove() {
        appearanceObservation?.invalidate()
        appearanceObservation = nil
        menuRefreshTask?.cancel()
        menuRefreshTask = nil
        if let statusItem {
            if let button = statusItem.button {
                button.toolTip = nil
                button.removeAllToolTips()
            }
            NSStatusBar.system.removeStatusItem(statusItem)
        }
        statusItem = nil
        isMenuOpen = false
        hasPendingButtonDetails = false
        lastButtonIcon = nil
        lastAccessibilityLabel = nil
    }

    public func refresh() {
        let alerts = menuAlerts
        updateStatusButton(alerts)
        updateMenuItems(alerts)
    }

    // MARK: - NSMenuDelegate

    public func menuWillOpen(_ menu: NSMenu) {
        isMenuOpen = true
        if let button = statusItem?.button {
            if button.toolTip != nil {
                button.toolTip = nil
            }
            button.removeAllToolTips()
        }
    }

    public func menuDidClose(_ menu: NSMenu) {
        isMenuOpen = false
        if hasPendingButtonDetails {
            hasPendingButtonDetails = false
            updateStatusButton(menuAlerts)
        }
    }

    public func menuNeedsUpdate(_ menu: NSMenu) {
        updateMenuItems(menuAlerts)
        menuRefreshTask?.cancel()
        menuRefreshTask = Task { [weak self] in
            // Render the refreshed state once, after the passive snapshot has settled.
            await self?.viewModel.refreshPassiveStatus(notifyStatusBar: false)
            guard !Task.isCancelled, let self else { return }
            self.refresh()
        }
    }

    // MARK: - Rendering

    // Keep display rules local to the menu. Neither the report nor guard policy is rewritten.
    struct MenuAlerts {
        private(set) var verdict: OverallVerdict?
        private(set) var mutedCount = 0
        private var failures = false
        private var count = 0
        private var titles: [String] = []
        private var flagLine: Line?
        private var showScoreOnly = false

        init(report: StabilityReport?, rules: [String: CheckAlertRule]) {
            guard let report else { verdict = nil; return }
            let summary = ReportAttention(report, rules: rules) { item, muted in
                let isFlag = item.id == "rep.security_flags" && (item.status == .warn || item.status == .fail)
                if isFlag { showScoreOnly = true }
                guard !muted else { return }
                if isFlag {
                    flagLine = Self.line(item.status.displayName + " · " + item.alertTitle, failure: item.status == .fail)
                }
                if item.status == .fail && !failures {
                    failures = true
                    count = 0
                    titles.removeAll(keepingCapacity: true)
                }
                guard item.status == (failures ? .fail : .warn) else { return }
                count += 1
                if !isFlag && titles.count < 2 {
                    let hosts = item.failedCoreHosts
                    if item.id == "ip.claude_exit", item.failureReason == .unreachable {
                        titles.append(L10n.text("ui.menu.exitUnverified"))
                    } else if let host = hosts.first {
                        let extra = hosts.count > 1 ? " +\(hosts.count - 1)" : ""
                        titles.append(item.alertTitle + " · " + host + extra)
                    } else {
                        titles.append(item.alertTitle)
                    }
                }
            }
            mutedCount = summary.mutedCount
            verdict = summary.verdict
        }

        typealias Line = (text: String, symbol: String, color: NSColor)

        var summaryLine: Line? {
            guard !titles.isEmpty else { return flagLine }
            let names = titles.joined(separator: L10n.text("list.separator"))
            let extra = count > 2 ? L10n.text("menu.total", count) : ""
            let text = L10n.text(failures ? "menu.failures" : "menu.warnings", names, extra)
            return Self.line(text, failure: failures)
        }

        var additionalFlagLine: Line? { titles.isEmpty ? nil : flagLine }

        func trustText(_ snapshot: IPSnapshot) -> String? {
            if showScoreOnly {
                guard let score = snapshot.riskScore, (0...100).contains(score) else { return nil }
                return L10n.text("trust.score", Int(score.rounded()))
            }
            return UIFormatters.trustScoreDisplayText(score: snapshot.riskScore, label: snapshot.riskLabel)
        }

        private static func line(_ text: String, failure: Bool) -> Line {
            failure ? (text, "xmark.octagon.fill", .systemRed)
                    : (text, "exclamationmark.triangle.fill", .systemOrange)
        }
    }

    var menuAlerts: MenuAlerts {
        MenuAlerts(report: viewModel.displayReport, rules: viewModel.settings.checkAlerts)
    }

    internal func currentButtonVisualState(_ alerts: MenuAlerts? = nil) -> StatusButtonVisualState {
        if viewModel.gateLocked { return .guardTripped }
        if viewModel.showsGuardLock { return .triggeredWithoutGate }
        let monitoring = viewModel.settings.passiveMonitoringEnabled && viewModel.passiveStatus.isRunning
        let report = viewModel.latestReport
        let reading = viewModel.egress.reading
        let verdict = (alerts ?? menuAlerts).verdict
        // Never promote a restored report to live evidence. An unresolved risk
        // from this session keeps priority over a refresh or failed sample.
        let liveReport = report != nil && report?.id != viewModel.restoredReportID
        if liveReport, verdict == .blocked { return .verdict(.blocked) }
        if viewModel.recheckingEgress { return .checking }
        if monitoring && !viewModel.passiveStatus.networkSatisfied { return .verdict(.caution) }
        if let reading {
            if let verdict, verdict != .ready { return .verdict(verdict) }
            if viewModel.liveMatchesBaseline == false ||
                report?.snapshot.ipv4.map({ $0 != reading.ip }) == true { return .verdict(.caution) }
        } else if liveReport, verdict == .caution {
            return .verdict(.caution)
        }
        switch viewModel.guardPresentation {
        case .off:
            guard monitoring, reading != nil || report != nil || viewModel.passiveStatus.lastQuickCheckAt != nil else { return .off }
            return reading == nil ? .idle : .monitorOnlyClear
        case .paused: return .paused
        case .noRules, .noTargets, .onDemand: return .limited
        case .monitoring: return reading == nil ? .idle : .verdict(.ready)
        }
    }

    private var protectionTitle: String {
        if case .paused(let until) = viewModel.guardPresentation {
            return L10n.text("menu.autoResume", UIFormatters.shortHourMinute(until))
        }
        if viewModel.showsUnlockedGate {
            return viewModel.protectionTitle + " · " + L10n.text("ui.gateClear")
        }
        return viewModel.protectionTitle
    }

    private func reportTitle(_ alerts: MenuAlerts) -> String {
        guard let report = viewModel.latestReport, let verdict = alerts.verdict else { return L10n.text("ui.menu.noReport") }
        let label = switch verdict {
        case .ready:
            if alerts.mutedCount == 0 { L10n.text("ui.pastPass") }
            else { L10n.text(viewModel.showsGuardLock ? "recovery.muted" : "ui.menu.noAlerts") }
        case .caution: L10n.text("ui.pastWarn")
        case .blocked: L10n.text("ui.pastFail")
        }
        let title: String
        if let last = viewModel.warningNotes.last {
            let result = verdict == .ready ? L10n.text("ui.menu.noAlerts") : verdict.shortLabel
            title = L10n.text("review.line", UIFormatters.shortTime(last.at), result)
        } else {
            title = L10n.text("ui.menu.report", UIFormatters.fullTimestamp(report.timestamp), label)
        }
        return alerts.mutedCount == 0 ? title : title + " · " + L10n.text("ui.menu.mutedCount", alerts.mutedCount)
    }

    private var monitorTitle: String {
        let passive = viewModel.passiveStatus
        guard viewModel.settings.passiveMonitoringEnabled, passive.isRunning else {
            return L10n.text("menu.stopped")
        }
        let suffix = passive.lastQuickCheckAt.map { L10n.text("ui.menu.quick", UIFormatters.shortTime($0)) } ?? ""
        return L10n.text("menu.monitor", passive.intervalMinutes, suffix)
    }

    private var lockReasons: String? {
        guard viewModel.showsGuardLock else { return nil }
        let reasons = viewModel.tripReasons
        var parts: [String] = []
        if reasons.risk != nil && !viewModel.priorChecksCleared {
            parts.append(L10n.text(viewModel.outageReview != nil ? "reason.coreUnavailable" : "ui.menu.risk"))
        }
        if reasons.disconnect != nil { parts.append(L10n.text("ui.menu.disconnect")) }
        if reasons.baseline != nil { parts.append(L10n.text("ui.menu.mismatch")) }
        guard !parts.isEmpty else { return viewModel.recoveryHint }
        let cause = parts.joined(separator: L10n.text("list.separator"))
        return L10n.text("ui.menu.tripCause", cause) + " · " + viewModel.recoveryHint
    }

    internal func buildAccessibilitySummary(_ alerts: MenuAlerts) -> String {
        var parts = ["shadowStable", protectionTitle]
        if let lockReasons {
            parts.append(lockReasons)
            if let warning = viewModel.guardPresentation.warning { parts.append(warning) }
        }
        parts.append(monitorTitle)
        parts.append(viewModel.egressLabel)
        if !viewModel.showsGuardLock, !viewModel.canSafelyLaunchProtectedApps,
           !viewModel.launchableGuardTargets.isEmpty {
            parts.append(viewModel.unavailableLaunchTitle)
            parts.append(viewModel.safeLaunchHint)
        }
        parts.append(reportTitle(alerts))
        if let summary = alerts.summaryLine { parts.append(summary.text) }
        if let flags = alerts.additionalFlagLine { parts.append(flags.text) }
        if let reading = viewModel.egress.reading {
            let colo = reading.colo.map { " (\($0))" } ?? ""
            parts.append(L10n.text("ui.menu.ip", reading.ip, colo))
        } else {
            parts.append(L10n.text("menu.unavailable"))
        }
        if viewModel.settings.hasBaselineIPs {
            let summary = viewModel.settings.baselineSummaryText
            switch viewModel.liveMatchesBaseline {
            case .some(true):
                parts.append(L10n.text("menu.matches", summary))
            case .some(false):
                parts.append(L10n.text("menu.differs", summary))
            case .none:
                parts.append(L10n.text("menu.baseline", summary))
            }
        }
        return parts.joined(separator: L10n.text("list.spoken"))
    }

    private func updateStatusButton(_ alerts: MenuAlerts) {
        guard let button = statusItem?.button else { return }
        applyStatusButtonAppearance(to: button, alerts: alerts)
    }

    internal func applyStatusButtonAppearance(to button: NSButton, alerts supplied: MenuAlerts? = nil) {
        let alerts = supplied ?? menuAlerts
        let visualState = currentButtonVisualState(alerts)
        let dark = button.effectiveAppearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
        if lastButtonIcon?.state != visualState || lastButtonIcon?.dark != dark || button.image == nil {
            button.image = visualState.menuBarImage(dark: dark)
            lastButtonIcon = (visualState, dark)
        }

        // Show a new warning even while the menu is open. Leave tooltip and
        // accessibility bookkeeping alone until AppKit finishes tracking it.
        if isMenuOpen {
            hasPendingButtonDetails = true
            return
        }

        // Explicitly guarantee no native hover tooltip is attached to the menu bar icon;
        // full status details are always available immediately upon clicking the menu item.
        if button.toolTip != nil {
            button.toolTip = nil
            button.removeAllToolTips()
        }

        let accessibilitySummary = buildAccessibilitySummary(alerts)
        if lastAccessibilityLabel != accessibilitySummary {
            button.setAccessibilityLabel(accessibilitySummary)
            lastAccessibilityLabel = accessibilitySummary
        }
    }

    private func updateMenuItems(_ alerts: MenuAlerts) {
        let report = viewModel.latestReport

        updateProtectionItems()
        let updates = viewModel.updates
        updateItem.isEnabled = updates.ready
        if let version = updates.reminder {
            updateItem.title = L10n.text("updates.available", version)
        } else {
            updateItem.title = L10n.text(updates.checking ? "updates.checking" : "updates.check")
        }
        unsavedItem.isHidden = !viewModel.settingsSaveFailed
        monitorItem.title = monitorTitle
        checkNowItem.title = viewModel.isChecking ? L10n.text("menu.busy") : L10n.text("check.record")
        checkNowItem.isEnabled = !viewModel.isChecking
        rebuildSafeLaunchSubmenu()

        // Apply current presentation rules to the last completed check.
        verdictItem.title = reportTitle(alerts)
        verdictItem.image = symbolImage("clock", color: .secondaryLabelColor)
        func show(_ line: MenuAlerts.Line?, in item: NSMenuItem) {
            item.isHidden = line == nil
            guard let line else { return }
            item.title = line.text
            item.image = symbolImage(line.symbol, color: line.color)
        }
        show(alerts.summaryLine, in: alertSummaryItem)
        show(alerts.additionalFlagLine, in: flagItem)

        let reading = viewModel.egress.reading
        ipItem.representedObject = reading?.ip
        if let ip = reading?.ip {
            ipItem.title = L10n.text("ui.menu.copy", ip)
            ipItem.isEnabled = true
            ipItem.image = symbolImage("network", color: nil)
        } else {
            ipItem.title = viewModel.egressLabel
            ipItem.isEnabled = false
            ipItem.image = symbolImage("network", color: .secondaryLabelColor)
        }

        // Do not lend another address the location or trust of a historical report.
        if let reading, let snapshot = report?.snapshot, !reading.isQuick, snapshot.ipv4 == reading.ip {
            var parts: [String] = []
            if !snapshot.formattedLocation.isEmpty {
                parts.append(snapshot.formattedLocation)
            }
            if let colo = snapshot.cloudflareColo {
                parts.append("CF:\(colo)")
            }
            if let trust = alerts.trustText(snapshot) {
                parts.append(trust)
            }
            if parts.isEmpty {
                detailItem.isHidden = true
            } else {
                detailItem.isHidden = false
                detailItem.title = parts.joined(separator: " · ")
            }
        } else {
            detailItem.isHidden = reading == nil
            if let reading {
                detailItem.title = [viewModel.egressLabel, UIFormatters.shortTime(reading.at), reading.colo]
                    .compactMap { $0 }.joined(separator: " · ")
            }
        }

        // Baseline allowlist status
        if viewModel.settings.hasBaselineIPs {
            let summary = viewModel.settings.baselineSummaryText
            let countrySuffix = viewModel.settings.hasAllowedCountries
                ? L10n.text("menu.regions", viewModel.settings.allowedCountryCodes.joined(separator: "/"))
                : ""
            switch viewModel.liveMatchesBaseline {
            case .some(true):
                baselineItem.title = L10n.text("menu.allowed", summary, countrySuffix)
                baselineItem.image = symbolImage("pin.fill", color: .secondaryLabelColor)
            case .some(false):
                baselineItem.title = L10n.text("menu.outside", summary, countrySuffix)
                baselineItem.image = symbolImage("exclamationmark.triangle.fill", color: .systemOrange)
            case .none:
                baselineItem.title = L10n.text("menu.allowedList", summary, countrySuffix)
                baselineItem.image = symbolImage("pin.fill", color: .secondaryLabelColor)
            }
        } else if viewModel.settings.hasAllowedCountries {
            baselineItem.title = L10n.text("overview.regions", viewModel.settings.allowedCountryCodes.joined(separator: "/"))
            baselineItem.image = symbolImage("globe", color: .systemBlue)
        } else {
            baselineItem.title = L10n.text("menu.noBaseline")
            baselineItem.image = symbolImage("pin", color: .secondaryLabelColor)
        }
    }

    private func updateProtectionItems() {
        let enabledTargets = viewModel.settings.enabledGuardTargets
        let protection = viewModel.guardPresentation
        guardItem.title = protectionTitle
        guardDetailItem.isHidden = true
        releaseTripItem.isHidden = !viewModel.showsGuardLock
        emergencyKillItem.isEnabled = viewModel.canExecuteManualEmergencyKill
        resumeGuardItem.isHidden = true
        guardControlsDivider.isHidden = protection == .off
        pauseGuardMenuItem.isHidden = protection == .off

        if let reasons = lockReasons {
            if let warning = protection.trippedMenuWarning { guardItem.title += " · " + warning }
            guardItem.image = symbolImage(viewModel.gateLocked ? "lock.shield.fill" : "exclamationmark.shield.fill", color: .systemRed)
            guardDetailItem.title = reasons
            guardDetailItem.isHidden = false
            return
        }
        switch protection {
        case .paused(let until):
            guardItem.image = symbolImage("pause.circle.fill", color: .systemOrange)
            pauseGuardMenuItem.isHidden = true
            resumeGuardItem.isHidden = false
            resumeGuardItem.title = L10n.text("menu.resumeEarly", UIFormatters.shortHourMinute(until))
        case .off:
            guardItem.image = symbolImage("shield.slash", color: .secondaryLabelColor)
        case .noRules, .noTargets, .onDemand:
            guardItem.image = symbolImage("exclamationmark.triangle.fill", color: .systemOrange)
        case .monitoring:
            guardItem.image = symbolImage("shield", color: nil)
            let names = enabledTargets.prefix(2).map(\.displayName).joined(separator: L10n.text("list.separator"))
            let suffix = enabledTargets.count > 2 ? L10n.text("menu.total", enabledTargets.count) : ""
            guardDetailItem.title = L10n.text("ui.menu.targets", names, suffix)
            guardDetailItem.isHidden = false
        }
    }

    internal var isEmergencyKillMenuItemEnabled: Bool {
        emergencyKillItem.isEnabled
    }


    private func symbolImage(_ name: String, color: NSColor?, pointSize: CGFloat = 13.5) -> NSImage? {
        guard let base = NSImage(systemSymbolName: name, accessibilityDescription: "shadowStable") else {
            return nil
        }
        var config = NSImage.SymbolConfiguration(pointSize: pointSize, weight: .medium)
        if let color {
            config = config.applying(NSImage.SymbolConfiguration(paletteColors: [color]))
            let configured = base.withSymbolConfiguration(config)
            configured?.isTemplate = false
            return configured
        } else {
            let configured = base.withSymbolConfiguration(config)
            configured?.isTemplate = true
            return configured
        }
    }

    private func rebuildSafeLaunchSubmenu() {
        safeLaunchSubmenu.removeAllItems()
        let launchables = viewModel.launchableGuardTargets
        guard !launchables.isEmpty else {
            safeLaunchMenuItem.isHidden = true
            return
        }
        safeLaunchMenuItem.isHidden = false
        let allowed = viewModel.canSafelyLaunchProtectedApps
        safeLaunchMenuItem.title = allowed ? L10n.text("ui.menu.launch") : viewModel.unavailableLaunchTitle
        safeLaunchMenuItem.image = symbolImage(
            allowed ? "play.circle" : "minus.circle",
            color: allowed ? .systemGreen : .secondaryLabelColor
        )

        if !allowed {
            let hint = NSMenuItem(
                title: viewModel.safeLaunchHint,
                action: nil,
                keyEquivalent: ""
            )
            hint.isEnabled = false
            safeLaunchSubmenu.addItem(hint)
            return
        }

        for target in launchables {
            let item = NSMenuItem(
                title: L10n.text("menu.openTarget", target.displayName),
                action: #selector(handleSafeLaunchTarget(_:)),
                keyEquivalent: ""
            )
            item.target = self
            item.representedObject = target.id.uuidString
            safeLaunchSubmenu.addItem(item)
        }
    }

    // MARK: - Actions

    @objc private func handleAbout() { onInformation?(.about) }
    @objc private func handleUpdate() {
        onInformation?(viewModel.updates.reminder == nil ? .updates : .available)
    }

    @objc private func handleCopyIP() {
        guard let ip = ipItem.representedObject as? String, ip == viewModel.currentIPv4 else { return }
        viewModel.copyToClipboard(ip, label: L10n.text("common.egress"))
    }

    @objc private func handleManualCheck() {
        viewModel.triggerActiveCheck(.manualClick)
    }

    @objc private func handlePauseGuard(_ sender: NSMenuItem) {
        viewModel.pauseGuard(minutes: sender.tag)
    }

    @objc private func handleResumeGuard() {
        viewModel.resumeGuardImmediately()
    }

    @objc private func handleReleaseTrip() {
        guard viewModel.showsGuardLock else { return }
        let trip = viewModel.passiveMonitor.revision.tripSequence
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = L10n.text("ui.menu.unlockTitle")
        alert.informativeText = L10n.text("ui.menu.unlockBody")
        let cancel = alert.addButton(withTitle: L10n.text("action.cancel"))
        let release = alert.addButton(withTitle: L10n.text("overview.unlock"))
        release.hasDestructiveAction = true
        release.keyEquivalent = ""
        alert.window.defaultButtonCell = cancel.cell as? NSButtonCell
        cancel.keyEquivalent = "\u{1b}"
        // A new trip while the alert is open needs its own confirmation.
        guard alert.runModal() == .alertSecondButtonReturn, viewModel.showsGuardLock,
              trip == viewModel.passiveMonitor.revision.tripSequence else { return }
        viewModel.releaseGuardTripManually()
    }

    @objc private func handleSafeLaunchTarget(_ sender: NSMenuItem) {
        guard let idString = sender.representedObject as? String,
              let uuid = UUID(uuidString: idString),
              let target = viewModel.settings.guardTargetApps.first(where: { $0.id == uuid }) else {
            return
        }
        viewModel.safelyLaunchGuardTarget(target)
    }

    @objc private func handleEmergencyKill() {
        confirmMenuQuit { message in
            Self.manualQuitAlert(message: message).runModal() == .alertSecondButtonReturn
        }
    }

    static func manualQuitAlert(message: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = L10n.text("force.confirm")
        alert.informativeText = message
        let cancel = alert.addButton(withTitle: L10n.text("action.cancel"))
        let quit = alert.addButton(withTitle: L10n.text("force.now"))
        quit.hasDestructiveAction = true
        quit.keyEquivalent = ""
        cancel.keyEquivalent = "\u{1b}"
        alert.window.defaultButtonCell = cancel.cell as? NSButtonCell
        return alert
    }

    func confirmMenuQuit(_ confirm: (String) -> Bool) {
        guard let request = viewModel.manualQuitRequest, confirm(request.warning) else { return }
        viewModel.executeManualEmergencyKill(request, fromMenuBar: true)
    }

    @objc private func handleOpenMainWindow() {
        onOpenMainWindow()
    }

    @objc private func handleQuit() {
        onQuitApp()
    }
}
