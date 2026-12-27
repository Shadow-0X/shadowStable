import Foundation
import UserNotifications

/// Bundle-safe local macOS notification helper.
///
/// Strictly guards every access to `UNUserNotificationCenter.current()` behind an `.app`
/// bundle check so CLI / `swift run` / `swift test` invocations never abort or crash.
@MainActor
public final class NotificationService: NSObject, UNUserNotificationCenterDelegate {
    public var onNotificationClick: (@MainActor () -> Void)?
    private var didConfigureDelegate = false
    private var didRequestAuthorization = false

    public static var isRunningInAppBundle: Bool {
        let isAppExtension = Bundle.main.bundleURL.pathExtension.lowercased() == "app"
        let hasBundleID = !(Bundle.main.bundleIdentifier?.isEmpty ?? true)
        return isAppExtension && hasBundleID
    }

    public override init() {
        super.init()
    }

    public func configureIfPossible() {
        guard Self.isRunningInAppBundle, !didConfigureDelegate else { return }
        didConfigureDelegate = true
        UNUserNotificationCenter.current().delegate = self
    }

    public func requestAuthorizationIfNeeded() {
        guard Self.isRunningInAppBundle, !didRequestAuthorization else { return }
        configureIfPossible()
        didRequestAuthorization = true
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in
            // Intentionally silent if denied; never show blocking dialogs.
        }
    }

    public func postIPChangeNotification(event: PassiveCheckEvent) {
        guard Self.isRunningInAppBundle else { return }
        configureIfPossible()

        let oldIP = event.previousIP ?? L10n.text("common.none")
        let newIP = event.newIP ?? event.report.snapshot.displayIP
        let location = event.report.snapshot.formattedLocation
        let colo = event.report.snapshot.cloudflareColo.map { "CF: \($0)" }
        let geoSummary = [location.isEmpty ? nil : location, colo]
            .compactMap { $0 }
            .joined(separator: " · ")

        let content = UNMutableNotificationContent()
        if event.report.matchesBaseline == false {
            content.title = L10n.text("notice.mismatch")
        } else {
            content.title = L10n.text("notice.changed")
        }
        content.subtitle = "\(oldIP) → \(newIP)"
        if geoSummary.isEmpty {
            content.body = "\(event.trigger.displayName) · \(event.report.overallVerdict.displayName)"
        } else {
            content.body = "\(event.report.overallVerdict.displayName) · \(geoSummary)"
        }
        content.sound = .default

        let request = UNNotificationRequest(
            identifier: "ip-change-\(event.entry.id.uuidString)",
            content: content,
            trigger: nil
        )

        UNUserNotificationCenter.current().add(request) { _ in
            // Delivery errors are non-fatal; never disrupt background monitoring.
        }
    }

    public func postGuardKillNotification(record: GuardActionRecord) {
        guard Self.isRunningInAppBundle else { return }
        configureIfPossible()

        let content = UNMutableNotificationContent()
        content.body = L10n.serviceText(record.reason)
        if !record.failedApps.isEmpty && record.terminatedApps.isEmpty {
            content.title = L10n.text("notice.failed")
            content.subtitle = L10n.text("notice.notClosed", record.failedSummary)
        } else if !record.failedApps.isEmpty {
            content.title = L10n.text("notice.partial")
            content.subtitle = L10n.text("notice.notClosed", record.failedSummary)
            content.body = L10n.text("notice.closed", record.terminatedSummary) + "\n" + L10n.serviceText(record.reason)
        } else if record.terminatedApps.isEmpty {
            content.title = L10n.text("notice.triggered")
            content.subtitle = L10n.text("notice.idle")
        } else {
            content.title = L10n.text("notice.terminated")
            content.subtitle = L10n.text("notice.closed", record.terminatedSummary)
        }
        content.sound = .default

        let request = UNNotificationRequest(
            identifier: "guard-kill-\(record.id.uuidString)",
            content: content,
            trigger: nil
        )

        UNUserNotificationCenter.current().add(request) { _ in
            // Delivery errors are non-fatal.
        }
    }

    public func postManualKillNotification(record: GuardActionRecord) {
        guard Self.isRunningInAppBundle else { return }
        configureIfPossible()

        let content = UNMutableNotificationContent()
        if !record.failedApps.isEmpty && record.terminatedApps.isEmpty {
            content.title = L10n.text("notice.manualFailed")
            content.subtitle = L10n.text("notice.notClosed", record.failedSummary)
            content.body = L10n.text("notice.permissions")
        } else if !record.failedApps.isEmpty {
            content.title = L10n.text("notice.partial")
            content.subtitle = L10n.text("notice.closed", record.terminatedSummary)
            content.body = L10n.text("notice.unresponsive", record.failedSummary)
        } else if record.terminatedApps.isEmpty {
            content.title = L10n.text("notice.manual")
            content.subtitle = L10n.text("notice.none")
            content.body = L10n.text("notice.checked", record.checkedTargetsCount)
        } else {
            content.title = L10n.text("notice.done")
            content.subtitle = record.terminatedSummary
            content.body = L10n.serviceText(record.reason)
        }

        let request = UNNotificationRequest(
            identifier: "manual-kill-\(record.id.uuidString)",
            content: content,
            trigger: nil
        )

        UNUserNotificationCenter.current().add(request) { _ in
            // Delivery errors are non-fatal.
        }
    }

    public func postLaunchGateBlockedNotification(targetName: String, reason: String) {
        guard Self.isRunningInAppBundle else { return }
        configureIfPossible()

        let content = UNMutableNotificationContent()
        content.title = L10n.text("notice.gate")
        content.subtitle = L10n.text("notice.responded", targetName)
        content.body = reason
        content.sound = .default

        let request = UNNotificationRequest(
            identifier: "launch-gate-\(UUID().uuidString)",
            content: content,
            trigger: nil
        )

        UNUserNotificationCenter.current().add(request) { _ in }
    }

    public func postLaunchGateRecoveredNotification(targetName: String, recoveredIP: String) {
        guard Self.isRunningInAppBundle else { return }
        configureIfPossible()

        let content = UNMutableNotificationContent()
        content.title = L10n.text("notice.recovered")
        content.subtitle = L10n.text("notice.current", targetName, recoveredIP)
        content.body = L10n.text("notice.released")

        let request = UNNotificationRequest(
            identifier: "launch-gate-recovered-\(UUID().uuidString)",
            content: content,
            trigger: nil
        )

        UNUserNotificationCenter.current().add(request) { _ in }
    }

    public func postGuardAutoResumedNotification() {
        guard Self.isRunningInAppBundle else { return }
        configureIfPossible()

        let content = UNMutableNotificationContent()
        content.title = L10n.text("notice.resumed")
        content.body = L10n.text("notice.expired")

        let request = UNNotificationRequest(
            identifier: "guard-resumed-\(UUID().uuidString)",
            content: content,
            trigger: nil
        )

        UNUserNotificationCenter.current().add(request) { _ in }
    }

    // MARK: - UNUserNotificationCenterDelegate

    public nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    public nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        await MainActor.run {
            self.onNotificationClick?()
        }
    }
}
