import AppKit
import SwiftUI

/// Native AppKit lifecycle controller for shadowStable.
///
/// Implements the hybrid Window + Menu Bar lifecycle:
/// - Launches showing the main window (940x680, min 780x540) and runs an active `appOpen` check.
/// - Installs a lightweight `NSStatusItem` in the menu bar.
/// - On window close: when `keepRunningInMenuBar` is enabled, tears down the `NSWindow` and
///   switches to `.accessory` activation policy for minimal background memory footprint;
///   otherwise terminates cleanly.
/// - On menu bar "Open main panel" or `.app` reopen (`applicationShouldHandleReopen`): switches back
///   to `.regular`, restores/raises the main window, and runs an active `appOpen` check.
@MainActor
public final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private static let defaultWindowSize = NSSize(width: 940, height: 680)
    private static let minimumWindowSize = NSSize(width: 780, height: 540)

    public let viewModel: AppViewModel
    private var statusBarController: StatusBarController?
    private var mainWindow: NSWindow?
    private var savedWindowFrame: NSRect?
    private var isTerminating: Bool = false

    public init(
        quickProbe: any QuickIPProbing,
        stabilityProbe: any StabilityProbing,
        historyStore: HistoryStore = HistoryStore(),
        launchAtLoginManager: LaunchAtLoginManager = LaunchAtLoginManager()
    ) {
        let notificationService = NotificationService()
        let passiveMonitor = PassiveMonitor(
            quickProbe: quickProbe,
            stabilityProbe: stabilityProbe,
            historyStore: historyStore
        )
        self.viewModel = AppViewModel(
            quickProbe: quickProbe,
            stabilityProbe: stabilityProbe,
            historyStore: historyStore,
            passiveMonitor: passiveMonitor,
            launchAtLoginManager: launchAtLoginManager,
            notificationService: notificationService
        )
        super.init()
    }

    // MARK: - NSApplicationDelegate

    public func applicationDidFinishLaunching(_ notification: Notification) {
        // Single-instance guard (only in `.app` bundle mode so CLI/tests are unaffected).
        if NotificationService.isRunningInAppBundle,
           let bundleID = Bundle.main.bundleIdentifier,
           let existing = NSRunningApplication
            .runningApplications(withBundleIdentifier: bundleID)
            .first(where: { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier && !$0.isTerminated }) {
            AppLogger.ui.info("Another instance (PID \(existing.processIdentifier)) is already running; activating existing instance and exiting duplicate")
            existing.activate()
            isTerminating = true
            NSApp.terminate(nil)
            return
        }

        installMainMenu()

        let statusController = StatusBarController(
            viewModel: viewModel,
            onOpenMainWindow: { [weak self] in
                self?.openMainWindow(triggerAppOpenCheck: true)
            },
            onQuitApp: { [weak self] in
                self?.requestTermination()
            }
        )
        statusController.onInformation = { [weak self] in self?.presentInformation($0) }
        statusBarController = statusController
        viewModel.onStatusBarNeedsUpdate = { [weak statusController] in
            statusController?.refresh()
        }
        viewModel.notificationService.onNotificationClick = { [weak self] in
            // Keep a presented editor or confirmation intact when a notification arrives.
            if self?.mainWindow?.attachedSheet == nil {
                self?.viewModel.selectedTab = .overview
            }
            self?.openMainWindow(triggerAppOpenCheck: false)
        }
        statusController.install()

        Task { [weak self] in
            guard let self else { return }
            await self.viewModel.bootstrap()
            guard !self.isTerminating else { return }

            // Respect quiet login-item launch when user opted into LaunchAgent + menu bar mode.
            if LaunchAtLoginManager.wasLaunchedAtLogin && self.viewModel.settings.keepRunningInMenuBar {
                NSApp.setActivationPolicy(.accessory)
                return
            }

            self.openMainWindow(triggerAppOpenCheck: true)
        }
    }

    public func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openMainWindow(triggerAppOpenCheck: true)
        return true
    }

    public func applicationDidBecomeActive(_ notification: Notification) {
        viewModel.refreshGuardTargetsStatus()
    }

    public func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        !viewModel.settings.keepRunningInMenuBar
    }

    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard !isTerminating else {
            return .terminateNow
        }
        isTerminating = true
        viewModel.beginShutdown()
        statusBarController?.remove()

        Task { [weak self] in
            await self?.viewModel.shutdown()
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    // MARK: - Window Management

    public func openMainWindow(triggerAppOpenCheck: Bool) {
        NSApp.setActivationPolicy(.regular)

        if let existing = mainWindow {
            existing.makeKeyAndOrderFront(nil)
        } else {
            viewModel.selectedTab = .overview
            let window = buildMainWindow()
            mainWindow = window
            window.makeKeyAndOrderFront(nil)
        }

        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.async { [weak self] in
            NSApp.activate(ignoringOtherApps: true)
            self?.mainWindow?.makeKeyAndOrderFront(nil)
        }

        if triggerAppOpenCheck {
            viewModel.triggerActiveCheck(.appOpen)
        }
    }

    private func buildMainWindow() -> NSWindow {
        let contentRect = savedWindowFrame ?? NSRect(origin: .zero, size: Self.defaultWindowSize)
        let window = NSWindow(
            contentRect: contentRect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "shadowStable"
        // The design minimum applies to the content below the title bar.
        window.contentMinSize = Self.minimumWindowSize
        window.isReleasedWhenClosed = false
        window.tabbingMode = .disallowed
        window.delegate = self

        let hostingController = NSHostingController(rootView: MainContentView(viewModel: viewModel))
        // Prevent NSHostingController intrinsicContentSize from shrinking the window below defaultWindowSize.
        hostingController.sizingOptions = []
        window.contentViewController = hostingController

        if let saved = savedWindowFrame {
            let minimumFrame = window.frameRect(forContentRect: NSRect(origin: .zero, size: Self.minimumWindowSize))
            let clampedWidth = max(saved.width, minimumFrame.width)
            let clampedHeight = max(saved.height, minimumFrame.height)
            window.setFrame(
                NSRect(x: saved.origin.x, y: saved.origin.y, width: clampedWidth, height: clampedHeight),
                display: false
            )
        } else {
            window.setContentSize(Self.defaultWindowSize)
            window.center()
        }
        return window
    }

    // MARK: - NSWindowDelegate

    public func windowShouldClose(_ sender: NSWindow) -> Bool {
        if sender === mainWindow {
            savedWindowFrame = sender.frame
        }
        return true
    }

    public func windowWillClose(_ notification: Notification) {
        guard let closedWindow = notification.object as? NSWindow,
              closedWindow === mainWindow else {
            return
        }

        savedWindowFrame = closedWindow.frame
        // Clear any pending AppKit/SwiftUI hover tooltips before tearing down the window
        // and transitioning to `.accessory` policy so no orphaned NSToolTipWindow lingers.
        closedWindow.contentView?.removeAllToolTips()
        closedWindow.delegate = nil
        viewModel.informationSheet = nil
        closedWindow.contentViewController = nil
        mainWindow = nil

        if !isTerminating && viewModel.settings.keepRunningInMenuBar {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    // MARK: - Main Application Menu (Standard macOS Shortcuts)

    private func installMainMenu() {
        let mainMenu = NSMenu()

        // App Menu
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu(title: "shadowStable")
        let about = appMenu.addItem(withTitle: L10n.text("about.title"), action: #selector(handleAbout), keyEquivalent: "")
        about.target = self
        about.image = ApplicationMark.menuIcon()
        appMenu.addItem(withTitle: L10n.text("updates.check"), action: #selector(handleUpdateCheck), keyEquivalent: "").target = self
        appMenu.addItem(.separator())
        appMenu.addItem(
            withTitle: L10n.text("check.record"),
            action: #selector(handleMenuManualCheck),
            keyEquivalent: "r"
        ).target = self
        appMenu.addItem(.separator())
        appMenu.addItem(
            withTitle: L10n.text("appMenu.hide"),
            action: #selector(NSApplication.hide(_:)),
            keyEquivalent: "h"
        )
        let hideOthersItem = appMenu.addItem(
            withTitle: L10n.text("appMenu.hideOthers"),
            action: #selector(NSApplication.hideOtherApplications(_:)),
            keyEquivalent: "h"
        )
        hideOthersItem.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(
            withTitle: L10n.text("appMenu.showAll"),
            action: #selector(NSApplication.unhideAllApplications(_:)),
            keyEquivalent: ""
        )
        appMenu.addItem(.separator())
        appMenu.addItem(
            withTitle: L10n.text("appMenu.quit"),
            action: #selector(handleMenuQuit),
            keyEquivalent: "q"
        ).target = self
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        // Edit Menu (enables Cmd+C/V/X/A/Z in text fields)
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: L10n.text("appMenu.edit"))
        editMenu.addItem(withTitle: L10n.text("appMenu.undo"), action: Selector(("undo:")), keyEquivalent: "z")
        let redoItem = editMenu.addItem(withTitle: L10n.text("appMenu.redo"), action: Selector(("redo:")), keyEquivalent: "z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: L10n.text("appMenu.cut"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: L10n.text("appMenu.copy"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: L10n.text("appMenu.paste"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: L10n.text("appMenu.selectAll"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        // View Menu (Tab switching shortcuts Cmd+1/2/3)
        let viewMenuItem = NSMenuItem()
        let viewMenu = NSMenu(title: L10n.text("appMenu.view"))
        viewMenu.addItem(withTitle: AppTab.overview.title, action: #selector(handleSelectOverviewTab), keyEquivalent: "1").target = self
        viewMenu.addItem(withTitle: AppTab.history.title, action: #selector(handleSelectHistoryTab), keyEquivalent: "2").target = self
        viewMenu.addItem(withTitle: AppTab.targets.title, action: #selector(handleSelectTargetsTab), keyEquivalent: "").target = self
        viewMenu.addItem(withTitle: AppTab.rules.title, action: #selector(handleSelectRulesTab), keyEquivalent: "").target = self
        viewMenu.addItem(withTitle: AppTab.settings.title, action: #selector(handleSelectSettingsTab), keyEquivalent: "3").target = self
        viewMenuItem.submenu = viewMenu
        mainMenu.addItem(viewMenuItem)

        // Window Menu
        let windowMenuItem = NSMenuItem()
        let windowMenu = NSMenu(title: L10n.text("appMenu.window"))
        windowMenu.addItem(withTitle: L10n.text("appMenu.minimize"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: L10n.text("appMenu.close"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        windowMenu.addItem(.separator())
        windowMenu.addItem(withTitle: L10n.text("appMenu.front"), action: #selector(NSApplication.arrangeInFront(_:)), keyEquivalent: "")
        windowMenuItem.submenu = windowMenu
        mainMenu.addItem(windowMenuItem)

        NSApp.mainMenu = mainMenu
        NSApp.windowsMenu = windowMenu
    }

    // MARK: - Menu Actions

    @objc private func handleAbout() { presentInformation(.about) }
    @objc private func handleUpdateCheck() { presentInformation(.updates) }

    private func presentInformation(_ sheet: InformationSheet) {
        openMainWindow(triggerAppOpenCheck: false)
        guard mainWindow?.attachedSheet == nil, viewModel.informationSheet == nil else { return }
        viewModel.presentInformation(sheet)
    }

    @objc private func handleMenuManualCheck() {
        viewModel.triggerActiveCheck(.manualClick)
    }

    @objc private func handleMenuQuit() {
        requestTermination()
    }

    @objc private func handleSelectOverviewTab() {
        viewModel.selectedTab = .overview
    }

    @objc private func handleSelectHistoryTab() {
        viewModel.selectedTab = .history
    }

    @objc private func handleSelectTargetsTab() {
        viewModel.selectedTab = .targets
    }

    @objc private func handleSelectRulesTab() {
        viewModel.selectedTab = .rules
    }

    @objc private func handleSelectSettingsTab() {
        viewModel.selectedTab = .settings
    }

    private func requestTermination() {
        NSApp.terminate(nil)
    }
}
