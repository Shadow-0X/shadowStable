import Foundation

/// Errors thrown by `LaunchAtLoginManager`.
public enum LaunchAtLoginError: Error, LocalizedError, Sendable {
    case executableNotFound
    case conflictingItem
    case plistSerializationFailed(String)
    case fileOperationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .executableNotFound:
            return L10n.text("login.path")
        case .conflictingItem:
            return L10n.text("login.conflict")
        case .plistSerializationFailed(let message):
            return L10n.text("login.create", message)
        case .fileOperationFailed(let message):
            return L10n.text("login.write", message)
        }
    }
}

/// Strictly opt-in per-user LaunchAgent manager for shadowStable.
///
/// Manages ONLY `~/Library/LaunchAgents/com.shadowstable.app.plist`
/// and ONLY writes or removes this plist when the user explicitly toggles
/// “Open at login” in Settings. Never runs automatically on build or install.
public struct LaunchAtLoginManager: Sendable {
    public enum Status: Sendable, Equatable {
        case missing, matching, conflict
    }

    public static let agentLabel = "com.shadowstable.app"
    public static let plistFileName = "com.shadowstable.app.plist"
    public static let loginLaunchEnvironmentKey = "SHADOWSTABLE_LOGIN_LAUNCH"

    public let launchAgentsDirectory: URL
    private let executablePathProvider: @Sendable () -> String?

    public static var defaultLaunchAgentsDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
    }

    public static func defaultExecutablePath() -> String? {
        guard let raw = Bundle.main.executablePath ?? CommandLine.arguments.first,
              !raw.isEmpty else { return nil }
        let path = URL(fileURLWithPath: raw).standardizedFileURL.path
        return FileManager.default.isExecutableFile(atPath: path) ? path : nil
    }

    public init(
        launchAgentsDirectory: URL = LaunchAtLoginManager.defaultLaunchAgentsDirectory,
        executablePathProvider: @escaping @Sendable () -> String? = LaunchAtLoginManager.defaultExecutablePath
    ) {
        self.launchAgentsDirectory = launchAgentsDirectory
        self.executablePathProvider = executablePathProvider
    }

    /// Full path to this app's LaunchAgent plist file.
    public var plistURL: URL {
        launchAgentsDirectory.appendingPathComponent(Self.plistFileName, isDirectory: false)
    }

    /// Inspect only our configuration. This does not query or change launchd state.
    public var status: Status {
        do {
            let attributes = try FileManager.default.attributesOfItem(atPath: plistURL.path)
            guard attributes[.type] as? FileAttributeType == .typeRegular else { return .conflict }
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
            return .missing
        } catch {
            return .conflict
        }
        return Self.status(for: readInstalledPlist(), executablePath: executablePathProvider())
    }

    static func status(for plist: [String: Any]?, executablePath: String?) -> Status {
        guard let plist, plist["Label"] as? String == agentLabel,
              let executablePath, executablePath.hasPrefix("/"),
              let arguments = plist["ProgramArguments"] as? [String],
              arguments.first == executablePath else { return .conflict }
        // launchd uses Program in preference to ProgramArguments[0] if both are present.
        if let program = plist["Program"], program as? String != executablePath { return .conflict }
        return .matching
    }

    public var isEnabled: Bool { status == .matching }

    /// Returns `true` if the current process was launched via the LaunchAgent at login.
    public static var wasLaunchedAtLogin: Bool {
        ProcessInfo.processInfo.environment[loginLaunchEnvironmentKey] == "1"
    }

    /// Explicitly enables or disables Launch at Login by writing or removing ONLY our own plist.
    public func setEnabled(_ enabled: Bool, executablePath: String? = nil) throws {
        if enabled {
            try enable(executablePath: executablePath)
        } else {
            try disable()
        }
    }

    /// Installs `~/Library/LaunchAgents/com.shadowstable.app.plist`.
    /// Does not invoke `launchctl load` so enabling from inside the running app
    /// will not spawn a duplicate instance; launchd picks it up on next login.
    public func enable(executablePath: String? = nil) throws {
        guard let resolvedPath = executablePath ?? executablePathProvider(), resolvedPath.hasPrefix("/") else {
            throw LaunchAtLoginError.executableNotFound
        }
        switch status {
        case .missing: break
        case .matching: return
        case .conflict: throw LaunchAtLoginError.conflictingItem
        }

        let plistDict: [String: Any] = [
            "Label": Self.agentLabel,
            "ProgramArguments": [resolvedPath],
            "EnvironmentVariables": [
                Self.loginLaunchEnvironmentKey: "1"
            ],
            "RunAtLoad": true,
            "KeepAlive": false,
            "ProcessType": "Interactive",
            "LimitLoadToSessionType": "Aqua"
        ]

        let data: Data
        do {
            data = try PropertyListSerialization.data(
                fromPropertyList: plistDict,
                format: .xml,
                options: 0
            )
        } catch {
            throw LaunchAtLoginError.plistSerializationFailed(String((error as NSError).code))
        }

        do {
            try FileManager.default.createDirectory(
                at: launchAgentsDirectory,
                withIntermediateDirectories: true,
                attributes: nil
            )
            // A new item could have appeared since the read-only check above.
            try data.write(to: plistURL, options: .withoutOverwriting)
        } catch {
            throw LaunchAtLoginError.fileOperationFailed(String((error as NSError).code))
        }
    }

    /// Removes `~/Library/LaunchAgents/com.shadowstable.app.plist` if present.
    public func disable() throws {
        switch status {
        case .missing: return
        case .matching: break
        case .conflict: throw LaunchAtLoginError.conflictingItem
        }
        do {
            try FileManager.default.removeItem(at: plistURL)
        } catch {
            throw LaunchAtLoginError.fileOperationFailed(String((error as NSError).code))
        }
    }

    /// Reads back the currently installed plist dictionary for diagnostics or tests.
    public func readInstalledPlist() -> [String: Any]? {
        guard let data = try? Data(contentsOf: plistURL),
              let object = try? PropertyListSerialization.propertyList(
                from: data,
                options: [],
                format: nil
              ),
              let dict = object as? [String: Any] else {
            return nil
        }
        return dict
    }
}
