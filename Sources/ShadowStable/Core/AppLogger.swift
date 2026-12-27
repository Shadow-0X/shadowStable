import Foundation
import os

/// Lightweight native Apple Unified Logging (`OSLog`) wrapper for shadowStable.
///
/// Zero third-party dependencies and negligible idle overhead; inspectable via Console.app
/// or `log show --predicate 'subsystem == "com.shadowstable.app"' --last 1h`.
public enum AppLogger {
    public static let subsystem = "com.shadowstable.app"

    public static let probe = Logger(subsystem: subsystem, category: "probe")
    public static let monitor = Logger(subsystem: subsystem, category: "monitor")
    public static let `guard` = Logger(subsystem: subsystem, category: "guard")
    public static let store = Logger(subsystem: subsystem, category: "store")
    public static let ui = Logger(subsystem: subsystem, category: "ui")
}
