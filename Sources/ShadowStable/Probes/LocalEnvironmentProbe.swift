import Darwin
import Foundation
import SystemConfiguration

// MARK: - Subprocess Output & Read-Only Runner

public struct SubprocessOutput: Sendable, Equatable {
    public let stdout: String
    public let stderr: String
    public let exitCode: Int32
    public let timedOut: Bool
    public let durationMs: Int

    var successfulOutput: String? {
        exitCode == 0 && !timedOut ? stdout : nil
    }
}

/// Strictly read-only subprocess runner for `/usr/bin/dig` and `/bin/ps`.
/// Uses absolute executable paths (never depends on GUI `PATH`), enforces hard timeouts
/// with SIGTERM -> SIGKILL escalation, and supports cooperative Swift Task cancellation.
public enum ReadOnlySubprocess {
    public static func run(
        executablePath: String,
        arguments: [String],
        timeout: TimeInterval = 4.0
    ) async -> SubprocessOutput {
        guard !Task.isCancelled else {
            return SubprocessOutput(stdout: "", stderr: "cancelled", exitCode: -1, timedOut: false, durationMs: 0)
        }
        let processHolder = ProcessHolder()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .utility).async {
                    let output = runSynchronously(
                        executablePath: executablePath,
                        arguments: arguments,
                        timeout: timeout,
                        holder: processHolder
                    )
                    continuation.resume(returning: output)
                }
            }
        } onCancel: {
            processHolder.cancelAndTerminate()
        }
    }

    private static func runSynchronously(
        executablePath: String,
        arguments: [String],
        timeout: TimeInterval,
        holder: ProcessHolder
    ) -> SubprocessOutput {
        let start = CFAbsoluteTimeGetCurrent()
        guard !holder.isCancelled else {
            return SubprocessOutput(stdout: "", stderr: "cancelled", exitCode: -1, timedOut: false, durationMs: 0)
        }
        guard FileManager.default.isExecutableFile(atPath: executablePath) else {
            return SubprocessOutput(stdout: "", stderr: "executable not found", exitCode: -1, timedOut: false, durationMs: 0)
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        let stdoutBox = DataBox()
        let stderrBox = DataBox()
        let ioGroup = DispatchGroup()

        do {
            try process.run()
        } catch {
            return SubprocessOutput(
                stdout: "",
                stderr: error.localizedDescription,
                exitCode: -1,
                timedOut: false,
                durationMs: max(0, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
            )
        }
        holder.setProcess(process)
        defer { holder.clearProcess() }

        // Drain stdout and stderr concurrently to avoid pipe deadlocks.
        ioGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
            stdoutBox.set(data)
            ioGroup.leave()
        }

        ioGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            let data = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            stderrBox.set(data)
            ioGroup.leave()
        }

        let exitSem = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in
            exitSem.signal()
        }

        let waitResult = exitSem.wait(timeout: .now() + timeout)
        let timedOut = (waitResult == .timedOut) && !holder.isCancelled
        if timedOut || holder.isCancelled {
            process.terminate()
            if exitSem.wait(timeout: .now() + 0.3) == .timedOut {
                let pid = process.processIdentifier
                if pid > 1 {
                    _ = Darwin.kill(pid, SIGKILL)
                    _ = exitSem.wait(timeout: .now() + 0.2)
                }
            }
        }

        _ = ioGroup.wait(timeout: .now() + 0.6)
        try? stdoutPipe.fileHandleForReading.close()
        try? stderrPipe.fileHandleForReading.close()

        let stdoutStr = String(data: stdoutBox.get(), encoding: .utf8) ?? ""
        let stderrStr = String(data: stderrBox.get(), encoding: .utf8) ?? ""
        let durationMs = max(0, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
        let exitCode: Int32 = (timedOut || holder.isCancelled) ? -1 : process.terminationStatus

        return SubprocessOutput(
            stdout: stdoutStr,
            stderr: stderrStr,
            exitCode: exitCode,
            timedOut: timedOut,
            durationMs: durationMs
        )
    }

    private final class ProcessHolder: @unchecked Sendable {
        private let lock = NSLock()
        private var process: Process?
        private var cancelled: Bool = false

        var isCancelled: Bool {
            lock.lock()
            defer { lock.unlock() }
            return cancelled
        }

        func setProcess(_ proc: Process) {
            var shouldTerminate = false
            lock.lock()
            process = proc
            shouldTerminate = cancelled
            lock.unlock()
            if shouldTerminate {
                proc.terminate()
            }
        }

        func clearProcess() {
            lock.lock()
            process = nil
            lock.unlock()
        }

        func cancelAndTerminate() {
            lock.lock()
            cancelled = true
            let proc = process
            lock.unlock()
            if let proc, proc.isRunning {
                proc.terminate()
                let pid = proc.processIdentifier
                if pid > 1 {
                    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.25) {
                        if proc.isRunning {
                            _ = Darwin.kill(pid, SIGKILL)
                        }
                    }
                }
            }
        }
    }

    private final class DataBox: @unchecked Sendable {
        private let lock = NSLock()
        private var data = Data()

        func set(_ value: Data) {
            lock.lock()
            data = value
            lock.unlock()
        }

        func get() -> Data {
            lock.lock()
            let copy = data
            lock.unlock()
            return copy
        }
    }
}

// MARK: - Local Read-Only macOS Environment Snapshot

public struct SystemProxySnapshot: Sendable, Equatable {
    public let httpEnabled: Bool
    public let httpProxy: String?
    public let httpsEnabled: Bool
    public let httpsProxy: String?
    public let socksEnabled: Bool
    public let socksProxy: String?
    public let pacEnabled: Bool
    public let pacURL: String?
    public let envProxies: [String]

    private static let keys = ["http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]
    private(set) var systemSettingsAvailable = true

    // Keep legacy accessors empty. No proxy value or PAC URL crosses the collection boundary.
    init(httpEnabled: Bool, httpProxy: String?, httpsEnabled: Bool, httpsProxy: String?,
         socksEnabled: Bool, socksProxy: String?, pacEnabled: Bool, pacURL: String?, envProxies: [String]) {
        self.httpEnabled = httpEnabled
        self.httpsEnabled = httpsEnabled
        self.socksEnabled = socksEnabled
        self.pacEnabled = pacEnabled
        self.httpProxy = nil
        self.httpsProxy = nil
        self.socksProxy = nil
        self.pacURL = nil
        self.envProxies = Self.keys.filter(envProxies.contains)
    }

    static func collect(settings: [String: Any]?, environment: [String: String]) -> Self {
        func enabled(_ key: String) -> Bool {
            (settings?[key] as? NSNumber)?.boolValue == true
        }
        var snapshot = Self(
            httpEnabled: enabled("HTTPEnable"), httpProxy: nil,
            httpsEnabled: enabled("HTTPSEnable"), httpsProxy: nil,
            socksEnabled: enabled("SOCKSEnable"), socksProxy: nil,
            pacEnabled: enabled("ProxyAutoConfigEnable"), pacURL: nil,
            envProxies: keys.filter { environment[$0]?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false }
        )
        snapshot.systemSettingsAvailable = settings != nil
        return snapshot
    }

    public var hasAnyEnabled: Bool {
        httpEnabled || httpsEnabled || socksEnabled || pacEnabled || !envProxies.isEmpty
    }

    public var activeDescriptions: [String] {
        var items: [String] = []
        if httpEnabled { items.append("HTTP") }
        if httpsEnabled { items.append("HTTPS") }
        if socksEnabled { items.append("SOCKS") }
        if pacEnabled { items.append("PAC") }
        items.append(contentsOf: envProxies)
        return items
    }
}

public struct LocalEnvironmentSnapshot: Sendable, Equatable {
    public let systemProxy: SystemProxySnapshot
    public let primaryInterface: String?
    public let primaryService: String?
    public let defaultRouter: String?
    public let dnsServers: [String]
    public let dnsDomainName: String?
    public let ipv6ConfigMethod: String?
    public let hasGlobalIPv6State: Bool
    public let publicIPv6Addresses: [String]
    public let proxyConflicts: ProxyConflictReport
    public let localTimeZoneIdentifier: String
    public let localTimeZoneOffsetSeconds: Int
    public let preferredLanguages: [String]
    var interfacesAvailable = true
    var processScanComplete = true
}

/// Strictly read-only collector using `SCDynamicStore`, POSIX `getifaddrs`, `/bin/ps`,
/// `TimeZone.current`, and `Locale.preferredLanguages`. Never modifies any system state.
public enum LocalEnvironmentProbe {
    public static func collect() async -> LocalEnvironmentSnapshot {
        async let psTask = ReadOnlySubprocess.run(
            executablePath: "/bin/ps",
            arguments: ["-eo", "pid=,comm="],
            timeout: 3.0
        )

        let scSnapshot = readDynamicStore()
        let ifSnapshot = inspectInterfaces()
        let psOutput = await psTask
        let conflicts = ProcessConflictDetector.detect(
            psOutput: psOutput.stdout,
            activeTUNs: ifSnapshot.activeTUNs
        )

        let tz = TimeZone.current
        let langs = Array(Locale.preferredLanguages.prefix(2))

        return LocalEnvironmentSnapshot(
            systemProxy: scSnapshot.proxy,
            primaryInterface: scSnapshot.primaryInterface,
            primaryService: scSnapshot.primaryService,
            defaultRouter: scSnapshot.defaultRouter,
            dnsServers: scSnapshot.dnsServers,
            dnsDomainName: scSnapshot.dnsDomainName,
            ipv6ConfigMethod: scSnapshot.ipv6ConfigMethod,
            hasGlobalIPv6State: scSnapshot.hasGlobalIPv6State,
            publicIPv6Addresses: ifSnapshot.publicIPv6Addresses,
            proxyConflicts: conflicts,
            localTimeZoneIdentifier: tz.identifier,
            localTimeZoneOffsetSeconds: tz.secondsFromGMT(),
            preferredLanguages: langs,
            interfacesAvailable: ifSnapshot.available,
            processScanComplete: ifSnapshot.available && psOutput.successfulOutput?.isEmpty == false
        )
    }

    // MARK: - SCDynamicStore (100% Read-Only)

    private struct DynamicStoreData {
        let proxy: SystemProxySnapshot
        let primaryInterface: String?
        let primaryService: String?
        let defaultRouter: String?
        let dnsServers: [String]
        let dnsDomainName: String?
        let ipv6ConfigMethod: String?
        let hasGlobalIPv6State: Bool
    }

    private static func readDynamicStore() -> DynamicStoreData {
        let store = SCDynamicStoreCreate(nil, "shadowStable.ReadOnly" as CFString, nil, nil)

        func copyDict(_ key: String) -> [String: Any]? {
            guard let store else { return nil }
            return SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]
        }

        // 1. Proxies
        let proxy = SystemProxySnapshot.collect(
            settings: copyDict("State:/Network/Global/Proxies"),
            environment: ProcessInfo.processInfo.environment
        )

        // 2. Primary IPv4 Interface / Service / Router
        let ipv4Dict = copyDict("State:/Network/Global/IPv4") ?? [:]
        let primaryInterface = cleanString(ipv4Dict["PrimaryInterface"])
        let primaryService = cleanString(ipv4Dict["PrimaryService"])
        let defaultRouter = cleanString(ipv4Dict["Router"])

        // 3. DNS Servers (service-specific first, fallback global)
        let dnsDict: [String: Any]
        if let primaryService, let serviceDNS = copyDict("State:/Network/Service/\(primaryService)/DNS") {
            dnsDict = serviceDNS
        } else {
            dnsDict = copyDict("State:/Network/Global/DNS") ?? [:]
        }
        let dnsServers = (dnsDict["ServerAddresses"] as? [String])?
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty } ?? []
        let dnsDomainName = cleanString(dnsDict["DomainName"])

        // 4. IPv6 ConfigMethod & Global IPv6 State
        var ipv6ConfigMethod: String?
        if let primaryService, let setupIPv6 = copyDict("Setup:/Network/Service/\(primaryService)/IPv6") {
            ipv6ConfigMethod = cleanString(setupIPv6["ConfigMethod"])
        }
        let globalIPv6Dict = copyDict("State:/Network/Global/IPv6")
        let hasGlobalIPv6State = (globalIPv6Dict != nil && !(globalIPv6Dict?.isEmpty ?? true))

        return DynamicStoreData(
            proxy: proxy,
            primaryInterface: primaryInterface,
            primaryService: primaryService,
            defaultRouter: defaultRouter,
            dnsServers: dnsServers,
            dnsDomainName: dnsDomainName,
            ipv6ConfigMethod: ipv6ConfigMethod,
            hasGlobalIPv6State: hasGlobalIPv6State
        )
    }

    // MARK: - POSIX getifaddrs (Public IPv6 & Active IPv4 utun)

    private struct InterfaceInspection {
        let publicIPv6Addresses: [String]
        let activeTUNs: [ActiveTUNInterface]
        var available = true
    }

    private static func inspectInterfaces() -> InterfaceInspection {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
            return InterfaceInspection(publicIPv6Addresses: [], activeTUNs: [], available: false)
        }
        defer { freeifaddrs(first) }

        var publicIPv6: [String] = []
        var seenIPv6 = Set<String>()
        var activeTUNs: [ActiveTUNInterface] = []
        var seenTUNs = Set<String>()

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }

            guard let namePtr = current.pointee.ifa_name,
                  let addrPtr = current.pointee.ifa_addr else {
                continue
            }

            let name = String(cString: namePtr)
            let flags = Int32(current.pointee.ifa_flags)
            let isUpAndRunning = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
            let family = Int32(addrPtr.pointee.sa_family)

            if family == AF_INET6, name != "lo0", isUpAndRunning {
                var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let rc = getnameinfo(
                    addrPtr,
                    socklen_t(addrPtr.pointee.sa_len),
                    &hostBuffer,
                    socklen_t(hostBuffer.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                )
                if rc == 0 {
                    let rawIP = CStringDecoding.decodeNullTerminated(hostBuffer)
                    let stripped = rawIP.split(separator: "%", maxSplits: 1).first.map(String.init) ?? rawIP
                    if IPAddressValidator.isPublicUnicastIPv6(stripped), seenIPv6.insert(stripped).inserted {
                        publicIPv6.append("\(name): \(stripped)")
                    }
                }
            } else if family == AF_INET, name.hasPrefix("utun"), isUpAndRunning {
                // Only flag `utun*` when UP+RUNNING and bound to an IPv4 address.
                // System link-local-only `utun0..utun7` (fe80::) are strictly ignored!
                var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let rc = getnameinfo(
                    addrPtr,
                    socklen_t(addrPtr.pointee.sa_len),
                    &hostBuffer,
                    socklen_t(hostBuffer.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                )
                if rc == 0 {
                    let ipv4 = CStringDecoding.decodeNullTerminated(hostBuffer)
                    if IPAddressValidator.isValidIPv4(ipv4) {
                        let key = "\(name):\(ipv4)"
                        if seenTUNs.insert(key).inserted {
                            activeTUNs.append(ActiveTUNInterface(name: name, ipv4: ipv4))
                        }
                    }
                }
            }
        }

        return InterfaceInspection(publicIPv6Addresses: publicIPv6, activeTUNs: activeTUNs)
    }

    private static func cleanString(_ value: Any?) -> String? {
        guard let str = value as? String else { return nil }
        let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
