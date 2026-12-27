import Darwin
import Foundation

/// Read-only snapshot of an active remote network socket owned by a guarded process.
public struct ProcessSocketConnection: Sendable, Equatable, Hashable {
    public let appName: String
    public let pid: Int32
    public let protocolName: String
    public let remoteIP: String
    public let remotePort: UInt16
    public let isIPv6: Bool

    public init(
        appName: String,
        pid: Int32,
        protocolName: String,
        remoteIP: String,
        remotePort: UInt16,
        isIPv6: Bool
    ) {
        self.appName = appName
        self.pid = pid
        self.protocolName = protocolName
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        self.isIPv6 = isIPv6
    }

    public var endpointDescription: String {
        let host = isIPv6 ? "[\(remoteIP)]" : remoteIP
        return "\(appName)(PID \(pid)) → \(protocolName) \(host):\(remotePort)"
    }
}

/// Aggregated read-only socket audit report for running guarded applications.
public struct ProcessSocketAuditReport: Sendable, Equatable {
    public let inspectedApps: [String]
    public let inspectedProcessCount: Int
    public let totalActiveSockets: Int
    public let fakeIPCount: Int
    public let lanOrLoopbackNormalCount: Int
    public let directPublicIPv4Connections: [ProcessSocketConnection]
    public let localProxyConnections: [ProcessSocketConnection]
    public let publicIPv6Connections: [ProcessSocketConnection]

    /// Includes partial descriptor lists and processes whose socket details could not be read.
    public internal(set) var incompleteProcessCount = 0

    public var hasSecurityWarning: Bool {
        !localProxyConnections.isEmpty || !publicIPv6Connections.isEmpty
    }

    public static let empty = ProcessSocketAuditReport(
        inspectedApps: [],
        inspectedProcessCount: 0,
        totalActiveSockets: 0,
        fakeIPCount: 0,
        lanOrLoopbackNormalCount: 0,
        directPublicIPv4Connections: [],
        localProxyConnections: [],
        publicIPv6Connections: []
    )
}

/// Pure classifier for active guarded-process sockets (100% deterministic and unit-testable).
public enum ProcessSocketAuditor {
    /// Well-known local proxy client ports (Clash / Mihomo / Surge / V2Ray / SOCKS / HTTP / Tor).
    /// Loopback IPC on arbitrary ephemeral ports is intentionally ignored to prevent false alarms.
    public static let knownLocalProxyPorts: Set<UInt16> = [
        1080, 1081, 1086, 1087,
        6152, 6153,
        7890, 7891, 7892, 7893, 7897, 7898, 7899,
        8118, 9050, 9090,
        10808, 10809,
        20170, 20171
    ]

    public static func evaluate(
        inspectedApps: [String],
        inspectedProcessCount: Int,
        connections: [ProcessSocketConnection]
    ) -> ProcessSocketAuditReport {
        var fakeIPCount = 0
        var lanOrLoopbackNormalCount = 0
        var directPublicIPv4: [ProcessSocketConnection] = []
        var localProxy: [ProcessSocketConnection] = []
        var publicIPv6: [ProcessSocketConnection] = []

        var seenKeys = Set<String>()

        for raw in connections {
            // Normalize IPv4-mapped IPv6 addresses (`::ffff:198.18.0.81` -> `198.18.0.81`)
            // so Chromium/Electron dual-stack sockets are never misclassified as IPv6 leaks.
            let unwrappedIP = IPAddressValidator.unwrapIPv4MappedIPv6(raw.remoteIP)
            let normalizedIsIPv6 = IPAddressValidator.isValidIPv6(unwrappedIP) && !IPAddressValidator.isValidIPv4(unwrappedIP)
            let conn = ProcessSocketConnection(
                appName: raw.appName,
                pid: raw.pid,
                protocolName: raw.protocolName,
                remoteIP: unwrappedIP,
                remotePort: raw.remotePort,
                isIPv6: normalizedIsIPv6
            )

            let dedupeKey = "\(conn.pid)|\(conn.protocolName)|\(conn.remoteIP)|\(conn.remotePort)"
            guard seenKeys.insert(dedupeKey).inserted else { continue }

            if conn.isIPv6 {
                if isLoopbackIPv6(conn.remoteIP) {
                    if knownLocalProxyPorts.contains(conn.remotePort) {
                        localProxy.append(conn)
                    } else {
                        lanOrLoopbackNormalCount += 1
                    }
                } else if IPAddressValidator.isPublicUnicastIPv6(conn.remoteIP) {
                    publicIPv6.append(conn)
                } else {
                    lanOrLoopbackNormalCount += 1
                }
            } else {
                if IPAddressValidator.isFakeIPv4(conn.remoteIP) {
                    fakeIPCount += 1
                } else if isLoopbackIPv4(conn.remoteIP) {
                    if knownLocalProxyPorts.contains(conn.remotePort) {
                        localProxy.append(conn)
                    } else {
                        lanOrLoopbackNormalCount += 1
                    }
                } else if IPAddressValidator.isPrivateOrReservedIPv4(conn.remoteIP) {
                    lanOrLoopbackNormalCount += 1
                } else {
                    directPublicIPv4.append(conn)
                }
            }
        }

        let uniqueApps = Array(Set(inspectedApps)).sorted()
        return ProcessSocketAuditReport(
            inspectedApps: uniqueApps,
            inspectedProcessCount: inspectedProcessCount,
            totalActiveSockets: seenKeys.count,
            fakeIPCount: fakeIPCount,
            lanOrLoopbackNormalCount: lanOrLoopbackNormalCount,
            directPublicIPv4Connections: directPublicIPv4,
            localProxyConnections: localProxy,
            publicIPv6Connections: publicIPv6
        )
    }

    private static func isLoopbackIPv4(_ ip: String) -> Bool {
        guard let octets = IPAddressValidator.ipv4Octets(ip) else { return false }
        return octets[0] == 127
    }

    private static func isLoopbackIPv6(_ ip: String) -> Bool {
        let trimmed = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        var addr = in6_addr()
        guard trimmed.withCString({ inet_pton(AF_INET6, $0, &addr) == 1 }) else { return false }
        return withUnsafeBytes(of: &addr) { raw in
            for i in 0..<15 where raw[i] != 0 { return false }
            return raw[15] == 1
        }
    }
}

/// Strictly read-only Darwin `libproc` socket inspector (`PROC_PIDLISTFDS` + `PROC_PIDFDSOCKETINFO`).
/// Zero subprocesses, zero network writes, strictly scoped to current user's processes.
public enum ProcessSocketAuditProbe {
    public static func collect(
        guardTargets: [GuardTargetApp],
        processGuard: ProcessGuardManager = ProcessGuardManager()
    ) async -> ProcessSocketAuditReport {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let report = collectSynchronously(
                    guardTargets: guardTargets,
                    processGuard: processGuard
                )
                continuation.resume(returning: report)
            }
        }
    }

    public static func collectSynchronously(
        guardTargets: [GuardTargetApp],
        processGuard: ProcessGuardManager = ProcessGuardManager()
    ) -> ProcessSocketAuditReport {
        let matched = processGuard.matchedRunningProcesses(for: guardTargets)
        guard !matched.isEmpty else {
            return .empty
        }

        var connections: [ProcessSocketConnection] = []
        var incompleteCount = 0
        var appNames: [String] = []
        appNames.reserveCapacity(matched.count)

        for item in matched {
            appNames.append(item.target.displayName)
            let inspection = inspectSockets(
                pid: item.process.pid,
                appName: item.target.displayName
            )
            if !inspection.complete { incompleteCount += 1 }
            connections.append(contentsOf: inspection.connections)
        }

        var report = ProcessSocketAuditor.evaluate(
            inspectedApps: appNames,
            inspectedProcessCount: matched.count,
            connections: connections
        )
        report.incompleteProcessCount = incompleteCount
        return report
    }

    /// Reads active connected TCP/UDP sockets for a single current-user PID via Darwin `libproc`.
    public static func inspectActiveSockets(
        pid: Int32,
        appName: String
    ) -> [ProcessSocketConnection] {
        inspectSockets(pid: pid, appName: appName).connections
    }

    static func inspectSockets(
        pid: Int32, appName: String
    ) -> (connections: [ProcessSocketConnection], complete: Bool) {
        guard pid > 1 else { return ([], false) }

        let fdStride = MemoryLayout<proc_fdinfo>.stride
        let estimatedBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard estimatedBytes > 0 else { return ([], false) }

        var capacity = max(Int(estimatedBytes) / fdStride + 32, 64)
        var fds: [proc_fdinfo] = []
        var actualCount = 0
        var complete = false

        for _ in 0..<2 {
            var buffer = [proc_fdinfo](repeating: proc_fdinfo(), count: capacity)
            let bufferBytes = Int32(clamping: capacity * fdStride)
            // Unlike `proc_listallpids`, `proc_pidinfo(PROC_PIDLISTFDS)` returns BYTE count.
            let returnedBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &buffer, bufferBytes)
            guard returnedBytes > 0, Int(returnedBytes) % fdStride == 0 else {
                return ([], false)
            }
            let count = min(Int(returnedBytes) / fdStride, capacity)
            fds = buffer
            actualCount = count
            if count < capacity {
                complete = true
                break
            }
            capacity *= 2
        }

        var results: [ProcessSocketConnection] = []
        let sockInfoSize = Int32(MemoryLayout<socket_fdinfo>.stride)

        for i in 0..<actualCount {
            let fdInfo = fds[i]
            guard fdInfo.proc_fdtype == PROX_FDTYPE_SOCKET else { continue }

            var sockInfo = socket_fdinfo()
            let readBytes = proc_pidfdinfo(
                pid,
                fdInfo.proc_fd,
                PROC_PIDFDSOCKETINFO,
                &sockInfo,
                sockInfoSize
            )
            guard readBytes == sockInfoSize else {
                complete = false
                continue
            }

            let kind = sockInfo.psi.soi_kind
            if kind == SOCKINFO_TCP {
                let tcp = sockInfo.psi.soi_proto.pri_tcp
                let state = tcp.tcpsi_state
                guard state == TSI_S_ESTABLISHED
                    || state == TSI_S_SYN_SENT
                    || state == TSI_S_SYN_RECEIVED else {
                    continue
                }
                if let extracted = extractRemoteEndpoint(from: tcp.tcpsi_ini) {
                    results.append(
                        ProcessSocketConnection(
                            appName: appName,
                            pid: pid,
                            protocolName: "TCP",
                            remoteIP: extracted.ip,
                            remotePort: extracted.port,
                            isIPv6: extracted.isIPv6
                        )
                    )
                }
            } else if kind == SOCKINFO_IN {
                let ini = sockInfo.psi.soi_proto.pri_in
                if let extracted = extractRemoteEndpoint(from: ini) {
                    results.append(
                        ProcessSocketConnection(
                            appName: appName,
                            pid: pid,
                            protocolName: "UDP",
                            remoteIP: extracted.ip,
                            remotePort: extracted.port,
                            isIPv6: extracted.isIPv6
                        )
                    )
                }
            }
        }

        return (results, complete)
    }

    private static func extractRemoteEndpoint(
        from ini: in_sockinfo
    ) -> (ip: String, port: UInt16, isIPv6: Bool)? {
        // `insi_fport` is stored in network byte order in Darwin's `in_sockinfo`.
        let port = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport))
        guard port > 0 else { return nil }

        let vflag = Int32(ini.insi_vflag)
        if (vflag & INI_IPV4) != 0 {
            var addr4 = ini.insi_faddr.ina_46.i46a_addr4
            guard addr4.s_addr != 0 else { return nil }
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &addr4, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
                return nil
            }
            let ip = CStringDecoding.decodeNullTerminated(buf)
            guard !ip.isEmpty, ip != "0.0.0.0" else { return nil }
            return (ip, port, false)
        } else if (vflag & INI_IPV6) != 0 {
            var addr6 = ini.insi_faddr.ina_6
            let isAllZero = withUnsafeBytes(of: &addr6) { raw in
                raw.allSatisfy { $0 == 0 }
            }
            guard !isAllZero else { return nil }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            let rawIP = CStringDecoding.decodeNullTerminated(buf)
            guard !rawIP.isEmpty, rawIP != "::" else { return nil }
            let unwrapped = IPAddressValidator.unwrapIPv4MappedIPv6(rawIP)
            let stillIPv6 = IPAddressValidator.isValidIPv6(unwrapped) && !IPAddressValidator.isValidIPv4(unwrapped)
            return (unwrapped, port, stillIPv6)
        }

        return nil
    }
}
