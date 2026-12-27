import Darwin
import Foundation

// MARK: - RFC 5389 STUN Packet Codec

public struct STUNMappedAddress: Sendable, Equatable {
    public let ip: String
    public let port: UInt16
    public let isXOR: Bool

    public init(ip: String, port: UInt16, isXOR: Bool) {
        self.ip = ip
        self.port = port
        self.isXOR = isXOR
    }
}

public enum STUNPacket {
    public static let bindingRequestType: UInt16 = 0x0001
    public static let bindingSuccessResponseType: UInt16 = 0x0101
    public static let magicCookie: UInt32 = 0x2112_A442
    public static let headerSize = 20

    private static let attrMappedAddress: UInt16 = 0x0001
    private static let attrXORMappedAddress: UInt16 = 0x0020

    /// Generates a 12-byte cryptographically random STUN transaction ID.
    public static func randomTransactionID() -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 12)
        for i in 0..<12 {
            bytes[i] = UInt8.random(in: 0...255)
        }
        return bytes
    }

    /// Builds a 20-byte RFC 5389 STUN Binding Request.
    public static func buildBindingRequest(transactionID: [UInt8]) -> Data {
        precondition(transactionID.count == 12, "STUN transaction ID must be 12 bytes")
        var packet = Data(capacity: headerSize)
        appendUInt16BE(bindingRequestType, to: &packet)
        appendUInt16BE(0x0000, to: &packet) // Message Length = 0
        appendUInt32BE(magicCookie, to: &packet)
        packet.append(contentsOf: transactionID)
        return packet
    }

    /// Parses an RFC 5389 STUN Binding Success Response, extracting `XOR-MAPPED-ADDRESS`
    /// (preferred) or `MAPPED-ADDRESS` (fallback) for IPv4 (`family == 0x01`).
    public static func parseBindingResponse(
        _ data: Data,
        expectedTransactionID: [UInt8]
    ) -> STUNMappedAddress? {
        guard expectedTransactionID.count == 12, data.count >= headerSize else {
            return nil
        }

        let bytes = [UInt8](data)
        let messageType = readUInt16BE(bytes, at: 0)
        guard messageType == bindingSuccessResponseType else {
            return nil
        }

        let messageLength = Int(readUInt16BE(bytes, at: 2))
        guard headerSize + messageLength <= bytes.count else {
            return nil
        }

        let cookie = readUInt32BE(bytes, at: 4)
        guard cookie == magicCookie else {
            return nil
        }

        // Verify 12-byte Transaction ID matches our request
        for i in 0..<12 where bytes[8 + i] != expectedTransactionID[i] {
            return nil
        }

        var fallbackMapped: STUNMappedAddress?
        var offset = headerSize
        let endOffset = headerSize + messageLength

        while offset + 4 <= endOffset {
            let attrType = readUInt16BE(bytes, at: offset)
            let attrLength = Int(readUInt16BE(bytes, at: offset + 2))
            let valueStart = offset + 4
            let valueEnd = valueStart + attrLength
            guard valueEnd <= endOffset else {
                break
            }

            if attrType == attrXORMappedAddress, attrLength >= 8 {
                let family = bytes[valueStart + 1]
                if family == 0x01 { // IPv4
                    let xPort = readUInt16BE(bytes, at: valueStart + 2)
                    let port = xPort ^ UInt16((magicCookie >> 16) & 0xFFFF)
                    let xAddr = readUInt32BE(bytes, at: valueStart + 4)
                    let ipInt = xAddr ^ magicCookie
                    let ip = formatIPv4(ipInt)
                    return STUNMappedAddress(ip: ip, port: port, isXOR: true)
                }
            } else if attrType == attrMappedAddress, attrLength >= 8, fallbackMapped == nil {
                let family = bytes[valueStart + 1]
                if family == 0x01 { // IPv4
                    let port = readUInt16BE(bytes, at: valueStart + 2)
                    let ipInt = readUInt32BE(bytes, at: valueStart + 4)
                    fallbackMapped = STUNMappedAddress(ip: formatIPv4(ipInt), port: port, isXOR: false)
                }
            }

            // STUN attributes are padded to 4-byte boundaries
            let paddedLength = (attrLength + 3) & ~3
            offset = valueStart + paddedLength
        }

        return fallbackMapped
    }

    private static func appendUInt16BE(_ value: UInt16, to data: inout Data) {
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    private static func appendUInt32BE(_ value: UInt32, to data: inout Data) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    private static func readUInt16BE(_ bytes: [UInt8], at offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    private static func readUInt32BE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    private static func formatIPv4(_ hostOrder: UInt32) -> String {
        let a = (hostOrder >> 24) & 0xFF
        let b = (hostOrder >> 16) & 0xFF
        let c = (hostOrder >> 8) & 0xFF
        let d = hostOrder & 0xFF
        return "\(a).\(b).\(c).\(d)"
    }
}

// MARK: - Native UDP STUN Client

enum STUNFailure: String, Error, CaseIterable {
    case timeout = "error.timeout"
    case sendDenied = "udp.sendDenied"
    case invalidMapping = "udp.invalidMapping"
    case dns = "error.dns"
    case socket = "error.socket"
    case send = "error.send"
    case poll = "error.poll"
    case receive = "error.receive"
    case cancelled = "error.cancelled"
    case noServer = "error.noSTUN"

    // Only a refused send is direct evidence about this attempt. A timeout, DNS
    // failure or unreachable host says nothing about the gateway's UDP policy.
    static func sendFailure(_ code: Int32) -> Self {
        code == EACCES || code == EPERM ? .sendDenied : .send
    }
}

public struct STUNQueryResult: Sendable, Equatable {
    public let mappedIP: String?
    public let mappedPort: UInt16?
    public let serverUsed: String?
    public let latencyMs: Int?
    let failures: Set<STUNFailure>

    public var errorDescription: String? {
        guard !failures.isEmpty else { return nil }
        return STUNFailure.allCases.filter(failures.contains)
            .map { L10n.text($0.rawValue) }.joined(separator: L10n.text("list.separator"))
    }

    static func failed(_ failures: Set<STUNFailure>) -> Self {
        .init(mappedIP: nil, mappedPort: nil, serverUsed: nil, latencyMs: nil, failures: failures)
    }

    var publicIPv4: String? {
        guard let mappedIP, IPAddressValidator.isValidIPv4(mappedIP),
              !IPAddressValidator.isPrivateOrReservedIPv4(mappedIP) else { return nil }
        return mappedIP
    }
}

public enum STUNClient {
    /// Concurrent IPv4 STUN requests. Only a usable public mapping can win the race.
    public static func query(
        servers: [(host: String, port: UInt16)] = ProbeConstants.stunServers,
        timeoutPerServer: TimeInterval = 3.5
    ) async -> STUNQueryResult {
        await query(servers: servers) { host, port in
            await querySingleServerAsync(host: host, port: port, timeout: timeoutPerServer)
        }
    }

    static func query(
        servers: [(host: String, port: UInt16)],
        attempt: @escaping @Sendable (String, UInt16) async -> STUNQueryResult
    ) async -> STUNQueryResult {
        guard !Task.isCancelled else { return .failed([.cancelled]) }
        guard !servers.isEmpty else { return .failed([.noServer]) }

        return await withTaskGroup(of: STUNQueryResult.self) { group in
            for (host, port) in servers {
                group.addTask { await attempt(host, port) }
            }
            // Bound memory by failure kinds, independent of completion order.
            var failures = Set<STUNFailure>()
            for await candidate in group {
                if candidate.publicIPv4 != nil {
                    group.cancelAll()
                    return candidate
                }
                if candidate.failures.isEmpty {
                    failures.insert(.invalidMapping)
                } else {
                    failures.formUnion(candidate.failures)
                }
            }
            return .failed(failures)
        }
    }

    private static func querySingleServerAsync(
        host: String,
        port: UInt16,
        timeout: TimeInterval
    ) async -> STUNQueryResult {
        guard !Task.isCancelled else {
            return .failed([.cancelled])
        }
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let start = CFAbsoluteTimeGetCurrent()
                switch querySingleServer(host: host, port: port, timeout: timeout) {
                case .success(let mapped):
                    let elapsedMs = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000).rounded()))
                    continuation.resume(returning: STUNQueryResult(
                        mappedIP: mapped.ip,
                        mappedPort: mapped.port,
                        serverUsed: "\(host):\(port)",
                        latencyMs: elapsedMs,
                        failures: []
                    ))
                case .failure(let error):
                    continuation.resume(returning: .failed([error]))
                }
            }
        }
    }

    private static func querySingleServer(
        host: String,
        port: UInt16,
        timeout: TimeInterval
    ) -> Result<STUNMappedAddress, STUNFailure> {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_protocol = IPPROTO_UDP

        var infoPtr: UnsafeMutablePointer<addrinfo>?
        let portString = String(port)
        let gaiStatus = getaddrinfo(host, portString, &hints, &infoPtr)
        guard gaiStatus == 0, let firstAddr = infoPtr else {
            return .failure(.dns)
        }
        defer { freeaddrinfo(firstAddr) }

        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            return .failure(.socket)
        }
        defer { close(fd) }

        // Set non-blocking so poll() enforces our exact timeout cleanly.
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        let txID = STUNPacket.randomTransactionID()
        let requestData = STUNPacket.buildBindingRequest(transactionID: txID)

        let sendFailure: STUNFailure? = requestData.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return .send }
            let count = sendto(
                fd,
                base,
                requestData.count,
                0,
                firstAddr.pointee.ai_addr,
                firstAddr.pointee.ai_addrlen
            )
            if count < 0 { return .sendFailure(errno) }
            return count == requestData.count ? nil : .send
        }
        if let sendFailure { return .failure(sendFailure) }

        let deadline = CFAbsoluteTimeGetCurrent() + timeout
        var recvBuffer = [UInt8](repeating: 0, count: 1024)

        while true {
            let remainingSec = deadline - CFAbsoluteTimeGetCurrent()
            if remainingSec <= 0 {
                return .failure(.timeout)
            }

            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let timeoutMs = Int32(max(1, min(Int(remainingSec * 1000), 10_000)))
            let pollStatus = poll(&pfd, 1, timeoutMs)
            if pollStatus == 0 {
                return .failure(.timeout)
            }
            if pollStatus < 0 {
                if errno == EINTR { continue }
                return .failure(.poll)
            }

            let received = recvfrom(fd, &recvBuffer, recvBuffer.count, 0, nil, nil)
            if received <= 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR {
                    continue
                }
                return .failure(.receive)
            }

            let responseData = Data(recvBuffer.prefix(received))
            if let mapped = STUNPacket.parseBindingResponse(responseData, expectedTransactionID: txID) {
                return .success(mapped)
            }
            // Ignore stray packets with mismatched transaction IDs until timeout.
        }
    }
}
