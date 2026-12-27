import Darwin
import Foundation

// MARK: - IP Validation & Classification

public enum IPAddressValidator {
    private static let ipv4Regex: NSRegularExpression? = try? NSRegularExpression(
        pattern: #"\b(?:\d{1,3}\.){3}\d{1,3}\b"#
    )

    /// Returns `true` iff `string` is a syntactically valid canonical dotted-quad IPv4 address
    /// (rejects leading-zero octets like `01` to ensure consistent validation across UI & probes).
    public static func isValidIPv4(_ string: String) -> Bool {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.contains(".") else { return false }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        for part in parts {
            guard !part.isEmpty, part.count <= 3,
                  part.allSatisfy(\.isNumber),
                  let octet = Int(part),
                  (0...255).contains(octet) else {
                return false
            }
            if part.count > 1 && part.first == "0" {
                return false
            }
        }
        var addr = in_addr()
        return trimmed.withCString { cstr in
            inet_pton(AF_INET, cstr, &addr) == 1
        }
    }

    /// Returns `true` iff `string` is a syntactically valid IPv6 address.
    public static func isValidIPv6(_ string: String) -> Bool {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.contains(":") else { return false }
        var addr = in6_addr()
        return trimmed.withCString { cstr in
            inet_pton(AF_INET6, cstr, &addr) == 1
        }
    }

    /// Parses an IPv4 string into its 4 octets `[a, b, c, d]`.
    public static func ipv4Octets(_ string: String) -> [UInt8]? {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        var addr = in_addr()
        let ok = trimmed.withCString { cstr in
            inet_pton(AF_INET, cstr, &addr) == 1
        }
        guard ok else { return nil }
        let hostOrder = UInt32(bigEndian: addr.s_addr)
        return [
            UInt8((hostOrder >> 24) & 0xFF),
            UInt8((hostOrder >> 16) & 0xFF),
            UInt8((hostOrder >> 8) & 0xFF),
            UInt8(hostOrder & 0xFF)
        ]
    }

    /// Returns `true` for RFC 1918, CGNAT, loopback, link-local, Fake-IP (`198.18.0.0/15`),
    /// unspecified (`0.0.0.0/8`), and multicast/reserved (`224.0.0.0/4+`) IPv4 addresses.
    public static func isPrivateOrReservedIPv4(_ string: String) -> Bool {
        guard let o = ipv4Octets(string) else { return true }
        let a = o[0], b = o[1]
        if a == 0 { return true }                             // 0.0.0.0/8
        if a == 10 { return true }                            // 10.0.0.0/8
        if a == 100 && (64...127).contains(b) { return true } // 100.64.0.0/10 CGNAT
        if a == 127 { return true }                           // 127.0.0.0/8 loopback
        if a == 169 && b == 254 { return true }               // 169.254.0.0/16 link-local
        if a == 172 && (16...31).contains(b) { return true }  // 172.16.0.0/12
        if a == 192 && b == 168 { return true }               // 192.168.0.0/16
        if a == 198 && (b == 18 || b == 19) { return true }   // 198.18.0.0/15 Fake-IP / benchmark
        if a >= 224 { return true }                           // multicast & reserved
        return false
    }

    /// Returns `true` iff `string` is within the transparent-proxy Fake-IP range `198.18.0.0/15`.
    public static func isFakeIPv4(_ string: String) -> Bool {
        guard let o = ipv4Octets(string) else { return false }
        return o[0] == 198 && (o[1] == 18 || o[1] == 19)
    }

    /// Returns `true` iff `string` is a global unicast IPv6 address (`2000::/3`).
    public static func isPublicUnicastIPv6(_ string: String) -> Bool {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.contains(":") else { return false }
        // Strip optional zone ID (e.g. fe80::1%en0)
        let withoutZone = trimmed.split(separator: "%", maxSplits: 1).first.map(String.init) ?? trimmed
        var addr = in6_addr()
        let ok = withoutZone.withCString { cstr in
            inet_pton(AF_INET6, cstr, &addr) == 1
        }
        guard ok else { return false }
        let firstByte = withUnsafeBytes(of: &addr) { raw in
            raw[0]
        }
        return (firstByte & 0xE0) == 0x20
    }

    /// Returns `true` if `string` is a public IPv4 or public unicast IPv6 address.
    public static func isPublicIP(_ string: String) -> Bool {
        if isValidIPv4(string) {
            return !isPrivateOrReservedIPv4(string)
        }
        return isPublicUnicastIPv6(string)
    }

    /// Extracts the first syntactically valid IPv4 address from arbitrary text/HTML.
    public static func extractFirstIPv4(from text: String) -> String? {
        extractAllIPv4s(from: text).first
    }

    /// Extracts all unique valid IPv4 addresses in encounter order from arbitrary text.
    public static func extractAllIPv4s(from text: String) -> [String] {
        guard let regex = ipv4Regex else {
            return []
        }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        var seen = Set<String>()
        var result: [String] = []
        for match in regex.matches(in: text, range: range) {
            guard let swiftRange = Range(match.range, in: text) else { continue }
            let candidate = String(text[swiftRange])
            if isValidIPv4(candidate), seen.insert(candidate).inserted {
                result.append(candidate)
            }
        }
        return result
    }

    /// Checks whether two IPv4 addresses share the same `/24` prefix.
    public static func sameSlash24(_ ip1: String, _ ip2: String) -> Bool {
        guard let o1 = ipv4Octets(ip1), let o2 = ipv4Octets(ip2) else { return false }
        return o1[0] == o2[0] && o1[1] == o2[1] && o1[2] == o2[2]
    }

    /// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` or `::ffff:xxxx:yyyy`) to dotted IPv4.
    /// Returns the original string untouched if it is not an IPv4-mapped IPv6 address.
    public static func unwrapIPv4MappedIPv6(_ string: String) -> String {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.contains(":") else { return trimmed }
        let withoutZone = trimmed.split(separator: "%", maxSplits: 1).first.map(String.init) ?? trimmed
        var addr6 = in6_addr()
        guard withoutZone.withCString({ inet_pton(AF_INET6, $0, &addr6) == 1 }) else {
            return trimmed
        }
        return withUnsafeBytes(of: &addr6) { raw -> String in
            guard raw.count == 16 else { return trimmed }
            for i in 0..<10 where raw[i] != 0 {
                return trimmed
            }
            guard raw[10] == 0xFF, raw[11] == 0xFF else {
                return trimmed
            }
            return "\(raw[12]).\(raw[13]).\(raw[14]).\(raw[15])"
        }
    }
}

// MARK: - Shared POSIX C-String Helper

internal enum CStringDecoding {
    static func decodeNullTerminated(_ buffer: [CChar]) -> String {
        let end = buffer.firstIndex(of: 0) ?? buffer.count
        let bytes = buffer[..<end].map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }
}
