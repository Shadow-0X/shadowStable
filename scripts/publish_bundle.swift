import CryptoKit
import Darwin
import Foundation

// The signed bundle is staged on the destination volume. Scan raw bytes, including
// Mach-O sections and binary plists, before making the bundle visible at its final name.
func fail(_ reason: String) -> Never {
    FileHandle.standardError.write(Data("Error: \(reason)\n".utf8))
    exit(1)
}

// Pin the exact project LICENSE only after reviewing the complete MITNC-1.0 text.
// Never derive the expected digest from the input at build time.
let verifiedLicenseSHA256 = "83c1e34334615e772d5a1d190b5c3b69fcde3a07fb89d9b6e159e2bd0e7bf2b3"

func checkLicense(_ url: URL) {
    guard let type = try? url.resourceValues(forKeys: [.fileResourceTypeKey]).fileResourceType,
          type == .regular, let bytes = try? Data(contentsOf: url), !bytes.isEmpty else {
        fail("Missing or unreadable MITNC-1.0 LICENSE. Packaging blocked.")
    }
    let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    guard digest == verifiedLicenseSHA256 else {
        fail("LICENSE differs from the verified MITNC-1.0 text. Packaging blocked.")
    }
}

if CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--check-license" {
    checkLicense(URL(fileURLWithPath: CommandLine.arguments[2]))
    exit(0)
}
guard CommandLine.arguments.count == 4 else {
    fail("Usage: swift publish_bundle.swift <staged.app> <destination.app> <source-root>")
}
let staged = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let destination = CommandLine.arguments[2]
let manager = FileManager.default
let prefixes = [
    "/Users/", "/private/var/", "/var/folders/", "/private/tmp/", "/tmp/", "/var/tmp/",
    manager.homeDirectoryForCurrentUser.path, NSHomeDirectory(), NSTemporaryDirectory(),
    CommandLine.arguments[3], staged.path
]
let encodings: [String.Encoding] = [.utf8, .utf16LittleEndian, .utf16BigEndian]
let needles = Set(prefixes.filter { !$0.isEmpty && $0 != "/" }.flatMap { path in
    encodings.compactMap { path.data(using: $0) }
})

func scan(_ url: URL) throws {
    let type = try url.resourceValues(forKeys: [.fileResourceTypeKey]).fileResourceType
    switch type {
    case .directory:
        for child in try FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: [.fileResourceTypeKey]) {
            try scan(child)
        }
    case .regular:
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        if needles.contains(where: { data.range(of: $0) != nil }) {
            fail("Local path in signed bundle file \(url.lastPathComponent). Publication blocked.")
        }
    default:
        fail("Unexpected link or special file in bundle: \(url.lastPathComponent)")
    }
}

checkLicense(staged.appendingPathComponent("Contents/Resources/LICENSE"))
do {
    try scan(staged)
} catch {
    fail("Cannot inspect signed bundle: \(error.localizedDescription)")
}
// A preflight existence check alone races with another build or installation.
guard renamex_np(staged.path, destination, UInt32(RENAME_EXCL)) == 0 else {
    fail("Cannot publish without overwriting: \(String(cString: strerror(errno)))")
}
