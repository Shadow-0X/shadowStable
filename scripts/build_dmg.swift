#!/usr/bin/env swift

import AppKit
import Foundation

// Build a read-only drag installer without opening Finder or asking for Automation access.
private let volumeName = "shadowStable"
private let windowSize = CGSize(width: 660, height: 344)
private let iconY = 155
private let appX = 158
private let folderX = 502

private struct BuildError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

private extension Data {
    mutating func put(_ value: Int, bytes: Int = 4) {
        let be = UInt64(value).bigEndian
        Swift.withUnsafeBytes(of: be) { append(contentsOf: $0.suffix(bytes)) }
    }

    mutating func pad(to length: Int) {
        precondition(count <= length)
        append(Data(count: length - count))
    }
}

// Finder expects an Alias v2 record for an icon-view background. OS-generated
// aliases can embed a second alias to the build machine's disk image. Encode
// only the mounted volume and the path inside it.
private func backgroundAlias(volume: URL, image: URL) throws -> Data {
    let folder = image.deletingLastPathComponent()
    let leaf = image.lastPathComponent
    let dir = folder.lastPathComponent
    let dates = try image.resourceValues(forKeys: [.creationDateKey])
    guard let created = try volume.resourceValues(forKeys: [.volumeCreationDateKey]).volumeCreationDate,
          let written = dates.creationDate else { throw BuildError("Missing volume or background timestamps") }
    func hfsTime(_ date: Date) -> Int { Int(date.timeIntervalSince1970) + 2_082_844_800 }
    func fileID(_ url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let id = attrs[.systemFileNumber] as? NSNumber else { throw BuildError("Missing catalog ID") }
        return id.intValue
    }

    let parentID = try fileID(folder)
    var record = Data(count: 6)
    record.put(2, bytes: 2) // format
    record.put(0, bytes: 2) // file
    record.put(volumeName.utf8.count, bytes: 1)
    record.append(contentsOf: volumeName.utf8)
    record.pad(to: 38)
    record.put(hfsTime(created))
    record.append(contentsOf: "H+".utf8)
    record.put(5, bytes: 2)
    record.put(parentID)
    record.put(leaf.utf8.count, bytes: 1)
    record.append(contentsOf: leaf.utf8)
    record.pad(to: 114)
    record.put(try fileID(image))
    record.put(hfsTime(written))
    record.pad(to: 130)
    record.put(0xffff_ffff)
    record.put(0x0d02)
    record.pad(to: 150)
    func field(_ tag: Int, _ bytes: Data) {
        record.put(tag, bytes: 2)
        record.put(bytes.count, bytes: 2)
        record.append(bytes)
        if bytes.count % 2 == 1 { record.append(0) }
    }
    field(0, Data(dir.utf8))
    for (tag, date) in [(16, created), (17, written)] {
        var stamp = Data()
        stamp.put(hfsTime(date) << 16, bytes: 8)
        field(tag, stamp)
    }
    var parent = Data()
    parent.put(parentID)
    field(1, parent)
    field(2, Data("\(volumeName):\(dir):\0\(leaf)".utf8))
    for (tag, name) in [(14, leaf), (15, volumeName)] {
        var string = Data()
        string.put(name.utf16.count, bytes: 2)
        string.append(name.data(using: .utf16BigEndian)!)
        field(tag, string)
    }
    field(18, Data("/\(dir)/\(leaf)".utf8))
    field(19, Data("/Volumes/\(volumeName)".utf8))
    field(0xffff, Data())
    record[4] = UInt8(record.count >> 8)
    record[5] = UInt8(record.count & 255)
    return record
}

// A single leaf is sufficient for this fixed two-item layout. No Finder
// preferences, host-specific bookmarks or unrelated folder metadata are copied.
private func finderLayout(background: Data) throws -> Data {
    let window: [String: Any] = [
        "WindowBounds": "{{180, 140}, {\(Int(windowSize.width)), \(Int(windowSize.height))}}",
        "ShowToolbar": false, "ShowSidebar": false, "ContainerShowSidebar": false,
        "ShowStatusBar": false, "ShowPathbar": false, "ShowTabView": false
    ]
    let icons: [String: Any] = [
        "viewOptionsVersion": 1, "arrangeBy": "none", "iconSize": 128.0, "textSize": 13.0,
        "labelOnBottom": true, "showIconPreview": true, "showItemInfo": false,
        "gridOffsetX": 0.0, "gridOffsetY": 0.0, "gridSpacing": 100.0,
        "scrollPositionX": 0.0, "scrollPositionY": 0.0,
        "backgroundType": 2, "backgroundImageAlias": background
    ]
    // Block 1 holds the tree header, block 0 the buddy table, and block 2 the leaf.
    // All block offsets are relative to byte 4 of the file.
    var file = Data()
    file.put(1)
    file.append(contentsOf: "Bud1".utf8)
    for value in [2048, 2048, 2048] { file.put(value) }
    file.pad(to: 4 + 32)
    for value in [2, 0, 6, 1, 4096] { file.put(value) }
    file.pad(to: 4 + 2048)
    for value in [3, 0, 2048 | 11, 32 | 5, 4096 | 12] { file.put(value) }
    file.pad(to: 4 + 2048 + 8 + 256 * 4)
    file.put(1)
    file.append(4)
    file.append(contentsOf: "DSDB".utf8)
    file.put(1)
    for order in 0..<32 {
        let free = (6...10).contains(order) || (13...30).contains(order)
        file.put(free ? 1 : 0)
        if free { file.put(1 << order) }
    }
    file.pad(to: 4 + 4096)
    file.put(0)
    file.put(6)
    func entry(_ name: String, _ code: String, _ value: Data) {
        file.put(name.utf16.count)
        file.append(name.data(using: .utf16BigEndian)!)
        file.append(contentsOf: code.utf8)
        if code.hasSuffix("blob") { file.put(value.count) }
        file.append(value)
    }
    for (key, plist) in [("bwsp", window), ("icvp", icons)] {
        entry(".", key + "blob", try PropertyListSerialization.data(fromPropertyList: plist, format: .binary, options: 0))
    }
    entry(".", "vSrnlong", Data([0, 0, 0, 1]))
    entry(".", "vstltype", Data("icnv".utf8))
    for (name, x) in [("Applications", folderX), ("shadowStable.app", appX)] {
        var point = Data()
        for value in [x, iconY, 0xffff_ffff, 0xffff_0000] { point.put(value) }
        entry(name, "Ilocblob", point)
    }
    file.pad(to: 4 + 8192)
    return file
}

// The only visible objects are the app and Applications. A language-independent
// arrow between their centers leaves both labels to Finder.
private func artwork() throws -> Data {
    let size = windowSize
    let rgb = CGColorSpace(name: CGColorSpace.sRGB)!
    let reps = try [1, 2].map { scale -> NSBitmapImageRep in
        guard let ctx = CGContext(data: nil, width: Int(size.width) * scale, height: Int(size.height) * scale,
                                  bitsPerComponent: 8, bytesPerRow: 0, space: rgb,
                                  bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)
        else { throw BuildError("Cannot create the installer background") }
        ctx.scaleBy(x: CGFloat(scale), y: CGFloat(scale))
        let y = size.height - CGFloat(iconY)
        let x = size.width / 2
        let bg = CGGradient(colorsSpace: rgb, colors: [
            CGColor(red: 0.963, green: 0.987, blue: 0.999, alpha: 1),
            CGColor(red: 0.895, green: 0.950, blue: 0.973, alpha: 1)
        ] as CFArray, locations: nil)!
        ctx.drawLinearGradient(bg, start: CGPoint(x: 0, y: size.height), end: CGPoint(x: x, y: 0),
                               options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
        let glow = CGGradient(colorsSpace: rgb, colors: [
            CGColor(gray: 1, alpha: 0.84), CGColor(gray: 1, alpha: 0)
        ] as CFArray, locations: nil)!
        for center in [CGFloat(appX), CGFloat(folderX)] {
            let position = CGPoint(x: center, y: y)
            ctx.drawRadialGradient(glow, startCenter: position, startRadius: 36,
                                   endCenter: position, endRadius: 150, options: [.drawsBeforeStartLocation])
        }
        ctx.setLineCap(.round)
        ctx.setLineJoin(.round)
        ctx.setLineWidth(7)
        ctx.move(to: CGPoint(x: x - 36, y: y))
        ctx.addLine(to: CGPoint(x: x + 35, y: y))
        ctx.move(to: CGPoint(x: x + 15, y: y + 20))
        ctx.addLine(to: CGPoint(x: x + 35, y: y))
        ctx.addLine(to: CGPoint(x: x + 15, y: y - 20))
        ctx.replacePathWithStrokedPath()
        ctx.saveGState()
        ctx.clip()
        let tint = CGGradient(colorsSpace: rgb, colors: [
            CGColor(red: 0.03, green: 0.52, blue: 0.56, alpha: 1),
            CGColor(red: 0.08, green: 0.39, blue: 0.70, alpha: 1)
        ] as CFArray, locations: nil)!
        ctx.drawLinearGradient(tint, start: CGPoint(x: x - 40, y: y), end: CGPoint(x: x + 40, y: y), options: [])
        ctx.restoreGState()

        // The pulse is decorative, kept below the longest localized filename.
        ctx.setStrokeColor(red: 0.07, green: 0.59, blue: 0.64, alpha: 0.28)
        ctx.setLineWidth(2)
        ctx.move(to: CGPoint(x: 0, y: 39))
        ctx.addCurve(to: CGPoint(x: x - 48, y: 39), control1: CGPoint(x: 97, y: 54), control2: CGPoint(x: 135, y: 26))
        for (dx, h) in [(-22, 39), (-14, 28), (-4, 59), (7, 18), (16, 46), (23, 39), (48, 39)] {
            ctx.addLine(to: CGPoint(x: x + CGFloat(dx), y: CGFloat(h)))
        }
        ctx.addCurve(to: CGPoint(x: size.width, y: 39), control1: CGPoint(x: 500, y: 53), control2: CGPoint(x: 547, y: 25))
        ctx.strokePath()
        guard let image = ctx.makeImage() else { throw BuildError("Cannot render background") }
        let rep = NSBitmapImageRep(cgImage: image)
        rep.size = size
        return rep
    }
    guard let tiff = NSBitmapImageRep.representationOfImageReps(in: reps, using: .tiff,
        properties: [.compressionMethod: NSBitmapImageRep.TIFFCompression.lzw.rawValue])
    else { throw BuildError("Cannot save background") }
    return tiff
}

@discardableResult
private func run(_ program: String, _ args: [String]) throws -> Data {
    let command = Process()
    command.executableURL = URL(fileURLWithPath: program)
    command.arguments = args
    let pipe = Pipe()
    command.standardOutput = pipe
    try command.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    command.waitUntilExit()
    guard command.terminationStatus == 0 else {
        throw BuildError("Failed: \(program) \(args.first ?? "") (exit \(command.terminationStatus))")
    }
    return data
}

private func prepareImage(_ image: URL, from app: URL, in scratch: URL) throws {
    let fm = FileManager.default
    let source = scratch.appendingPathComponent("contents", isDirectory: true)
    let copy = source.appendingPathComponent(app.lastPathComponent)
    let folder = source.appendingPathComponent(".background", isDirectory: true)
    try fm.createDirectory(at: folder, withIntermediateDirectories: true)
    try run("/usr/bin/ditto", ["--noextattr", "--noacl", "--norsrc", app.path, copy.path])
    try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", copy.path])
    try fm.createSymbolicLink(atPath: source.appendingPathComponent("Applications").path, withDestinationPath: "/Applications")
    try artwork().write(to: folder.appendingPathComponent("layout.tiff"), options: .withoutOverwriting)
    try fm.copyItem(at: copy.appendingPathComponent("Contents/Resources/AppIcon.icns"),
                    to: source.appendingPathComponent(".VolumeIcon.icns"))
    try run("/usr/bin/SetFile", ["-a", "C", source.path])

    // A filesystem populated in place can embed the builder's provenance on every file.
    // Master only the distribution tree. Reserve the Finder layout's fixed space because
    // the final background alias needs the finished volume's catalog IDs and creation date.
    try finderLayout(background: Data()).write(to: source.appendingPathComponent(".DS_Store"), options: .withoutOverwriting)
    try run("/usr/bin/hdiutil", ["makehybrid", "-hfs", "-hfs-volume-name", volumeName, "-o", image.path, source.path])
}

private func finishImage(at root: URL) throws {
    let bundle = root.appendingPathComponent("shadowStable.app")
    let background = root.appendingPathComponent(".background/layout.tiff")
    let store = root.appendingPathComponent(".DS_Store")
    // makehybrid adds default Finder icon coordinates to bundle members. The app
    // must pass strict verification without any such attributes or a new signature.
    let finderInfo = "com.apple.FinderInfo"
    let attrs = try run("/usr/bin/xattr", ["-rs", bundle.path])
    if String(decoding: attrs, as: UTF8.self).contains(finderInfo) {
        try run("/usr/bin/xattr", ["-rds", finderInfo, bundle.path])
    }
    try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", bundle.path])
    let layout = try finderLayout(background: backgroundAlias(volume: root, image: background))
    let output = try FileHandle(forWritingTo: store)
    defer { try? output.close() }
    guard try output.seekToEnd() == UInt64(layout.count) else { throw BuildError("Unexpected Finder layout size") }
    try output.seek(toOffset: 0)
    try output.write(contentsOf: layout)
    try output.synchronize()
    let attributes = try run("/usr/bin/xattr", ["-rs", root.path])
    guard !String(decoding: attributes, as: UTF8.self).contains("com.apple.provenance") else {
        throw BuildError("Local provenance found in the installer")
    }
}

private func build() throws {
    guard CommandLine.arguments.count == 2 else { throw BuildError("Usage: swift scripts/build_dmg.swift <shadowStable.app>") }
    let app = URL(fileURLWithPath: CommandLine.arguments[1]).standardizedFileURL
    let fm = FileManager.default
    guard app.lastPathComponent == "shadowStable.app",
          let bundle = Bundle(url: app), bundle.bundleIdentifier == "com.shadowstable.app",
          let version = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
          version.range(of: #"^[0-9]+\.[0-9]+\.[0-9]+$"#, options: .regularExpression) != nil else {
        throw BuildError("Expected a versioned shadowStable.app")
    }
    let target = app.deletingLastPathComponent().appendingPathComponent("shadowStable-\(version)-macos-arm64.dmg")
    guard !fm.fileExists(atPath: target.path) else { throw BuildError("Refusing to overwrite \(target.path)") }
    try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", app.path])
    let scratch = fm.temporaryDirectory.appendingPathComponent("shadowStable-\(UUID().uuidString)", isDirectory: true)
    try fm.createDirectory(at: scratch, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    let image = scratch.appendingPathComponent("installer.dmg")
    let root = scratch.appendingPathComponent(volumeName, isDirectory: true)
    var mounted = false
    defer {
        if !mounted {
            do { try fm.removeItem(at: scratch) }
            catch { fputs("Warning: installer workspace cleanup failed.\n", stderr) }
        }
    }
    try prepareImage(image, from: app, in: scratch)
    try fm.createDirectory(at: root, withIntermediateDirectories: false)
    try run("/usr/bin/hdiutil", ["attach", "-readwrite", "-nobrowse", "-noautoopen",
                                 "-owners", "off", "-mountpoint", root.path, image.path])
    mounted = true
    do {
        try finishImage(at: root)
    } catch {
        try run("/usr/bin/hdiutil", ["detach", root.path])
        mounted = false
        throw error
    }
    try run("/usr/bin/hdiutil", ["detach", root.path])
    mounted = false
    try run("/usr/bin/hdiutil", ["convert", image.path, "-format", "UDZO", "-o", target.path])
    try run("/usr/bin/hdiutil", ["verify", target.path])
    // Finder stores the outer file icon separately from the portable volume artwork.
    if let icon = NSImage(contentsOf: app.appendingPathComponent("Contents/Resources/AppIcon.icns")) {
        if !NSWorkspace.shared.setIcon(icon, forFile: target.path, options: []) {
            fputs("The filesystem cannot store a custom disk image file icon.\n", stderr)
        }
    }
    print("Verified \(target.lastPathComponent)")
}

do {
    try build()
} catch {
    fputs("Error: \(error.localizedDescription)\n", stderr)
    exit(1)
}
