#!/usr/bin/env swift

import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

// Generates a native macOS AppIcon.icns (squircle + shield + stability pulse wave)
// using pure CoreGraphics + ImageIO + /usr/bin/iconutil.
//
// Usage: swift scripts/generate_icon.swift <output.icns>

guard CommandLine.arguments.count == 2, !CommandLine.arguments[1].isEmpty else {
    FileHandle.standardError.write(Data("Usage: swift generate_icon.swift <output_icns_path>\n".utf8))
    exit(1)
}

let outputPath = CommandLine.arguments[1]
let outputURL = URL(fileURLWithPath: outputPath).standardizedFileURL
let fileManager = FileManager.default

func drawIcon(size: Int) -> CGImage? {
    let s = CGFloat(size)
    guard let colorSpace = CGColorSpace(name: CGColorSpace.sRGB) else { return nil }
    let small = size <= 32
    let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue

    guard let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: bitmapInfo
    ) else {
        return nil
    }

    ctx.interpolationQuality = .high
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    // macOS app icon squircle bounds (with standard visual margin)
    let inset = s * 0.098
    let squircleRect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    let cornerRadius = s * 0.184
    let squirclePath = CGPath(
        roundedRect: squircleRect,
        cornerWidth: cornerRadius,
        cornerHeight: cornerRadius,
        transform: nil
    )

    // 1. Subtle ambient drop shadow behind the squircle
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -s * 0.018),
        blur: s * 0.036,
        color: CGColor(red: 0.01, green: 0.06, blue: 0.12, alpha: 0.34)
    )
    ctx.addPath(squirclePath)
    ctx.setFillColor(CGColor(red: 0.05, green: 0.16, blue: 0.25, alpha: 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // 2. Clipped interior: rich midnight-navy to calm ocean-teal gradient
    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.clip()

    let bgColors = [
        CGColor(red: 0.075, green: 0.455, blue: 0.515, alpha: 1.0), // Top ocean teal
        CGColor(red: 0.055, green: 0.265, blue: 0.385, alpha: 1.0), // Mid deep cyan-blue
        CGColor(red: 0.045, green: 0.125, blue: 0.235, alpha: 1.0)  // Bottom midnight indigo
    ] as CFArray
    let bgLocations: [CGFloat] = [0.0, 0.52, 1.0]
    if let bgGradient = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: bgLocations) {
        ctx.drawLinearGradient(
            bgGradient,
            start: CGPoint(x: s * 0.25, y: squircleRect.maxY),
            end: CGPoint(x: s * 0.75, y: squircleRect.minY),
            options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
        )
    }

    // Soft radial emerald-cyan glow near top-center
    let glowColors = [
        CGColor(red: 0.24, green: 0.88, blue: 0.78, alpha: 0.28),
        CGColor(red: 0.24, green: 0.88, blue: 0.78, alpha: 0.0)
    ] as CFArray
    if let glowGradient = CGGradient(colorsSpace: colorSpace, colors: glowColors, locations: [0.0, 1.0]) {
        ctx.drawRadialGradient(
            glowGradient,
            startCenter: CGPoint(x: s * 0.50, y: s * 0.74),
            startRadius: 0,
            endCenter: CGPoint(x: s * 0.50, y: s * 0.60),
            endRadius: s * 0.48,
            options: [.drawsAfterEndLocation]
        )
    }

    // Subtle concentric signal/radar rings
    let center = CGPoint(x: s * 0.5, y: s * 0.51)
    for (radiusFactor, alpha) in [(0.29, 0.08), (0.38, 0.055)] where size >= 64 {
        let r = s * CGFloat(radiusFactor)
        ctx.setStrokeColor(CGColor(red: 0.85, green: 0.99, blue: 0.98, alpha: CGFloat(alpha)))
        ctx.setLineWidth(max(1.0, s * 0.004))
        ctx.strokeEllipse(in: CGRect(x: center.x - r, y: center.y - r, width: r * 2, height: r * 2))
    }

    // Crisp inner rim highlight on the squircle
    ctx.addPath(squirclePath)
    ctx.setStrokeColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.20))
    ctx.setLineWidth(max(0.5, s * 0.007))
    ctx.strokePath()
    ctx.restoreGState()

    // A slightly larger shield and a single sharp pulse stay legible at menu and list sizes.
    if small {
        ctx.translateBy(x: -s * 0.08, y: -s * 0.08)
        ctx.scaleBy(x: 1.16, y: 1.16)
    }

    // 3. Central geometric shield silhouette
    let shieldPath = CGMutablePath()
    shieldPath.move(to: CGPoint(x: s * 0.500, y: s * 0.775))
    shieldPath.addQuadCurve(
        to: CGPoint(x: s * 0.728, y: s * 0.700),
        control: CGPoint(x: s * 0.625, y: s * 0.752)
    )
    shieldPath.addCurve(
        to: CGPoint(x: s * 0.500, y: s * 0.222),
        control1: CGPoint(x: s * 0.728, y: s * 0.465),
        control2: CGPoint(x: s * 0.638, y: s * 0.305)
    )
    shieldPath.addCurve(
        to: CGPoint(x: s * 0.272, y: s * 0.700),
        control1: CGPoint(x: s * 0.362, y: s * 0.305),
        control2: CGPoint(x: s * 0.272, y: s * 0.465)
    )
    shieldPath.addQuadCurve(
        to: CGPoint(x: s * 0.500, y: s * 0.775),
        control: CGPoint(x: s * 0.375, y: s * 0.752)
    )
    shieldPath.closeSubpath()

    // Shield elevation shadow
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -s * 0.015),
        blur: s * 0.032,
        color: CGColor(red: 0.01, green: 0.07, blue: 0.14, alpha: 0.38)
    )
    ctx.addPath(shieldPath)
    ctx.setFillColor(CGColor(red: 0.94, green: 0.99, blue: 0.99, alpha: 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // Shield bright frosted gradient fill
    ctx.saveGState()
    ctx.addPath(shieldPath)
    ctx.clip()
    let shieldColors = [
        CGColor(red: 1.00, green: 1.00, blue: 1.00, alpha: 0.98),
        CGColor(red: 0.87, green: 0.96, blue: 0.97, alpha: 0.95)
    ] as CFArray
    if let shieldGradient = CGGradient(colorsSpace: colorSpace, colors: shieldColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            shieldGradient,
            start: CGPoint(x: s * 0.5, y: s * 0.78),
            end: CGPoint(x: s * 0.5, y: s * 0.22),
            options: []
        )
    }
    ctx.restoreGState()

    // Subtle crisp edge around shield
    ctx.saveGState()
    ctx.addPath(shieldPath)
    ctx.setStrokeColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.85))
    ctx.setLineWidth(max(0.35, s * 0.008))
    ctx.strokePath()
    ctx.restoreGState()

    // 4. Steady stability pulse waveform inside the shield
    let pulsePath = CGMutablePath()
    let points: [(CGFloat, CGFloat)] = small
        ? [(0.33, 0.51), (0.414, 0.51), (0.465, 0.616), (0.535, 0.403), (0.593, 0.51), (0.67, 0.51)]
        : [(0.328, 0.510), (0.398, 0.510), (0.428, 0.452), (0.478, 0.625),
           (0.530, 0.392), (0.574, 0.542), (0.602, 0.510), (0.648, 0.510)]
    pulsePath.addLines(between: points.map { CGPoint(x: s * $0.0, y: s * $0.1) })

    let strokeWidth = small ? max(0.98, s * 0.052) : s * 0.040
    let strokedPulse = pulsePath.copy(
        strokingWithWidth: strokeWidth,
        lineCap: .round,
        lineJoin: .round,
        miterLimit: 4
    )

    ctx.saveGState()
    ctx.addPath(strokedPulse)
    ctx.clip()
    let pulseColors = [
        CGColor(red: 0.04, green: 0.36, blue: 0.49, alpha: 1.0), // Deep oceanic teal
        CGColor(red: 0.05, green: 0.66, blue: 0.55, alpha: 1.0)  // Vibrant steady emerald
    ] as CFArray
    if let pulseGradient = CGGradient(colorsSpace: colorSpace, colors: pulseColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            pulseGradient,
            start: CGPoint(x: s * 0.32, y: s * 0.50),
            end: CGPoint(x: s * 0.68, y: s * 0.50),
            options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
        )
    }
    ctx.restoreGState()

    // Crisp emerald status dot at the steady end of the pulse wave
    if small { return ctx.makeImage() }
    let dotRadius = max(1.0, s * 0.024)
    let dotCenter = CGPoint(x: s * 0.668, y: s * 0.510)
    ctx.saveGState()
    ctx.setFillColor(CGColor(red: 0.06, green: 0.72, blue: 0.51, alpha: 1.0))
    ctx.fillEllipse(
        in: CGRect(
            x: dotCenter.x - dotRadius,
            y: dotCenter.y - dotRadius,
            width: dotRadius * 2,
            height: dotRadius * 2
        )
    )
    ctx.restoreGState()

    return ctx.makeImage()
}

func writePNG(_ image: CGImage, to url: URL) throws {
    guard let destination = CGImageDestinationCreateWithURL(
        url as CFURL,
        UTType.png.identifier as CFString,
        1,
        nil
    ) else {
        throw NSError(domain: "GenerateIcon", code: 2, userInfo: [
            NSLocalizedDescriptionKey: "Failed to create PNG destination for \(url.path)"
        ])
    }
    CGImageDestinationAddImage(destination, image, nil)
    guard CGImageDestinationFinalize(destination) else {
        throw NSError(domain: "GenerateIcon", code: 3, userInfo: [
            NSLocalizedDescriptionKey: "Failed to finalize PNG at \(url.path)"
        ])
    }
}

let workDir = fileManager.temporaryDirectory
    .appendingPathComponent("shadowStable-icon-\(UUID().uuidString)", isDirectory: true)
let tempDir = workDir.appendingPathComponent("AppIcon.iconset", isDirectory: true)
let generated = workDir.appendingPathComponent("AppIcon.icns")

do {
    try fileManager.createDirectory(at: workDir, withIntermediateDirectories: false,
                                    attributes: [.posixPermissions: 0o700])
    defer {
        do { try fileManager.removeItem(at: workDir) }
        catch {
            FileHandle.standardError.write(Data("Warning: icon workspace cleanup failed: \(error.localizedDescription)\n".utf8))
        }
    }
    try fileManager.createDirectory(at: tempDir, withIntermediateDirectories: false)

    let specs: [(name: String, pixels: Int)] = [
        ("icon_16x16.png", 16),
        ("icon_16x16@2x.png", 32),
        ("icon_32x32.png", 32),
        ("icon_32x32@2x.png", 64),
        ("icon_128x128.png", 128),
        ("icon_128x128@2x.png", 256),
        ("icon_256x256.png", 256),
        ("icon_256x256@2x.png", 512),
        ("icon_512x512.png", 512),
        ("icon_512x512@2x.png", 1024)
    ]

    for spec in specs {
        guard let img = drawIcon(size: spec.pixels) else {
            throw NSError(domain: "GenerateIcon", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Failed to render \(spec.name)"
            ])
        }
        try writePNG(img, to: tempDir.appendingPathComponent(spec.name))
    }

    try fileManager.createDirectory(
        at: outputURL.deletingLastPathComponent(),
        withIntermediateDirectories: true
    )

    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
    process.arguments = ["-c", "icns", tempDir.path, "-o", generated.path]
    try process.run()
    process.waitUntilExit()

    guard process.terminationStatus == 0 else {
        throw NSError(domain: "GenerateIcon", code: Int(process.terminationStatus), userInfo: [
            NSLocalizedDescriptionKey: "iconutil failed"
        ])
    }

    try Data(contentsOf: generated).write(to: outputURL, options: .withoutOverwriting)
    print("Generated AppIcon.icns at \(outputURL.path)")
} catch {
    FileHandle.standardError.write(Data("Error: \(error.localizedDescription)\n".utf8))
    exit(1)
}
