import AppKit

extension StatusBarController.StatusButtonVisualState {
    // Draw directly into transparent backing pixels. A status item can move between
    // a standard display and a Retina display without changing its logical size.
    @MainActor
    func menuBarImage(dark: Bool) -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let image = NSImage(size: size)
        for scale in [1, 2] {
            let side = Int(size.width) * scale
            guard let context = CGContext(
                data: nil, width: side, height: side, bitsPerComponent: 8, bytesPerRow: side * 4,
                space: CGColorSpace(name: CGColorSpace.sRGB)!,
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
            ) else { continue }
            context.translateBy(x: 0, y: CGFloat(side))
            context.scaleBy(x: CGFloat(scale), y: -CGFloat(scale))
            draw(in: context, dark: dark)
            guard let bitmap = context.makeImage() else { continue }
            let rep = NSBitmapImageRep(cgImage: bitmap)
            rep.size = size
            image.addRepresentation(rep)
        }
        image.isTemplate = false
        return image
    }

    private func draw(in ctx: CGContext, dark: Bool) {
        func ink(_ light: Int, _ night: Int) -> CGColor {
            let rgb = dark ? night : light
            return CGColor(srgbRed: CGFloat(rgb >> 16) / 255, green: CGFloat(rgb >> 8 & 255) / 255,
                           blue: CGFloat(rgb & 255) / 255, alpha: 1)
        }
        let frame = ink(0x13222D, 0xF2F8FC)
        let accent: CGColor = switch self {
        case .verdict(.ready), .monitorOnlyClear: ink(0x008451, 0x39F0AB)
        case .checking: ink(0x006BC4, 0x61CAFF)
        case .verdict(.caution), .limited, .paused: ink(0xA95100, 0xFFBE50)
        case .verdict(.blocked), .triggeredWithoutGate, .guardTripped: ink(0xCB2438, 0xFF676F)
        case .off, .idle: ink(0x53606A, 0xC3CBD3)
        }
        ctx.setLineCap(.round)
        ctx.setLineJoin(.round)
        ctx.setLineWidth(1.65)
        ctx.setStrokeColor(accent)
        ctx.setFillColor(accent)

        func line(_ points: (CGFloat, CGFloat)...) {
            ctx.addLines(between: points.map { CGPoint(x: $0.0, y: $0.1) })
            ctx.strokePath()
        }
        func dot(_ x: CGFloat, _ y: CGFloat, _ radius: CGFloat) {
            ctx.fillEllipse(in: CGRect(x: x - radius, y: y - radius, width: 2 * radius, height: 2 * radius))
        }
        func arc(_ start: CGFloat, _ end: CGFloat, radius: CGFloat = 7.25) {
            ctx.addArc(center: CGPoint(x: 9, y: 9), radius: radius, startAngle: start * .pi / 180,
                       endAngle: end * .pi / 180, clockwise: false)
            ctx.strokePath()
        }
        func shield() {
            ctx.move(to: CGPoint(x: 9, y: 1.4))
            ctx.addLine(to: CGPoint(x: 15.65, y: 3.85))
            ctx.addLine(to: CGPoint(x: 15.65, y: 7.6))
            ctx.addCurve(to: CGPoint(x: 9, y: 16.6), control1: CGPoint(x: 15.65, y: 12),
                         control2: CGPoint(x: 13, y: 14.9))
            ctx.addCurve(to: CGPoint(x: 2.35, y: 7.6), control1: CGPoint(x: 5, y: 14.9),
                         control2: CGPoint(x: 2.35, y: 12))
            ctx.addLine(to: CGPoint(x: 2.35, y: 3.85))
            ctx.closePath()
            ctx.strokePath()
        }
        func exclamation(y: CGFloat) {
            ctx.setLineWidth(2)
            line((9, y), (9, y + 3.1))
            dot(9, y + 6.15, 1.07)
        }

        switch self {
        case .verdict(.ready):
            // Carry the app icon's pulse through the two openings in the shield.
            ctx.setStrokeColor(frame)
            shield()
            ctx.clear(CGRect(x: 0, y: 6, width: 18, height: 5))
            ctx.setStrokeColor(accent)
            ctx.setLineWidth(1.85)
            line((1.5, 8.5), (5.4, 8.5), (7.6, 5.3), (9.9, 11.8), (12.1, 8.5), (16.5, 8.5))
        case .monitorOnlyClear:
            ctx.setStrokeColor(frame)
            arc(-17, 291)
            ctx.setStrokeColor(accent)
            ctx.setLineWidth(2.05)
            line((5, 8.8), (8.1, 11.8), (15.25, 4.1))
        case .checking:
            arc(-16, 286)
            arc(35, 235, radius: 4)
            line((9, 9), (14.3, 3.7))
            dot(9, 9, 1.5)
        case .verdict(.caution):
            shield()
            exclamation(y: 5.3)
        case .verdict(.blocked):
            shield()
            ctx.setLineWidth(1.9)
            line((6.55, 6.15), (11.45, 11.05))
            line((11.45, 6.15), (6.55, 11.05))
        case .triggeredWithoutGate:
            shield()
            line((10.9, 4.8), (6.35, 8.9), (10.9, 8.3), (7.2, 12.5))
        case .guardTripped:
            ctx.setLineWidth(1.9)
            ctx.move(to: CGPoint(x: 5.5, y: 7.4))
            ctx.addLine(to: CGPoint(x: 5.5, y: 5.3))
            ctx.addArc(center: CGPoint(x: 9, y: 5.3), radius: 3.5, startAngle: .pi, endAngle: 2 * .pi, clockwise: false)
            ctx.addLine(to: CGPoint(x: 12.5, y: 7.4))
            ctx.strokePath()
            ctx.addPath(CGPath(roundedRect: CGRect(x: 2.9, y: 7.5, width: 12.2, height: 8.7),
                               cornerWidth: 2.2, cornerHeight: 2.2, transform: nil))
            ctx.strokePath()
            dot(9, 11.5, 1.35)
            line((9, 11.5), (9, 13.1))
        case .paused:
            arc(0, 360)
            ctx.setLineWidth(2.1)
            line((7, 6.4), (7, 11.6))
            line((11, 6.4), (11, 11.6))
        case .limited:
            ctx.move(to: CGPoint(x: 7.7, y: 3.1))
            ctx.addQuadCurve(to: CGPoint(x: 10.3, y: 3.1), control: CGPoint(x: 9, y: 0.7))
            ctx.addLine(to: CGPoint(x: 16.3, y: 13.7))
            ctx.addQuadCurve(to: CGPoint(x: 15, y: 15.8), control: CGPoint(x: 17.5, y: 15.8))
            ctx.addLine(to: CGPoint(x: 3, y: 15.8))
            ctx.addQuadCurve(to: CGPoint(x: 1.7, y: 13.7), control: CGPoint(x: 0.5, y: 15.8))
            ctx.closePath()
            ctx.strokePath()
            exclamation(y: 6.65)
        case .off:
            shield()
            ctx.setBlendMode(.clear)
            ctx.setLineWidth(4.1)
            line((1.7, 1.7), (16.3, 16.3))
            ctx.setBlendMode(.normal)
            ctx.setLineWidth(1.8)
            line((1.7, 1.7), (16.3, 16.3))
        case .idle:
            arc(0, 360)
            for x: CGFloat in [5.5, 9, 12.5] { dot(x, 9, 1) }
        }
    }
}
