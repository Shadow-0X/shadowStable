import SwiftUI

/// A check sweeps until completion. Changes of state get a single highlight.
/// Neither animation drives redraws of the static paths.
struct ShieldArtwork: View {
    let symbol: String
    let alarm: Bool
    let subdued: Bool
    let checking: Bool
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduced
    @Environment(\.accessibilityReduceTransparency) private var opaque
    @Environment(\.controlActiveState) private var active

    var body: some View {
        GeometryReader { bounds in
            let scale = min(bounds.size.width / 390, bounds.size.height / 224)
            let center = CGPoint(x: bounds.size.width - 150 * scale, y: bounds.size.height / 2 - 4 * scale)
            ZStack(alignment: .topLeading) {
                Canvas { context, _ in
                    context.translateBy(x: center.x, y: center.y)
                    context.scaleBy(x: scale, y: scale)
                    drawField(in: &context)
                    context.concatenate(CGAffineTransform(a: 0.94, b: -0.066, c: 0, d: 0.96, tx: 0, ty: 0))
                    drawShield(in: &context)
                }
                .id(symbol)
                .transition(.opacity)
                .animation(reduced ? nil : .easeOut(duration: 0.2), value: symbol)
                if checking && !reduced && active != .inactive {
                    Reflection().frame(width: 128 * scale, height: 156 * scale)
                        .mask(ShieldMask()).position(center)
                }
                if !checking && !reduced && active != .inactive {
                    Color.clear.frame(width: 128 * scale, height: 156 * scale)
                        .keyframeAnimator(initialValue: CGFloat(-36), trigger: symbol) { content, offset in
                            content.overlay(alignment: .top) {
                                LinearGradient(colors: [.clear, .white.opacity(0.30), .clear],
                                               startPoint: .top, endPoint: .bottom)
                                    .frame(height: 30).offset(y: offset)
                            }
                        } keyframes: { _ in
                            MoveKeyframe(-36)
                            LinearKeyframe(160 * scale, duration: 0.48)
                        }
                        .mask(ShieldMask()).position(center)
                }
                Image(systemName: symbol)
                    .font(.system(size: 46 * scale, weight: .medium))
                    .foregroundStyle(scheme == .dark ? (alarm ? Color.ink(0xffdfbd, 0xffdfbd) : .white) : edge)
                    .shadow(color: edge.opacity(opaque ? 0 : 0.5), radius: 9 * scale)
                    .position(x: center.x, y: center.y - 4 * scale)
            }
        }
        .accessibilityHidden(true)
        .allowsHitTesting(false)
    }

    private var edge: Color {
        if alarm { return .ink(0xcf3f30, 0xff654d) }
        return subdued ? .ink(0x566a87, 0x92afce) : .ink(0x3481ff, 0x378bff)
    }

    private var glow: Color {
        if alarm { return .ink(0xff7548, 0xff7862) }
        return subdued ? .ink(0x7c9aba, 0x9ab8de) : .ink(0x0abab0, 0x4ae4df)
    }

    private func drawField(in context: inout GraphicsContext) {
        if !opaque {
            let halo = Gradient(colors: [glow.opacity(0.32), edge.opacity(0.11), edge.opacity(0)])
            context.fill(Path(CGRect(x: -240, y: -170, width: 470, height: 340)),
                         with: .radialGradient(halo, center: .zero, startRadius: 6, endRadius: 193))
            let wave = Gradient(colors: [.clear, edge.opacity(0.15), glow.opacity(0.39), edge.opacity(0.10)])
            for i in 0...25 {
                let t = CGFloat(i) / 25
                let k = sin(.pi * t)
                let y = 149 * t - 76
                let p = CGPoint(x: -57, y: 1 + (t - 0.5) * 24)
                let control = CGPoint(x: -148, y: -13 - 112 * k + t * 36)
                var line = Path()
                line.move(to: CGPoint(x: -248, y: y))
                line.addCurve(to: p, control1: CGPoint(x: -176, y: y + 34 * k), control2: control)
                line.addCurve(to: CGPoint(x: 169, y: -73 + t * 140),
                              control1: CGPoint(x: p.x * 2 - control.x, y: p.y * 2 - control.y),
                              control2: CGPoint(x: 69, y: 102 - 157 * t))
                context.stroke(line, with: .linearGradient(wave, startPoint: CGPoint(x: -245, y: 0),
                                                           endPoint: CGPoint(x: 155, y: 0)), lineWidth: 0.72)
            }
        }

        context.translateBy(x: -7, y: 4)
        let orbit = Path(ellipseIn: CGRect(x: -97, y: -97, width: 194, height: 194))
        context.stroke(orbit, with: .color(edge.opacity(0.25)), lineWidth: 0.8)
        var ticks = Path()
        for index in 0..<96 {
            let a = CGFloat(index) * .pi / 48
            let inner: CGFloat = index % 8 == 0 ? 101 : 104
            ticks.move(to: CGPoint(x: inner * cos(a), y: inner * sin(a)))
            ticks.addLine(to: CGPoint(x: 106 * cos(a), y: 106 * sin(a)))
        }
        context.stroke(ticks, with: .color(glow.opacity(0.55)), lineWidth: 0.7)
        for angle in [CGFloat(3.46), CGFloat(0.84)] {
            var arc = Path()
            arc.addArc(center: .zero, radius: 97, startAngle: .radians(angle - 0.54),
                       endAngle: .radians(angle), clockwise: false)
            context.stroke(arc, with: .color(glow.opacity(0.68)), lineWidth: 1)
            let dot = CGRect(x: cos(angle) * 97 - 2.6, y: sin(angle) * 97 - 2.6, width: 5.2, height: 5.2)
            context.fill(Path(ellipseIn: dot), with: .color(alarm ? glow : edge))
        }
        context.translateBy(x: 7, y: -4)
    }

    private func drawShield(in context: inout GraphicsContext) {
        let outline = ShieldMask.outline
        let light = scheme == .light
        let glint = alarm ? Color.ink(0xffe5ca, 0xffdfbd) : .ink(0xb6feff, 0xb7fff6)
        let rim = Gradient(colors: [glow, glint, edge, glow, edge, glint, glow])
        let border = GraphicsContext.Shading.linearGradient(rim, startPoint: CGPoint(x: -72, y: -62),
                                                            endPoint: CGPoint(x: 62, y: 65))
        if !opaque {
            var lightPass = context
            lightPass.addFilter(.shadow(color: edge.opacity(0.75), radius: 10))
            lightPass.stroke(outline, with: .color(glow), lineWidth: 2)
            for i in (1...11).reversed() {
                let offset = CGAffineTransform(translationX: -CGFloat(i), y: CGFloat(i) * 0.68)
                var layer = context
                layer.opacity = 0.85 - Double(i) * 0.051
                layer.stroke(outline.applying(offset), with: border, lineWidth: 2.2)
            }
        }
        let base: Color = light ? .white : .ssNavigation
        let face = Gradient(colors: [base, edge.opacity(light ? 0.28 : 0.44),
                                     base, glow.opacity(light ? 0.27 : 0.4), base])
        let from = CGPoint(x: -63, y: -60), to = CGPoint(x: 58, y: 59)
        context.fill(outline, with: .color(base))
        context.fill(outline, with: .linearGradient(face, startPoint: from, endPoint: to))
        if !opaque {
            var pane = context
            pane.clip(to: outline)
            var highlight = Path()
            highlight.addLines([CGPoint(x: -80, y: -96), CGPoint(x: 80, y: -96),
                                CGPoint(x: 80, y: -76), CGPoint(x: -80, y: 23)])
            pane.fill(highlight, with: .color(.white.opacity(light ? 0.15 : 0.09)))
        }
        context.stroke(outline, with: border, lineWidth: 2.1)
        context.stroke(outline.applying(.init(scaleX: 0.89, y: 0.9)),
                       with: .color((light ? edge : glint).opacity(0.62)), lineWidth: 0.9)
    }
}

private struct ShieldMask: Shape {
    static var outline: Path {
        var shield = Path()
        shield.move(to: CGPoint(x: 0, y: -82))
        shield.addCurve(to: CGPoint(x: 69, y: -58), control1: CGPoint(x: 22, y: -68), control2: CGPoint(x: 47, y: -62))
        shield.addCurve(to: CGPoint(x: 0, y: 84), control1: CGPoint(x: 72, y: 10), control2: CGPoint(x: 57, y: 51))
        shield.addCurve(to: CGPoint(x: -69, y: -58), control1: CGPoint(x: -57, y: 51), control2: CGPoint(x: -72, y: 10))
        shield.addCurve(to: CGPoint(x: 0, y: -82), control1: CGPoint(x: -47, y: -62), control2: CGPoint(x: -22, y: -68))
        return shield
    }

    func path(in rect: CGRect) -> Path {
        Self.outline.applying(CGAffineTransform(translationX: rect.midX, y: rect.midY)
            .scaledBy(x: rect.width / 138, y: rect.height / 166))
    }
}

private struct Reflection: View {
    private var sweep = State(initialValue: false)
    var body: some View {
        GeometryReader { geometry in
            LinearGradient(colors: [.clear, .white.opacity(0.56), .clear], startPoint: .top, endPoint: .bottom)
                .frame(height: 30)
                .offset(y: sweep.wrappedValue ? geometry.size.height : -30)
                .onAppear {
                    withAnimation(.easeInOut(duration: 1.55).repeatForever(autoreverses: false)) { sweep.wrappedValue = true }
                }
        }
    }
}
