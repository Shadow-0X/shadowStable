import AppKit
import Testing
@testable import ShadowStable

@Suite("Menu bar artwork")
@MainActor
struct StatusBarGlyphTests {
    typealias State = StatusBarController.StatusButtonVisualState

    @Test("All states have distinct transparent silhouettes at both display scales", arguments: [false, true])
    func silhouettes(dark: Bool) throws {
        let states: [State] = [.verdict(.ready), .monitorOnlyClear, .checking, .paused, .limited,
                               .verdict(.caution), .verdict(.blocked), .triggeredWithoutGate, .guardTripped, .idle, .off]
        var masks: [Int: Set<Data>] = [:]
        for state in states {
            let image = state.menuBarImage(dark: dark)
            #expect(!image.isTemplate)
            #expect(image.size == NSSize(width: 18, height: 18))
            #expect(image.representations.map(\.pixelsWide).sorted() == [18, 36])
            for rep in image.representations {
                let bitmap = try #require(rep as? NSBitmapImageRep)
                let side = bitmap.pixelsWide
                #expect(bitmap.hasAlpha && bitmap.pixelsHigh == side && bitmap.size == image.size)
                var mask = Data()
                var greenPixels = 0
                for y in 0..<side {
                    for x in 0..<side {
                        let color = try #require(bitmap.colorAt(x: x, y: y)?.usingColorSpace(.sRGB))
                        mask.append(color.alphaComponent >= 0.5 ? 1 : 0)
                        if color.alphaComponent >= 0.5 && color.greenComponent - color.redComponent > 0.3 &&
                            color.greenComponent - color.blueComponent > 0.12 {
                            greenPixels += 1
                        }
                    }
                }
                let coverage = Double(mask.filter { $0 != 0 }.count) / Double(mask.count)
                #expect((0.08...0.45).contains(coverage))
                #expect([0, side - 1, mask.count - side, mask.count - 1].allSatisfy { mask[$0] == 0 })
                #expect((greenPixels > 0) == (state == .verdict(.ready) || state == .monitorOnlyClear))
                masks[side, default: []].insert(mask)
            }
        }
        #expect(masks[18]?.count == states.count)
        #expect(masks[36]?.count == states.count)
    }
}
