import AppKit

@main
@MainActor
struct ShadowStableAppMain {
    static func main() {
        let app = NSApplication.shared
        let probeService = StabilityProbeService()
        let delegate = AppDelegate(
            quickProbe: probeService,
            stabilityProbe: probeService
        )
        app.delegate = delegate
        withExtendedLifetime(delegate) {
            app.run()
        }
    }
}
