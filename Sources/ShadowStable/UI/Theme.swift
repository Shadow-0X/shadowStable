import AppKit
import Foundation
import SwiftUI

// Use the installed bundle artwork for product identity. The menu bar button
// continues to represent the current protection state.
struct ApplicationMark: View {
    let size: CGFloat

    private static var artwork: NSImage { NSApp.applicationIconImage }

    var body: some View {
        Image(nsImage: Self.artwork)
            .resizable()
            .interpolation(.high)
            .scaledToFit()
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }

    static func menuIcon() -> NSImage? {
        // Mutating NSApp's shared image would change its size in other views.
        let icon = artwork.copy() as? NSImage
        icon?.size = NSSize(width: 18, height: 18)
        return icon
    }
}

// MARK: - App Navigation Tabs

public enum AppTab: String, CaseIterable, Identifiable, Hashable, Sendable {
    case overview, history, targets, rules, settings

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .overview: L10n.text("ui.home")
        case .history: L10n.text("ui.history")
        case .targets: L10n.text("ui.targets")
        case .rules: L10n.text("ui.rules")
        case .settings: L10n.text("ui.settings")
        }
    }

    public var symbolName: String {
        switch self {
        case .overview: "checkmark.shield"
        case .history: "clock.arrow.circlepath"
        case .targets: "square.grid.2x2"
        case .rules: "slider.horizontal.3"
        case .settings: "gearshape"
        }
    }
}

private struct WorkbenchInset: EnvironmentKey {
    static let defaultValue: CGFloat = 30
}

private struct WorkbenchPreview: EnvironmentKey {
    static let defaultValue = false
}

extension EnvironmentValues {
    var workbenchInset: CGFloat {
        get { self[WorkbenchInset.self] }
        set { self[WorkbenchInset.self] = newValue }
    }

    var workbenchPreview: Bool {
        get { self[WorkbenchPreview.self] }
        set { self[WorkbenchPreview.self] = newValue }
    }
}

extension Color {
    static func ink(_ light: UInt32, _ dark: UInt32) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let value = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: CGFloat(value >> 16) / 255,
                           green: CGFloat((value >> 8) & 255) / 255,
                           blue: CGFloat(value & 255) / 255, alpha: 1)
        })
    }

    static let ssBackground = ink(0xf9fbfe, 0x151c27)
    static let ssNavigation = ink(0xe8eef5, 0x101722)
    static let ssSurface = ink(0xffffff, 0x1a2330)
    static let ssPrimary = ink(0x101f33, 0xf2f6fc)
    static let ssSecondary = ink(0x45576d, 0xb5c1d1)
    static let ssMuted = ink(0x50627a, 0x9fadc2)
    static let ssAccent = ink(0x075d9f, 0x7ed6ff)
    static let ssAction = ink(0x0067b7, 0x95ddff)
    static let ssOnAction = ink(0xffffff, 0x06253c)
    static let ssButton = ink(0xffffff, 0x293341)
    static let ssSelection = ink(0xd3e3f3, 0x24394d)
    static let ssRisk = ink(0xb73424, 0xff897b)
    static let ssWarning = ink(0x925308, 0xffc17b)
    static let ssOK = ink(0x08715b, 0x6bdfc3)
    static let ssLine = Color(nsColor: NSColor(name: nil) { appearance in
        switch appearance.bestMatch(from: [.accessibilityHighContrastDarkAqua, .accessibilityHighContrastAqua, .darkAqua, .aqua]) {
        case .accessibilityHighContrastDarkAqua, .accessibilityHighContrastAqua: .secondaryLabelColor
        case .darkAqua: NSColor(srgbRed: 44 / 255, green: 53 / 255, blue: 66 / 255, alpha: 1)
        default: NSColor(srgbRed: 221 / 255, green: 227 / 255, blue: 235 / 255, alpha: 1)
        }
    })
}

// MARK: - History Filter Mode

public enum HistoryFilterMode: String, CaseIterable, Identifiable, Hashable, Sendable {
    case all
    case activeOnly
    case passiveOnly
    case changedOnly

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .all:
            return L10n.text("filter.all")
        case .activeOnly:
            return L10n.text("filter.active")
        case .passiveOnly:
            return L10n.text("filter.passive")
        case .changedOnly:
            return L10n.text("filter.changed")
        }
    }
}

// MARK: - Toast Feedback

public struct ToastMessage: Equatable, Identifiable, Sendable {
    public enum Style: Equatable, Sendable {
        case info
        case success
        case warning
        case error

        var color: Color {
            switch self {
            case .info:
                return .accentColor
            case .success:
                return Color.ssOK
            case .warning:
                return Color.ssWarning
            case .error:
                return Color.ssRisk
            }
        }

        var symbolName: String {
            switch self {
            case .info:
                return "info.circle.fill"
            case .success:
                return "checkmark.circle.fill"
            case .warning:
                return "exclamationmark.triangle.fill"
            case .error:
                return "xmark.circle.fill"
            }
        }
    }

    public let id: UUID
    public let text: String
    public let style: Style

    public init(id: UUID = UUID(), text: String, style: Style = .info) {
        self.id = id
        self.text = text
        self.style = style
    }
}

// MARK: - Semantic Visual Styling

extension OverallVerdict {
    var accentColor: Color {
        switch self {
        case .ready:
            return Color.ssOK
        case .caution:
            return Color.ssWarning
        case .blocked:
            return Color.ssRisk
        }
    }
}

extension CheckStatus {
    var color: Color {
        switch self {
        case .pass:
            return Color.ssOK
        case .warn:
            return Color.ssWarning
        case .fail:
            return Color.ssRisk
        case .info:
            return Color.ssAccent
        }
    }

    var symbolName: String {
        switch self {
        case .pass:
            return "checkmark.circle.fill"
        case .warn:
            return "exclamationmark.triangle.fill"
        case .fail:
            return "xmark.octagon.fill"
        case .info:
            return "info.circle.fill"
        }
    }
}

extension RecordTrigger {
    var badgeColor: Color {
        switch self {
        case .appOpen:
            return Color.ssAccent
        case .manualClick:
            return Color(nsColor: .systemTeal)
        case .passiveIPChange:
            return Color(nsColor: .systemPurple)
        case .passiveNetworkChange:
            return Color(nsColor: .systemIndigo)
        case .passiveWake:
            return Color(nsColor: .systemCyan)
        case .launchGate:
            return Color.ssRisk
        }
    }
}

// MARK: - Trust Score & Formatting Utilities

public enum UIFormatters {
    @MainActor
    private static let fullTimestampFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = L10n.locale
        formatter.timeZone = .current
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter
    }()

    @MainActor
    private static let shortTimeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = L10n.locale
        formatter.timeZone = .current
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()

    @MainActor
    private static let hourMinuteFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = L10n.locale
        formatter.timeZone = .current
        formatter.dateFormat = "HH:mm"
        return formatter
    }()

    @MainActor
    private static let shortDateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = L10n.locale
        formatter.timeZone = .current
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter
    }()

    @MainActor
    private static let fileTimestampFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .current
        formatter.dateFormat = "yyyyMMdd_HHmm"
        return formatter
    }()

    @MainActor
    public static func fullTimestamp(_ date: Date) -> String {
        fullTimestampFormatter.string(from: date)
    }

    @MainActor
    public static func shortDate(_ date: Date) -> String {
        shortDateFormatter.string(from: date)
    }

    @MainActor
    public static func shortTime(_ date: Date) -> String {
        shortTimeFormatter.string(from: date)
    }

    @MainActor
    public static func shortHourMinute(_ date: Date) -> String {
        hourMinuteFormatter.string(from: date)
    }

    @MainActor
    public static func fileTimestamp(_ date: Date = Date()) -> String {
        fileTimestampFormatter.string(from: date)
    }

    public static func durationText(_ durationMs: Int) -> String {
        if durationMs < 1000 {
            return "\(durationMs) ms"
        }
        return String(format: "%.1f s", locale: L10n.locale, Double(durationMs) / 1000.0)
    }

    public static func trustScoreColor(_ score: Double?) -> Color {
        guard let score else { return .secondary }
        if score >= 80 {
            return Color.ssOK
        } else if score >= 50 {
            return Color.ssWarning
        } else {
            return Color.ssRisk
        }
    }

    public static func trustScoreDisplayText(score: Double?, label: String?) -> String? {
        if let label, !label.isEmpty {
            return label
        }
        if let score {
            let rounded = Int(score.rounded())
            return L10n.text("trust.score", rounded)
        }
        return nil
    }

    public static func isValidIPv4(_ value: String) -> Bool {
        IPAddressValidator.isValidIPv4(value)
    }
}

// MARK: - Reusable Native macOS Components

struct StatusPill: View {
    let status: CheckStatus

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: status.symbolName)
                .font(.system(size: 10, weight: .semibold))
            Text(status.displayName)
                .font(.system(size: 11, weight: .semibold))
        }
        .foregroundStyle(status.color)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(status.color.opacity(0.13), in: Capsule())
    }
}

struct TagChip: View {
    let text: String
    var symbol: String? = nil
    var tint: Color = .secondary
    var monospaced: Bool = false

    var body: some View {
        HStack(spacing: 4) {
            if let symbol {
                Image(systemName: symbol)
                    .font(.system(size: 10, weight: .medium))
            }
            Text(text)
                .font(
                    monospaced
                        ? .system(size: 11, weight: .medium, design: .monospaced)
                        : .system(size: 11, weight: .medium)
                )
                .fixedSize(horizontal: false, vertical: true)
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 3.5)
        .background(tint.opacity(0.11), in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(tint.opacity(0.18), lineWidth: 0.5)
        )
    }
}

struct SurfaceCard<Content: View>: View {
    var padding: CGFloat = 16
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color.ssSurface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.ssLine, lineWidth: 0.75)
            )
    }
}

/// Wrapping horizontal flow layout for metadata chips so badges never truncate at min window width.
struct FlowLayout: Layout {
    var horizontalSpacing: CGFloat = 7
    var verticalSpacing: CGFloat = 6

    private func measuredSize(of subview: LayoutSubview, width: CGFloat) -> CGSize {
        let ideal = subview.sizeThatFits(.unspecified)
        guard ideal.width > width else { return ideal }
        return subview.sizeThatFits(ProposedViewSize(width: width, height: nil))
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var currentX: CGFloat = 0
        var currentY: CGFloat = 0
        var rowHeight: CGFloat = 0
        var usedWidth: CGFloat = 0

        for subview in subviews {
            let size = measuredSize(of: subview, width: maxWidth)
            if currentX > 0 && currentX + size.width > maxWidth {
                currentX = 0
                currentY += rowHeight + verticalSpacing
                rowHeight = 0
            }
            usedWidth = max(usedWidth, currentX + size.width)
            rowHeight = max(rowHeight, size.height)
            currentX += size.width + horizontalSpacing
        }

        let totalHeight = currentY + rowHeight
        return CGSize(
            width: maxWidth.isFinite ? maxWidth : usedWidth,
            height: totalHeight
        )
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var currentX = bounds.minX
        var currentY = bounds.minY
        var rowHeight: CGFloat = 0

        for subview in subviews {
            let size = measuredSize(of: subview, width: bounds.width)
            if currentX > bounds.minX && currentX + size.width > bounds.maxX {
                currentX = bounds.minX
                currentY += rowHeight + verticalSpacing
                rowHeight = 0
            }
            subview.place(
                at: CGPoint(x: currentX, y: currentY),
                proposal: ProposedViewSize(width: min(size.width, bounds.width), height: size.height)
            )
            rowHeight = max(rowHeight, size.height)
            currentX += size.width + horizontalSpacing
        }
    }
}
