import Foundation

enum L10n {
    enum Language: String, CaseIterable, Sendable {
        case english = "en"
        case simplifiedChinese = "zh-Hans"
        case traditionalChinese = "zh-Hant"
        case russian = "ru"

        static func preferred(in identifiers: [String]) -> Self {
            for identifier in identifiers {
                let language = Locale.Language(identifier: identifier)
                switch language.languageCode?.identifier {
                case "zh":
                    return language.script?.identifier == "Hant" ? .traditionalChinese : .simplifiedChinese
                case "ru": return .russian
                case "en": return .english
                default: continue
                }
            }
            return .english
        }
    }

    // Saved reports can contain old provider labels, endpoint names and bundle IDs.
    // Resolve these only for presentation. Matching and network requests use the original values.
    private static let providerName = String(ProbeConstants.claudeAPIHost.split(separator: ".")[1])

    static func serviceText(_ text: String) -> String {
        guard text.range(of: providerName, options: .caseInsensitive) != nil else { return text }
        return text
            .replacingOccurrences(of: ProbeConstants.claudeAPIHost, with: "Claude API", options: .caseInsensitive)
            .replacingOccurrences(of: ProbeConstants.claudeWebsiteHost, with: Self.text("service.website"), options: .caseInsensitive)
            .replacingOccurrences(of: ProbeConstants.claudeConsoleHost, with: Self.text("service.console"), options: .caseInsensitive)
            .replacingOccurrences(of: GuardTargetApp.claudeDesktopID, with: "Claude Desktop", options: .caseInsensitive)
            .replacingOccurrences(of: providerName, with: "Claude", options: .caseInsensitive)
    }

    // The standalone app contains its own lproj folders. Never initialize SwiftPM's
    // generated Bundle.module there: its default search paths include the build tree.
    static let resourceRoot: URL = {
        #if SWIFT_PACKAGE
        if Bundle.main.bundleURL.pathExtension != "app" {
            return Bundle.module.resourceURL ?? Bundle.module.bundleURL
        }
        #endif
        return Bundle.main.resourceURL ?? Bundle.main.bundleURL
    }()

    static let language = Language.preferred(in: Locale.preferredLanguages)
    static let locale = Locale(identifier: language.rawValue)
    private static let fallback = table(for: .english)
    private static let current = language == .english ? fallback : table(for: language)

    /// Stable built-in identifiers only. Stored reports may contain untrusted strings.
    static let checkIDs = Set(fallback.keys.compactMap { key -> String? in
        guard key.hasPrefix("probe."), key.hasSuffix(".title") else { return nil }
        return String(key.dropFirst("probe.".count).dropLast(".title".count))
    })

    // Read exactly one table so a missing translation can't be masked by
    // Foundation's automatic bundle fallback. Some SwiftPM versions lowercase lproj names.
    static func table(for language: Language, at root: URL = resourceRoot) -> [String: String] {
        for name in [language.rawValue, language.rawValue.lowercased()] {
            let url = root.appending(path: "\(name).lproj/Localizable.strings")
            if let data = try? Data(contentsOf: url),
               let values = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: String] {
                return values
            }
        }
        return [:]
    }

    static func text(_ key: String, _ arguments: any CustomStringConvertible...) -> String {
        render(current[key] ?? fallback[key] ?? key, arguments)
    }

    static func guardObservation(_ observation: GuardObservation?, for actionID: UUID) -> String? {
        guard let observation, observation.actionID == actionID else { return nil }

        // A network-change trigger can also be an initial check. Use the common
        // check origin, and never infer a missing phase from another timestamp.
        var stages = [L10n.text("observation.decision", observation.decisionMS)]
        if let signal = observation.signalMS {
            stages.append(L10n.text("observation.signal", signal))
        }
        if let exit = observation.exitMS {
            stages.append(L10n.text("observation.exit", exit, observation.confirmedCount))
        }
        var counts = L10n.text(
            "observation.counts", observation.sentCount, observation.failedCount, observation.confirmedCount
        )
        let remaining = observation.sentCount - observation.confirmedCount
        if remaining > 0 {
            let status = observation.finished
                ? L10n.text("observation.unconfirmed", remaining)
                : L10n.text("observation.pending", remaining)
            counts += " · " + status
        }
        return stages.joined(separator: " → ") + "\n" + counts
    }

    // Numbered fields allow reordering. Values are inserted once, never
    // interpreted as format strings or scanned for further substitutions.
    static func render(_ template: String, _ arguments: [any CustomStringConvertible]) -> String {
        guard !arguments.isEmpty else { return template }
        return template.replacing(/\{([0-9]+)\}/) { match in
            guard let index = Int(match.1), arguments.indices.contains(index) else {
                return String(match.0)
            }
            return arguments[index].description
        }
    }
}
