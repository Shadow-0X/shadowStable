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

    private static let serviceLabels: [(source: String, label: String)] = [
        (ProbeConstants.claudeAPIHost, "Claude API"),
        (ProbeConstants.claudeWebsiteHost, text("service.website")),
        (ProbeConstants.claudeConsoleHost, text("service.console")),
        (GuardTargetApp.claudeDesktopID, "Claude Desktop"),
        (providerName, "Claude")
    ]

    static func serviceText(_ text: String) -> String {
        guard text.range(of: providerName, options: .caseInsensitive) != nil else { return text }
        return serviceLabels.reduce(text) { value, pair in
            value.replacingOccurrences(of: pair.source, with: pair.label, options: .caseInsensitive)
        }
    }

    // Only the note editor needs source ranges. Match whole machine identifiers before the shorter name.
    private static let noteNames = try! NSRegularExpression(
        pattern: serviceLabels.map { NSRegularExpression.escapedPattern(for: $0.source) }.joined(separator: "|"),
        options: .caseInsensitive
    )

    /// Apply one text-field edit while keeping the exact stored spelling of untouched service names.
    static func editingNote(_ source: String, visibleText: String) -> String {
        let previous = serviceText(source)
        guard previous != source else { return visibleText }
        guard previous != visibleText else { return source }

        let before = previous.utf16.count
        let after = visibleText.utf16.count
        var prefix = zip(previous.utf16, visibleText.utf16).lazy.prefix { $0 == $1 }.count
        var suffix = zip(previous.utf16.reversed(), visibleText.utf16.reversed()).lazy.prefix { $0 == $1 }.count
        // A literal label and a stored name may look identical. Anchor the longer unchanged
        // side first so deleting one occurrence cannot restore it over the other.
        if prefix >= suffix {
            suffix = min(suffix, after - prefix)
        } else {
            prefix = min(prefix, after - suffix)
        }

        let original = source as NSString
        let result = NSMutableString(string: visibleText)
        let matches = noteNames.matches(in: source, range: NSRange(location: 0, length: original.length))
        var offset = before - original.length
        for match in matches.reversed() {
            let raw = original.substring(with: match.range)
            let length = serviceText(raw).utf16.count
            offset -= length - match.range.length
            let start = match.range.location + offset
            if start + length <= prefix {
                result.replaceCharacters(in: NSRange(location: start, length: length), with: raw)
            } else if start >= before - suffix {
                result.replaceCharacters(in: NSRange(location: start + after - before, length: length), with: raw)
            }
        }
        return result as String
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
