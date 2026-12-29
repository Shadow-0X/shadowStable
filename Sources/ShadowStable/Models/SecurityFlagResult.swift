import Foundation

/// The result reported by the flag sources, independent of the numeric trust score.
/// The check's existing status remains the only severity used by alert and guard rules.
public enum SecurityFlagResult: Codable, Sendable, Hashable {
    case incomplete
    case clear
    case matched([Flag])

    public enum Flag: String, Codable, Sendable, Hashable {
        case vpn = "VPN"
        case proxy = "Proxy"
        case tor = "Tor"
        case abuser = "Abuser"
        case crawler = "Crawler"

        var displayName: String {
            switch self {
            case .vpn, .tor: rawValue
            case .proxy: L10n.text("flags.type.proxy")
            case .abuser: L10n.text("flags.type.abuse")
            case .crawler: L10n.text("flags.type.crawler")
            }
        }
    }

    var summary: String {
        switch self {
        case .incomplete: L10n.text("flags.partial")
        case .clear: L10n.text("flags.clean")
        case .matched(let flags):
            L10n.text("flags.matched", flags.map(\.displayName).joined(separator: " / "))
        }
    }
}

extension IPHistoryEntry {
    var flagSummary: String? { securityFlags?.summary ?? legacyFlagNote?.summary }

    /// Old notes are editable. Only shorten a complete, recognized automatic fragment
    /// for the row preview. Keep the original text for editing, export and storage.
    var previewNote: String? {
        guard let note, let legacy = legacyFlagNote else { return displayNote }
        return L10n.serviceText(note.replacingCharacters(in: legacy.range, with: legacy.summary))
    }

    private var legacyFlagNote: (summary: String, range: Range<String.Index>)? {
        guard securityFlags == nil, guardActionID == nil, verdict != .ready,
              let note, note.count <= 220, note.contains("VPN"), note.contains("Tor") else { return nil }
        for format in LegacyFlagFormat.all {
            if let result = format.read(note, verdict: verdict) { return result }
        }
        return nil
    }
}

/// Through build 23 history kept only the first two warning values. A blocked
/// record could contain just the source detail, which cannot identify the hits.
private struct LegacyFlagFormat {
    let title: String
    let warning: String
    let error: String
    let separator: String
    let details: String
    let partial: String
    let match: String

    static let all: [Self] = L10n.Language.allCases.compactMap { language in
        let table = L10n.table(for: language)
        guard let title = table["flags.legacyTitle"], let warning = table["note.warning"],
              let error = table["note.error"], let separator = table["list.separator"],
              let details = table["list.details"], let partial = table["flags.partial"],
              let match = table["flags.warning"] else { return nil }
        return Self(title: title, warning: L10n.render(warning, [""]), error: L10n.render(error, [""]),
                    separator: separator, details: details, partial: partial, match: L10n.render(match, [""]))
    }

    func read(_ note: String, verdict: OverallVerdict) -> (String, Range<String.Index>)? {
        let prefix = verdict == .caution ? warning : error
        guard let start = note.range(of: prefix),
              start.lowerBound == note.startIndex || note[..<start.lowerBound].hasSuffix(" · "),
              let label = note.range(of: title, range: start.upperBound..<note.endIndex) else { return nil }
        let previous = note[start.upperBound..<label.lowerBound]
        guard previous.isEmpty || previous.hasSuffix(verdict == .caution ? separator : details) else { return nil }
        let tail = note[label.upperBound...]
        if verdict == .blocked, tail.hasPrefix(": ") {
            return (L10n.text("flags.unrecorded"), label)
        }
        guard verdict == .caution, tail.first == "(", let end = tail.firstIndex(of: ")") else { return nil }
        let after = note.index(after: end)
        guard after == note.endIndex || note[after...].hasPrefix(separator) else { return nil }
        let value = tail[tail.index(after: tail.startIndex)..<end]
        let range = label.lowerBound..<after
        if value == partial { return (SecurityFlagResult.incomplete.summary, range) }
        guard value.hasPrefix(match) else { return nil }
        let codes = value.dropFirst(match.count).components(separatedBy: " / ")
        let flags = codes.compactMap(SecurityFlagResult.Flag.init(rawValue:))
        guard flags.count == codes.count, Set(flags).count == flags.count,
              flags.allSatisfy({ [.vpn, .proxy, .crawler].contains($0) }) else { return nil }
        return (SecurityFlagResult.matched(flags).summary, range)
    }
}
