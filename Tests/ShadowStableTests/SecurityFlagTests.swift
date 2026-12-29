import Foundation
import Testing
@testable import ShadowStable

@Suite("Risk flag presentation and stored evidence")
struct SecurityFlagTests {
    private func report(_ checks: [CheckItemResult]) -> StabilityReport {
        let snapshot = IPSnapshot(ipv4: "203.0.113.10", riskScore: 100, riskLabel: "Excellent (100/100)")
        let evaluation = VerdictEvaluator.evaluate(
            checks: checks, snapshot: snapshot, matchesBaseline: true, ipChangedFromPrevious: false
        )
        return StabilityReport(
            trigger: .manualClick, snapshot: snapshot, checks: checks, overallVerdict: evaluation.verdict,
            summary: evaluation.summary, ipChangedFromPrevious: false, matchesBaseline: true, durationMs: 2
        )
    }

    @Test("A full fallback score cannot verify missing flags or imply any hit")
    @MainActor
    func incomplete() throws {
        let secondary = IPRiskInfo(trustScore: 100, isProxy: false, source: "secondary")
        let check = RiskConsensusEvaluator.evaluateSecurityFlags(consensus: .init(proxyCheck: secondary, blackboxIsProxy: false))
        let result = report([check])
        let menu = StatusBarController.MenuAlerts(report: result, rules: [:])
        let partial = L10n.text("flags.partial")
        #expect(check.status == .warn && check.securityFlags == .incomplete)
        #expect(result.overallVerdict == .caution && menu.verdict == .caution)
        #expect(menu.trustText(result.snapshot) == L10n.text("trust.score", 100))
        #expect(menu.additionalFlagLine == nil)
        let note = try #require(result.automaticDiagnosticNote())
        let entry = result.toHistoryEntry(note: note)
        #expect(entry.matches(searchQuery: partial))
        #expect(!entry.matches(searchQuery: "VPN"))
        for text in [menu.summaryLine?.text, entry.flagSummary, note, result.summary, check.displayTitle + check.displayValue] {
            let visible = try #require(text)
            #expect(visible.contains(partial))
            #expect(!visible.contains("VPN") && !visible.contains("Tor") && !visible.contains(L10n.text("flags.type.abuse")))
        }
        let clean = RiskConsensusEvaluator.evaluateSecurityFlags(consensus: .init(primary: IPRiskInfo(
            isVPN: false, isProxy: false, isTor: false, isCrawler: false, isAbuser: false, source: "primary"
        )))
        let passed = report([clean])
        #expect(clean.status == .pass && clean.securityFlags == .clear)
        #expect(StatusBarController.MenuAlerts(report: passed, rules: [:]).summaryLine == nil)
        #expect(passed.toHistoryEntry().flagSummary == L10n.text("flags.clean"))
    }

    @Test("Only confirmed types appear, once each. Existing severities still drive the guard")
    @MainActor
    func actualHits() throws {
        var settings = AppSettings.default
        settings.autoKillOnAnomalyEnabled = true
        settings.killOnBlockedVerdict = true
        let vpn = IPRiskInfo(isVPN: true, source: "primary")
        let warning = RiskConsensusEvaluator.evaluateSecurityFlags(consensus: .init(primary: vpn))
        let caution = report([warning])
        #expect(warning.securityFlags == .matched([.vpn]))
        #expect(warning.displayValue == L10n.text("flags.matched", "VPN"))
        #expect(warning.status == .warn && caution.overallVerdict == .caution)
        #expect(GuardPolicyEvaluator.triggerReason(for: caution, settings: settings) == nil)
        let abuser = IPRiskInfo(isAbuser: true, source: "primary")
        let abuse = RiskConsensusEvaluator.evaluateSecurityFlags(consensus: .init(primary: abuser))
        #expect(abuse.displayValue == L10n.text("flags.matched", L10n.text("flags.type.abuse")))
        #expect(!abuse.displayValue.contains("VPN"))
        let secondary = IPRiskInfo(isVPN: true, isProxy: true, isTor: true, isCrawler: true, source: "secondary")
        let combined = RiskConsensusEvaluator.evaluateSecurityFlags(
            consensus: .init(primary: abuser, proxyCheck: secondary, blackboxIsProxy: true)
        )
        #expect(combined.securityFlags == .matched([.abuser, .tor, .vpn, .proxy, .crawler]))
        let result = report([combined])
        #expect(combined.status == .fail && result.overallVerdict == .blocked)
        #expect(GuardPolicyEvaluator.triggerReason(for: result, settings: settings) != nil)
        let text = combined.displayValue
        #expect(result.summary.contains(text))
        #expect(result.automaticDiagnosticNote()?.contains(text) == true)
        let rule = CheckAlertRule(warn: .mute)
        let blocked = StatusBarController.MenuAlerts(report: result, rules: [combined.id: rule])
        #expect(blocked.summaryLine?.text.contains(text) == true)
        #expect(blocked.verdict == .blocked && blocked.mutedCount == 0)
        let muted = StatusBarController.MenuAlerts(report: result, rules: [combined.id: .init(fail: .mute)])
        #expect(muted.summaryLine == nil && muted.additionalFlagLine == nil)
        #expect(result.toHistoryEntry().flagSummary == text)
        #expect(GuardPolicyEvaluator.triggerReason(for: result, settings: settings) != nil)
    }

    @Test("A third alert or unrelated failure never hides or upgrades incomplete verification")
    @MainActor
    func combinedAlerts() {
        let missing = RiskConsensusEvaluator.evaluateSecurityFlags(consensus: .init())
        let a = CheckItemResult(id: "a", category: .reputation, title: "First", status: .warn, value: "")
        let b = CheckItemResult(id: "b", category: .reputation, title: "Second", status: .warn, value: "")
        let fail = CheckItemResult(id: "c", category: .reputation, title: "Failure", status: .fail, value: "")
        for checks in [[a, missing], [missing, a], [a, b, missing], [missing, fail], [fail, missing]] {
            let result = report(checks)
            let menu = StatusBarController.MenuAlerts(report: result, rules: [:])
            #expect(menu.verdict == result.overallVerdict)
            #expect(menu.summaryLine?.text.contains(missing.displayValue) == false)
            #expect(menu.additionalFlagLine?.text.contains(missing.displayValue) == true)
            #expect(menu.additionalFlagLine?.symbol == "exclamationmark.triangle.fill")
            #expect(result.toHistoryEntry().flagSummary == missing.displayValue)
            let ignored = StatusBarController.MenuAlerts(report: result, rules: [missing.id: .init(warn: .mute)])
            #expect(ignored.additionalFlagLine == nil && ignored.mutedCount == 1)
        }
        let only = StatusBarController.MenuAlerts(report: report([missing]), rules: [missing.id: .init(warn: .mute)])
        #expect(only.trustText(report([missing]).snapshot) == L10n.text("trust.score", 100))
        #expect(only.verdict == .ready && only.summaryLine == nil && only.additionalFlagLine == nil)
    }

    @Test("Structured evidence survives note edits, reload, search and export")
    func history() async throws {
        let flag = RiskConsensusEvaluator.evaluateSecurityFlags(consensus: .init(blackboxIsProxy: true))
        let result = report([flag])
        try await withTempDirectory { directory in
            let store = HistoryStore(baseDirectory: directory)
            let row = try await store.recordReport(result).entry
            #expect(row.securityFlags == .matched([.proxy]))
            let csv = await store.exportCSVString()
            #expect(csv.contains(flag.displayValue))
            _ = try await store.updateNote(for: row.id, note: "VPN?")
            let fresh = HistoryStore(baseDirectory: directory)
            let loaded = await fresh.loadAll()
            let item = try #require(loaded.history.first)
            #expect(item.note == "VPN?" && item.flagSummary == flag.displayValue)
            #expect(loaded.latestReport?.checks.first?.securityFlags == .matched([.proxy]))
            #expect(item.matches(searchQuery: L10n.text("flags.type.proxy")))
            _ = try await fresh.updateNote(for: row.id, note: nil)
            let data = try await fresh.exportJSON()
            let json = try #require(String(data: data, encoding: .utf8))
            #expect(json.contains("securityFlags") && json.contains("Proxy") && !json.contains("VPN?"))
        }
    }

    @Test("Old four-language records show only saved findings and preserve the original notes")
    @MainActor
    func legacy() throws {
        for language in L10n.Language.allCases {
            let table = L10n.table(for: language)
            let title = try #require(table["flags.legacyTitle"])
            let warning = try #require(table["note.warning"])
            let sep = try #require(table["list.separator"])
            let partial = try #require(table["flags.partial"])
            let hit = L10n.render(try #require(table["flags.warning"]), ["VPN / Proxy"])
            for value in [partial, hit] {
                let expected = value == partial ? SecurityFlagResult.incomplete : .matched([.vpn, .proxy])
                let old = CheckItemResult(id: "rep.security_flags", category: .reputation, title: title, status: .warn, value: value)
                let menu = StatusBarController.MenuAlerts(report: report([old]), rules: [:])
                #expect(menu.summaryLine?.text.contains(value) == true)
                #expect(menu.summaryLine?.text.contains(title) == false)
                for content in ["\(title)(\(value))\(sep)UDP(STUN)", "UDP(STUN)\(sep)\(title)(\(value))"] {
                    let note = L10n.render(warning, [content])
                    let original = IPHistoryEntry(trigger: .manualClick, ipv4: nil, verdict: .caution, note: note)
                    let data = try JSONEncoder().encode(original)
                    #expect(!String(decoding: data, as: UTF8.self).contains("securityFlags"))
                    let row = try JSONDecoder().decode(IPHistoryEntry.self, from: data)
                    #expect(row.securityFlags == nil && row.flagSummary == expected.summary)
                    #expect(row.note == note && row.previewNote?.contains(title) == false)
                    #expect(row.previewNote?.contains("UDP(STUN)") == true)
                    #expect(row.matches(searchQuery: "VPN") == (value == hit))
                    #expect(!row.matches(searchQuery: "Tor"))
                }
            }
            let failure = L10n.render(try #require(table["note.error"]), [title + ": source"])
            let blocked = IPHistoryEntry(trigger: .manualClick, ipv4: nil, verdict: .blocked, note: failure)
            #expect(blocked.flagSummary == L10n.text("flags.unrecorded"))
            for note in ["VPN / Tor", "my note \(title)(\(partial))", L10n.render(warning, ["\(title)(VPN?)"])] {
                let row = IPHistoryEntry(trigger: .manualClick, ipv4: nil, verdict: .caution, note: note)
                #expect(row.flagSummary == nil && row.previewNote == note)
            }
        }
    }
}
