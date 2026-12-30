import Foundation
import Testing
@testable import ShadowStable

// Literal expectations are independent of the catalogs and of the renderer.
func expectedTranslation(_ hans: String, _ hant: String, _ ru: String, _ en: String) -> String {
    switch L10n.language {
    case .simplifiedChinese: hans
    case .traditionalChinese: hant
    case .russian: ru
    case .english: en
    }
}

@Suite("Offline localization")
struct LocalizationTests {
    @Test("Use the first supported language, respect script overrides and fall back to English")
    func languageOrder() {
        typealias Language = L10n.Language
        #expect(Language.preferred(in: ["fr-CA", "ru-RU", "en"]) == .russian)
        #expect(Language.preferred(in: ["en-GB", "ru"]) == .english)
        #expect(Language.preferred(in: ["zh", "en"]) == .simplifiedChinese)
        #expect(Language.preferred(in: ["zh-SG"]) == .simplifiedChinese)
        #expect(Language.preferred(in: ["zh-Hans-HK"]) == .simplifiedChinese)
        #expect(Language.preferred(in: ["zh-Hant-CN"]) == .traditionalChinese)
        for id in ["zh-TW", "zh-HK", "zh-MO"] {
            #expect(Language.preferred(in: [id]) == .traditionalChinese)
        }
        #expect(Language.preferred(in: ["de-DE", "fr"]) == .english)
        #expect(Language.preferred(in: []) == .english)
    }

    @Test("All four independent tables have matching keys and positional fields")
    func catalogs() throws {
        let base = L10n.table(for: .english)
        #expect(base.keys.filter { $0.hasPrefix("probe.") && $0.hasSuffix(".title") }.count == 22)
        #expect(Set(L10n.Language.allCases.map(\.rawValue)) == ["zh-Hans", "zh-Hant", "ru", "en"])
        let field = /\{([0-9]+)\}/
        for language in L10n.Language.allCases {
            let table = L10n.table(for: language)
            #expect(Set(table.keys) == Set(base.keys), "\(language.rawValue)")
            for (key, original) in base {
                let value = try #require(table[key], "\(language.rawValue) \(key)")
                let indices = value.matches(of: field).compactMap { Int($0.1) }.sorted()
                let expected = original.matches(of: field).compactMap { Int($0.1) }.sorted()
                #expect(indices == expected, "\(language.rawValue) \(key)")
                #expect(Set(indices) == Set(0..<Set(indices).count), "\(key)")
                let rendered = L10n.render(value, indices.map { "arg\($0)" })
                #expect(!rendered.isEmpty && rendered != key, "\(language.rawValue) \(key)")
                #expect(!rendered.contains("{") && !rendered.contains("}"), "\(language.rawValue) \(key)")
                if language == .english || language == .russian {
                    // Script_Extensions=Han also matches the shared middle dot in “A · B”.
                    let containsChinese = value.contains(/[\p{Script=Han}，、；。：（）]/)
                    #expect(!containsChinese, "\(language.rawValue) \(key)")
                }
            }
        }
    }

    @Test("Action labels do not look truncated in any supported language")
    func actionLabels() throws {
        let keys = [
            "ai.preview", "ai.save", "alerts.manage", "guard.pick", "guard.test",
            "history.editMenu", "menu.force", "menu.pause", "ui.history.clear",
            "ui.history.export", "ui.history.viewNote", "ui.menu.manage", "ui.pause",
            "ui.settings.addTarget", "ui.settings.edit", "ui.settings.force",
            "ui.settings.manage", "ui.settings.pause", "updates.check", "updates.later", "updates.skip",
            "updates.download", "upgrade.browser", "about.title", "receipts.title"
        ]
        for language in L10n.Language.allCases {
            let table = L10n.table(for: language)
            for key in keys {
                let label = try #require(table[key]).trimmingCharacters(in: .whitespacesAndNewlines)
                #expect(!label.hasSuffix("…") && !label.hasSuffix("..."), "\(language.rawValue) \(key)")
            }
        }
    }

    @Test("Localized prompts, summaries and filenames retain all arguments")
    func examples() throws {
        let examples: [(L10n.Language, String, String, String)] = [
            (.simplifiedChinese, "IP 历史记录", "未保存", "出口地区"),
            (.traditionalChinese, "IP 歷史記錄", "未儲存", "出口地區"),
            (.russian, "История IP", "Несохранённые", "Регион"),
            (.english, "IP History", "Unsaved", "Region")
        ]
        for (language, tab, loss, region) in examples {
            let table = L10n.table(for: language)
            #expect(table["tab.history"] == tab)
            let appName = "Example %s {1} / 测试"
            let warning = L10n.render(try #require(table["guard.confirmWarning"]), [appName])
            #expect(warning.contains(appName) && warning.contains("SIGKILL") && warning.contains(loss))
            let message = L10n.render(try #require(table["stability.regionHint"]), ["ZZ", "US/JP"])
            #expect(message.contains(region) && message.contains("ZZ") && message.contains("US/JP"))
            let filename = L10n.render(try #require(table["export.jsonName"]), ["20261224_0815"])
            #expect(filename.hasSuffix("_20261224_0815.json"))
            let counts = L10n.render(try #require(table["diagnostics.counts"]), [12, 3, 4, 5])
            #expect(["12", "3", "4", "5"].allSatisfy { counts.contains($0) })
        }
        #expect(L10n.render("{1} → {0}", ["{1}%@", "%2$d"]) == "%2$d → {1}%@")
        #expect(L10n.text("tab.history") == expectedTranslation("IP 历史记录", "IP 歷史記錄", "История IP", "IP History"))
    }

    @Test("Guard labels require selected targets, an effective rule and a running monitor")
    func guardPresentation() {
        let now = Date(timeIntervalSince1970: 100)
        var settings = AppSettings()
        func status(running: Bool = true) -> GuardPresentation {
            GuardPresentation(settings, monitorRunning: running, now: now)
        }
        #expect(status() == .off)
        settings.autoKillOnAnomalyEnabled = true
        #expect(status() == .monitoring)
        #expect(status(running: false) == .onDemand)
        settings.passiveMonitoringEnabled = false
        #expect(status() == .onDemand)
        #expect(status().warning == expectedTranslation(
            "无持续监测 · 按需检查仍可强关", "無持續監測 · 按需檢查仍可強制結束",
            "Нет постоянного мониторинга · Проверка по запросу может закрыть приложение", "No continuous monitoring · On-demand checks can force quit apps"
        ))
        #expect(status().trippedMenuWarning == expectedTranslation(
            "仅按需检查", "僅按需檢查", "Проверки по запросу", "On-demand checks only"
        ))
        settings.killOnBlockedVerdict = false
        #expect(status() == .noRules)
        #expect(status().warning == expectedTranslation(
            "熔断未生效 · 无可执行规则", "熔斷未生效 · 無可執行的規則",
            "Защита не действует · Нет применимых правил", "Protection inactive · No applicable rules"
        ))
        settings.passiveMonitoringEnabled = true
        settings.allowedCountryCodes = ["JP"]
        #expect(status() == .monitoring)
        settings.killOnBaselineMismatch = false
        #expect(status() == .noRules)
        settings.killOnNetworkUnreachable = true
        #expect(status() == .monitoring)
        settings.guardTargetApps = []
        #expect(status() == .noTargets)
        settings.guardPausedUntil = now.addingTimeInterval(60)
        #expect(status() == .paused(now.addingTimeInterval(60)))
        settings.guardPausedUntil = now
        #expect(status() == .noTargets)
    }

    @Test("Force quit confirmation explains the risk when background monitoring is off")
    func guardConfirmation() {
        var settings = AppSettings(passiveMonitoringEnabled: false)
        let warning = GuardPresentation.enableMessage(for: settings)
        let onDemand = expectedTranslation("按需检查", "按需檢查", "по запросу", "on demand")
        #expect(warning.contains(onDemand))
        #expect(warning.contains("SIGKILL"))
        #expect(warning.contains(expectedTranslation("未保存", "未儲存", "Несохранённые", "Unsaved")))
        settings.passiveMonitoringEnabled = true
        let regular = GuardPresentation.enableMessage(for: settings)
        #expect(!regular.contains(onDemand))
        #expect(warning.hasPrefix(regular))
    }

    @Test("Immediate results report signal delivery, without claiming a process exited")
    func guardSignalMessages() throws {
        let examples: [(L10n.Language, String, String)] = [
            (.simplifiedChinese, "已发送 SIGKILL：Example", "发送失败：Other"),
            (.traditionalChinese, "已傳送 SIGKILL：Example", "傳送失敗：Other"),
            (.russian, "SIGKILL отправлен: Example", "Ошибка отправки: Other"),
            (.english, "SIGKILL sent to Example", "Failed to send to Other")
        ]
        for (language, sent, failed) in examples {
            let table = L10n.table(for: language)
            for key in ["event.closed", "note.closed", "notice.closed", "overview.force"] {
                let message = L10n.render(try #require(table[key]), ["Example"])
                #expect(message == sent, "\(language.rawValue) \(key)")
            }
            let partial = L10n.render(try #require(table["event.partial"]), ["Example", "Other"])
            #expect(partial == "\(sent) · \(failed)")
            let last = L10n.render(try #require(table["guard.lastPartial"]), ["12:00", "Example", "Other"])
            #expect(last.hasSuffix(partial))
            let subtitle = L10n.render(try #require(table["notice.notClosed"]), ["Other"])
            #expect(subtitle == failed)
            for key in ["notice.done", "notice.terminated", "notice.responded", "notice.partial", "event.quitManually"] {
                #expect(table[key]?.contains("SIGKILL") == true, "\(language.rawValue) \(key)")
            }
        }
    }

    @Test("Guard timing belongs to one action and distinguishes unconfirmed exits from send failures")
    func guardObservationSummary() throws {
        let id = UUID()
        var observation = GuardObservation(
            actionID: id, trigger: .passiveNetworkChange, decisionMS: 13, signalMS: 24, exitMS: nil,
            sentCount: 3, failedCount: 1, confirmedCount: 1, finished: false
        )
        #expect(L10n.guardObservation(nil, for: id) == nil)
        #expect(L10n.guardObservation(observation, for: UUID()) == nil)
        let decision = expectedTranslation(
            "从触发检查起累计 → 判定 13 毫秒", "從觸發檢查起累計 → 判定 13 毫秒",
            "С момента запуска проверки → решение: 13 мс", "Time since check was triggered → decision at 13 ms"
        )
        let signal = expectedTranslation(
            "首次发信号 24 毫秒", "首次傳送訊號 24 毫秒", "первый сигнал: 24 мс", "first signal at 24 ms"
        )
        let counts = expectedTranslation(
            "进程数 · 已发送 3 · 发送失败 1 · 已确认退出 1", "程序數 · 已傳送 3 · 傳送失敗 1 · 已確認結束 1",
            "Процессы · сигнал отправлен: 3 · ошибка отправки: 1 · выход подтверждён: 1",
            "Processes · signal sent: 3 · send failed: 1 · exit confirmed: 1"
        )
        let pending = expectedTranslation("等待确认 2", "等待確認 2", "ожидают подтверждения: 2", "awaiting confirmation: 2")
        let unknown = expectedTranslation("退出未确认 2", "結束未確認 2", "выход не подтверждён: 2", "exit unconfirmed: 2")
        #expect(L10n.guardObservation(observation, for: id) == "\(decision) → \(signal)\n\(counts) · \(pending)")
        observation.finished = true
        #expect(L10n.guardObservation(observation, for: id) == "\(decision) → \(signal)\n\(counts) · \(unknown)")

        observation.confirmedCount = 3
        observation.exitMS = 58
        let exit = expectedTranslation(
            "确认退出 58 毫秒（3 个进程）", "確認結束 58 毫秒（3 個程序）",
            "выход подтверждён: 58 мс (процессов: 3)", "exit confirmed at 58 ms (processes: 3)"
        )
        let completed = try #require(L10n.guardObservation(observation, for: id))
        #expect(completed.hasPrefix("\(decision) → \(signal) → \(exit)\n"))
        #expect(!completed.contains(unknown) && !completed.contains(pending))

        let failed = GuardObservation(
            actionID: id, trigger: .passiveWake, decisionMS: 13, signalMS: nil, exitMS: nil,
            sentCount: 0, failedCount: 2, confirmedCount: 0, finished: true
        )
        let failures = expectedTranslation(
            "进程数 · 已发送 0 · 发送失败 2 · 已确认退出 0", "程序數 · 已傳送 0 · 傳送失敗 2 · 已確認結束 0",
            "Процессы · сигнал отправлен: 0 · ошибка отправки: 2 · выход подтверждён: 0",
            "Processes · signal sent: 0 · send failed: 2 · exit confirmed: 0"
        )
        #expect(L10n.guardObservation(failed, for: id) == "\(decision)\n\(failures)")
    }

    @Test("CSV labels follow the selected language while JSON fields and notes stay literal")
    func exportFormats() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let store = HistoryStore(baseDirectory: root)
        let note = "Проверка 100% {0} · 用户输入"
        let entry = IPHistoryEntry(
            trigger: .manualClick, ipv4: "203.0.113.8", verdict: .ready,
            matchesBaseline: true, ipChangedFromPrevious: true, note: note
        )
        let csv = await store.exportCSVString(entries: [entry])
        let header = expectedTranslation(
            "时间,触发方式,IPv4,IPv6,ASN,运营商/组织", "時間,觸發方式,IPv4,IPv6,ASN,電信業者/組織",
            "Время,Событие,IPv4,IPv6,ASN,Провайдер / организация", "Time,Trigger,IPv4,IPv6,ASN,ISP / organization"
        )
        #expect(csv.hasPrefix("\u{FEFF}\(header),"))
        let flags = expectedTranslation("一致,是", "一致,是", "Совпадает,Да", "Match,Yes")
        #expect(csv.contains(",\(L10n.text("history.note")),\(L10n.text("review.failedHosts")),\(L10n.text("review.title"))\r\n"))
        #expect(csv.hasSuffix(",\(flags),\(note),,\r\n"))

        let json = try await store.exportJSON(entries: [entry])
        let rows = try #require(JSONSerialization.jsonObject(with: json) as? [[String: Any]])
        let row = try #require(rows.first)
        #expect(row["trigger"] as? String == entry.trigger.rawValue)
        #expect(row["verdict"] as? String == entry.verdict.rawValue)
        #expect(row["note"] as? String == note)
        #expect(row["ipChangedFromPrevious"] as? Bool == true)
    }
}
