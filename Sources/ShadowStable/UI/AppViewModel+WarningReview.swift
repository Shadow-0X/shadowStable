import Foundation

extension WarningReviewNote {
    @MainActor var displayLine: String { L10n.text("review.line", UIFormatters.shortTime(at), summary) }
}

extension AppViewModel {
    func cancelWarningReview() {
        warningReviewTask?.cancel()
        warningReviewTask = nil
    }

    private struct ReviewContext {
        let id: UUID
        let ip: String
        let stamp: UInt64
        let trip: UInt64
        let start = ContinuousClock.now
    }

    func scheduleWarningReview(for report: StabilityReport, stamp: UInt64) {
        guard report.overallVerdict == .caution, !report.ipChangedFromPrevious, report.matchesBaseline != false,
              settings.passiveMonitoringEnabled, !isGuardPaused, !isGuardTripped, accepts(stamp),
              let ip = report.snapshot.ipv4, IPAddressValidator.isValidIPv4(ip),
              report.snapshot.mainSiteRetestIPv4.map({ $0 == ip }) ?? true,
              let probe = stabilityProbe as? any WarningRechecking else { return }
        let pending = WarningCheck.allCases.filter { kind in
            report.checks.contains { WarningCheck($0) == kind && settings.checkAlerts[$0.id]?.action(for: $0) != .mute }
        }
        guard !pending.isEmpty, !report.checks.contains(where: { $0.status == .fail }) else { return }
        cancelWarningReview()
        let context = ReviewContext(id: report.id, ip: ip, stamp: stamp, trip: passiveMonitor.revision.tripSequence)
        // One deadline per eligible item, both relative to the original full check.
        // No repeating timer, full-check queue or extra IP request.
        warningReviewTask = Task(priority: .utility) { [weak self, waitForReview] in
            defer {
                if !Task.isCancelled, self?.latestReport?.id == context.id { self?.warningReviewTask = nil }
            }
            for kind in pending {
                do { try await waitForReview(context.start + kind.delay) } catch { return }
                guard let self, !Task.isCancelled else { return }
                await self.review(kind, context: context, probe: probe)
            }
        }
    }

    private func currentWarning(_ kind: WarningCheck, _ context: ReviewContext) async -> CheckItemResult? {
        let status = await passiveMonitor.currentStatus()
        guard accepts(context.stamp), context.trip == passiveMonitor.revision.tripSequence,
              ContinuousClock.now - context.start < .seconds(60),
              !isGuardTripped, !isGuardPaused, pendingRiskDecisions == 0, !isChecking,
              settings.passiveMonitoringEnabled, status.isRunning, status.networkSatisfied, !status.isRechecking,
              let report = latestReport, report.id == context.id, restoredReportID != report.id,
              report.matchesBaseline != false, !report.ipChangedFromPrevious,
              settings.matchesAllowedBaseline(ip: context.ip) != false,
              let item = report.checks.first(where: { WarningCheck($0) == kind }),
              settings.checkAlerts[item.id]?.action(for: item) != .mute else { return nil }
        if status != passiveStatus { passiveStatus = status }
        guard currentIPv4 == context.ip else { return nil }
        return item
    }

    private func review(_ kind: WarningCheck, context: ReviewContext, probe: any WarningRechecking) async {
        guard let item = await currentWarning(kind, context) else { return }
        let origin = GuardCheckStart(.passiveIPChange)
        guard let result = await probe.recheckWarning(item, ipv4: context.ip,
                                                       ignoreStripe: settings.ignoreStripeDependencyWarning),
              result.id == item.id, await currentWarning(kind, context) != nil,
              let source = displayReport, source.id == context.id else { return }
        let updated = source.displayingReview(result)
        let note = WarningReviewNote(kind, result: result)
        if result.status == .fail {
            // Once confirmed, only the regular guard revision can revoke an in-flight action.
            // Opening the window may cancel a pending probe but must not cancel enforcement.
            warningReviewTask = nil
            await enforceReviewedFailure(updated, checkID: result.id, stamp: context.stamp, origin: origin)
            guard accepts(context.stamp), latestReport?.id == context.id else { return }
        }
        reviewedReport = updated
        warningNotes.append(note)
        notifyStatusBar()
        do {
            if let entries = try await historyStore.recordReview(note, for: context.id),
               !isShuttingDown, latestReport?.id == context.id {
                historyEntries = entries
            }
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }
}
