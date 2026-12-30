import Foundation

// MARK: - Pure Layered Dependency Check Evaluator (Core vs Stripe Payment)

public enum DependencyCheckEvaluator {
    /// Evaluates `claude.dependencies` with clear layering between Core auth/telemetry (6 domains)
    /// and Stripe payment domains (`js.stripe.com` / `api.stripe.com`).
    ///
    /// - Default (`ignoreStripeDependencyWarning == false`): Stripe blocking stays `.warn` (never hidden).
    /// - Opt-in (`ignoreStripeDependencyWarning == true`): ONLY when core domains are 100% healthy AND
    ///   every failed domain is Stripe, downgrades to `.info`.
    public static func evaluate(
        results: [StabilityProbeService.DependencyProbeOutcome],
        ignoreStripeDependencyWarning: Bool
    ) -> CheckItemResult {
        let healthy = results.filter(\.isHealthy)
        let coreResults = results.filter { !$0.target.isPayment }
        let stripeResults = results.filter { $0.target.isPayment }

        // Counts alone cannot establish that every configured core service was checked.
        let expected = ProbeConstants.claudeDependencyTargets
        let complete = results.count == expected.count && expected.allSatisfy { target in
            results.contains { $0.target == target }
        }
        let coreHealthy = coreResults.filter(\.isHealthy)
        let coreFailed = coreResults.filter { !$0.isHealthy }
        let stripeHealthy = stripeResults.filter(\.isHealthy)
        let stripeFailed = stripeResults.filter { !$0.isHealthy }

        let avgLatency: Int? = {
            let msList = healthy.compactMap(\.latencyMs)
            guard !msList.isEmpty else { return nil }
            return msList.reduce(0, +) / msList.count
        }()

        let coreDetail: String = {
            if coreFailed.isEmpty {
                let list = coreHealthy.map { "\($0.target.host)(\($0.statusCode ?? 0))" }.joined(separator: ", ")
                return L10n.text("dependency.coreOK", coreHealthy.count, coreResults.count, list)
            }
            let list = coreFailed.map { "\($0.target.host)(\($0.errorDescription ?? L10n.text("probe.failed")))" }.joined(separator: ", ")
            return L10n.text("dependency.coreError", coreHealthy.count, coreResults.count, list)
        }()

        let stripeDetail: String = {
            if stripeFailed.isEmpty {
                let list = stripeHealthy.map { "\($0.target.host)(\($0.statusCode ?? 0))" }.joined(separator: ", ")
                return L10n.text("dependency.stripeOK", stripeHealthy.count, stripeResults.count, list)
            }
            let list = stripeFailed.map { "\($0.target.host)(\($0.errorDescription ?? L10n.text("probe.failed")))" }.joined(separator: ", ")
            return L10n.text("dependency.stripeError", stripeHealthy.count, stripeResults.count, list)
        }()

        let layeredDetail = L10n.text("probe.pair", coreDetail, stripeDetail)

        let paymentOnly = complete && coreFailed.isEmpty && !stripeFailed.isEmpty
        let status: CheckStatus
        if !complete {
            status = healthy.isEmpty && !results.isEmpty ? .fail : .warn
        } else if coreFailed.isEmpty && stripeFailed.isEmpty {
            status = .pass
        } else if healthy.isEmpty {
            status = .fail
        } else if paymentOnly && ignoreStripeDependencyWarning {
            status = .info
        } else {
            status = .warn
        }

        // The collapsed row and history need the same evidence as the expanded detail.
        // A single failed payment host must not be reported as a complete Stripe outage.
        let counts = L10n.text("dependency.counts", coreHealthy.count, coreResults.count,
                               stripeHealthy.count, stripeResults.count)
        var item = CheckItemResult(
            id: "claude.dependencies",
            category: .claudeReachability,
            title: L10n.text("probe.claude.dependencies.title"),
            status: status,
            value: status == .info ? L10n.text("dependency.ignored", counts) : counts,
            detail: status == .info ? L10n.text("dependency.chat", layeredDetail) : layeredDetail,
            latencyMs: avgLatency,
            evidence: paymentOnly ? .paymentOnly : (status == .pass ? nil : .coreIncomplete)
        )
        if complete && !coreFailed.isEmpty {
            item.dependencyReadings = Dictionary(uniqueKeysWithValues: results.map { ($0.target.host, $0.reading) })
        }
        return item
    }
}
