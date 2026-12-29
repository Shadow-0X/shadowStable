import Foundation

/// Authoritative endpoint lists, timeouts, and policy tables derived from `PROBE_SPEC.md`.
public enum ProbeConstants {
    private static func versionField(_ key: String, fallback: String) -> String {
        guard let raw = Bundle.main.infoDictionary?[key] as? String else { return fallback }
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return value.isEmpty ? fallback : value
    }

    public static let appVersion = versionField("CFBundleShortVersionString", fallback: "1.3.17")
    static let buildNumber = versionField("CFBundleVersion", fallback: "25")
    static let diagnosticVersion = "\(appVersion) (\(buildNumber))"

    public static let userAgent =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) shadowStable/\(appVersion)"

    /// 10 Claude-restricted regions (`CLAUDE_RESTRICTED_CC`).
    public static let restrictedCountryCodes: Set<String> = [
        "CN", "HK", "MO", "RU", "KP", "IR", "SY", "CU", "BY", "VE"
    ]

    /// Mainland China public DNS resolvers that should warn if configured locally.
    public static let mainlandPublicDNS: Set<String> = [
        "223.5.5.5",
        "223.6.6.6",
        "119.29.29.29",
        "114.114.114.114",
        "180.76.76.76"
    ]

    /// Quick-IP fallback chain (fastest 1-request endpoints, IPv4-validated).
    public struct QuickEndpoint: Sendable {
        public let label: String
        public let urlString: String
        public let isTrace: Bool
    }

    public static let quickIPEndpoints: [QuickEndpoint] = [
        QuickEndpoint(label: "1.1.1.1/cdn-cgi/trace", urlString: "https://1.1.1.1/cdn-cgi/trace", isTrace: true),
        QuickEndpoint(label: "1.0.0.1/cdn-cgi/trace", urlString: "https://1.0.0.1/cdn-cgi/trace", isTrace: true),
        QuickEndpoint(label: "claude.ai/cdn-cgi/trace", urlString: "https://claude.ai/cdn-cgi/trace", isTrace: true),
        QuickEndpoint(label: "ipv4.icanhazip.com", urlString: "https://ipv4.icanhazip.com", isTrace: false)
    ]

    static let claudeAPIHost = "api.anthropic.com"
    static let claudeWebsiteHost = "www.anthropic.com"
    static let claudeConsoleHost = "console.anthropic.com"

    /// 9 verified Cloudflare Trace endpoints for Claude exit + split-routing parity.
    public struct TraceTarget: Sendable {
        public let host: String
        public let urlString: String
        public let isCore: Bool
    }

    public static let claudeTraceTargets: [TraceTarget] = [
        TraceTarget(host: "claude.ai", urlString: "https://claude.ai/cdn-cgi/trace", isCore: true),
        TraceTarget(host: "claude.com", urlString: "https://claude.com/cdn-cgi/trace", isCore: false),
        TraceTarget(host: claudeWebsiteHost, urlString: "https://\(claudeWebsiteHost)/cdn-cgi/trace", isCore: false),
        TraceTarget(host: claudeAPIHost, urlString: "https://\(claudeAPIHost)/cdn-cgi/trace", isCore: true),
        TraceTarget(host: claudeConsoleHost, urlString: "https://\(claudeConsoleHost)/cdn-cgi/trace", isCore: false),
        TraceTarget(host: "platform.claude.com", urlString: "https://platform.claude.com/cdn-cgi/trace", isCore: false),
        TraceTarget(host: "code.claude.com", urlString: "https://code.claude.com/cdn-cgi/trace", isCore: false),
        TraceTarget(host: "challenges.cloudflare.com", urlString: "https://challenges.cloudflare.com/cdn-cgi/trace", isCore: true),
        TraceTarget(host: "hcaptcha.com", urlString: "https://hcaptcha.com/cdn-cgi/trace", isCore: false)
    ]

    /// 3 verified OpenAI / ChatGPT Cloudflare Trace anchors for cross-service egress parity.
    public static let openAITraceTargets: [TraceTarget] = [
        TraceTarget(host: "chatgpt.com", urlString: "https://chatgpt.com/cdn-cgi/trace", isCore: true),
        TraceTarget(host: "api.openai.com", urlString: "https://api.openai.com/cdn-cgi/trace", isCore: true),
        TraceTarget(host: "auth.openai.com", urlString: "https://auth.openai.com/cdn-cgi/trace", isCore: false)
    ]

    /// 3 verified Google / Gemini / AI Studio read-only `HEAD` reachability & region anchors.
    public static let googleAnchorTargets: [DependencyTarget] = [
        DependencyTarget(host: "gemini.google.com", urlString: "https://gemini.google.com/"),
        DependencyTarget(host: "aistudio.google.com", urlString: "https://aistudio.google.com/"),
        DependencyTarget(host: "generativelanguage.googleapis.com", urlString: "https://generativelanguage.googleapis.com/")
    ]

    /// 8 verified Claude auth/payment/telemetry dependencies.
    public struct DependencyTarget: Sendable, Equatable {
        public let host: String
        public let urlString: String
        public let isPayment: Bool

        public init(host: String, urlString: String, isPayment: Bool = false) {
            self.host = host
            self.urlString = urlString
            self.isPayment = isPayment
        }
    }

    public static let claudeDependencyTargets: [DependencyTarget] = [
        DependencyTarget(host: "statsigapi.net", urlString: "https://statsigapi.net/"),
        DependencyTarget(host: "api.statsig.com", urlString: "https://api.statsig.com/"),
        DependencyTarget(host: "js.stripe.com", urlString: "https://js.stripe.com/v3/", isPayment: true),
        DependencyTarget(host: "api.stripe.com", urlString: "https://api.stripe.com/", isPayment: true),
        DependencyTarget(host: "o1158394.ingest.sentry.io", urlString: "https://o1158394.ingest.sentry.io/"),
        DependencyTarget(host: "api.intercom.io", urlString: "https://api.intercom.io/"),
        DependencyTarget(host: "api.segment.io", urlString: "https://api.segment.io/"),
        DependencyTarget(host: "cdn.usefathom.com", urlString: "https://cdn.usefathom.com/")
    ]

    public static let ipv6LiteralTraceURL = "https://[2606:4700:4700::1111]/cdn-cgi/trace"
    public static let statusClaudeURL = "https://status.claude.com/api/v2/status.json"
    public static let statusNetCoffeeFallbackURL = "https://ip.net.coffee/claude/status.json"
    public static let ipInfoURL = "https://ipinfo.io/json"
    public static let ipPureInfoURL = "https://my.ippure.com/v1/info"
    public static let blackboxLookupBaseURL = "https://blackbox.ipinfo.app/lookup/"
    public static let cnDirectPrimaryURL = "https://myip.ipip.net"
    public static let cnDirectFallbackURL = "https://2026.ip138.com/"

    public static let stunServers: [(host: String, port: UInt16)] = [
        ("stun.l.google.com", 19302),
        ("stun1.l.google.com", 19302)
    ]

    /// Explicitly excluded process names (idle system helpers and self).
    /// Note: Conflict detection uses strict exact-name matching against `conflictingProxyProcessNames`,
    /// never fuzzy substring matching, so unrelated third-party apps are never falsely flagged.
    public static let excludedProcessNames: Set<String> = [
        "clash-verge-service",
        "shadowstable"
    ]

    /// Exact lowercase executable basenames (or `.app/Contents/MacOS/<name>`) for conflicting proxy/VPN tools.
    public static let conflictingProxyProcessNames: Set<String> = [
        // Clash / Mihomo family
        "clash-verge", "verge-mihomo", "mihomo", "clash", "clash-meta",
        "clashx", "clashx pro", "clashx meta", "flclash", "flclashcore",
        "mihomo party", "clash party", "clash-nyanpasu",
        // Surge / Stash / Sing-box / V2Ray family
        "surge", "stash", "sing-box", "xray", "v2ray", "v2rayu", "v2rayn",
        "hiddify", "shadowrocket", "loon", "nekoray", "nekobox",
        "naive", "trojan", "hysteria", "tuic", "ss-local", "shadowsocksx-ng",
        // VPN / MITM / packet proxy family
        "cloudflarewarp", "warp-svc", "proxyman", "charles",
        "mitmproxy", "mitmdump", "proxifier", "privoxy", "tinyproxy"
    ]

    /// Mesh/tunnel daemons that count as active conflicts ONLY when accompanied by
    /// an active IPv4 TUN interface (`!activeTUNs.isEmpty`).
    public static let conditionalTunnelProcessNames: Set<String> = [
        "tailscaled", "wireguard-go"
    ]

    /// PTR keywords suggestive of datacenter / cloud / VPS infrastructure.
    public static let datacenterPTRKeywords: [String] = [
        "amazonaws", "googleusercontent", "digitalocean", "vultr", "linode",
        "hetzner", "ovh", "choopa", "contabo", "datacamp", "leaseweb",
        "cloud", "vps", "dedicated", "hosting", "datacenter"
    ]
}
