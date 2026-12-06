import Foundation

/// Extensible adapter contract for deep router telemetry & Wi-Fi controls.
/// Implement this protocol in a new file under `Sources/Router/` to add support
/// for OpenWrt, UniFi, ASUS, TP-Link, or other gateway hardware.
protocol RouterProvider: Actor {
    nonisolated var providerName: String { get }
    var isLoggedIn: Bool { get }
    var currentHost: String? { get }

    func clearSession()
    func login(credentials: RouterCredentials) async throws
    func fetchDashboard(
        nicknames: [String: DeviceNicknameRecord],
        forceProbeStaInfo: Bool
    ) async throws -> DashboardBundle
    func applyWiFiSettings(
        draft: WiFiBandDraft,
        reason: String
    ) async throws -> (before: WiFiConfigSnapshot, after: WiFiBandSettings)
    func fetchSecurityAudit(bundle: DashboardBundle?, dnsConnected: Bool) async -> SecurityAuditReport
}

extension RouterClient: RouterProvider {
    nonisolated var providerName: String { "Nokia GPON (G-140W-F)" }
}

enum DetectedRouterKind: String, Sendable {
    case nokiaGPON = "Nokia GPON Gateway"
    case openWrt = "OpenWrt (LuCI)"
    case unifi = "Ubiquiti UniFi"
    case generic = "Generic Wi-Fi Router (Universal Mode)"
}

enum RouterDetector {
    static func classifyLoginPage(html: String, serverHeader: String = "") -> DetectedRouterKind {
        let lower = html.lowercased()
        let hdr = serverHeader.lowercased()
        if lower.contains("login.cgi") || (lower.contains("pubkey") && lower.contains("csrf_token")) || lower.contains("nokia") {
            return .nokiaGPON
        }
        if lower.contains("luci") || lower.contains("openwrt") || hdr.contains("uhttpd") {
            return .openWrt
        }
        if lower.contains("unifi") || lower.contains("ubnt") {
            return .unifi
        }
        return .generic
    }

    static func probeGateway(host: String) async -> DetectedRouterKind {
        let clean = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty,
              let url = URL(string: clean.contains("://") ? clean : "http://\(clean)/") else {
            return .generic
        }

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 2.0
        config.timeoutIntervalForResource = 2.5
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        do {
            let (data, response) = try await session.data(from: url)
            let http = response as? HTTPURLResponse
            let server = http?.value(forHTTPHeaderField: "Server") ?? ""
            let html = String(decoding: data.prefix(8192), as: UTF8.self)
            return classifyLoginPage(html: html, serverHeader: server)
        } catch {
            return .generic
        }
    }
}
