import Foundation

enum SecuritySeverity: String, Codable, Comparable, Sendable {
    case critical = "Critical"
    case warning = "Warning"
    case info = "Info"
    case good = "Good"

    private var rank: Int {
        switch self {
        case .critical: return 3
        case .warning: return 2
        case .info: return 1
        case .good: return 0
        }
    }

    static func < (lhs: SecuritySeverity, rhs: SecuritySeverity) -> Bool {
        lhs.rank < rhs.rank
    }
}

struct SecurityAuditFinding: Identifiable, Sendable {
    let id: String
    let category: String
    let title: String
    let detail: String
    let recommendation: String
    let severity: SecuritySeverity
}

struct RouterMACFilterEntry: Identifiable, Sendable {
    let id: String
    let macAddress: String
    let target: String
    let enabled: Bool
}

struct RouterURLFilterEntry: Identifiable, Sendable {
    let id: String
    let pattern: String
    let mode: String
}

struct RedactedEndpointSchema: Identifiable, Sendable {
    let id: String
    let endpoint: String
    let reachable: Bool
    let durationMs: Int
    let jsVariables: [String: [String]]
    let formActions: [String]
    let inputNames: [String]
    let error: String?
}

struct SecurityAuditReport: Sendable {
    let generatedAt: Date
    let findings: [SecurityAuditFinding]
    let macFilterMode: String
    let macFilterRules: [RouterMACFilterEntry]
    let urlFilterMode: String
    let urlFilterRules: [RouterURLFilterEntry]
    let firewallSummary: String
    let remoteAccessSummary: String
    let routerDNSSummary: String
    let endpointSchemas: [RedactedEndpointSchema]

    var criticalCount: Int { findings.filter { $0.severity == .critical }.count }
    var warningCount: Int { findings.filter { $0.severity == .warning }.count }
    var goodCount: Int { findings.filter { $0.severity == .good }.count }

    var postureScore: Int {
        var score = 100
        score -= criticalCount * 22
        score -= warningCount * 10
        return max(10, min(100, score))
    }

    func redactedSchemaReportText() -> String {
        var lines: [String] = []
        lines.append("Nokia Router Security Schema Inspection (Redacted) — \(generatedAt.ISO8601Format())")
        lines.append("Summary: firewall=\(firewallSummary) | remoteAccess=\(remoteAccessSummary) | macFilter=\(macFilterMode) (\(macFilterRules.count) rules) | urlFilter=\(urlFilterMode) (\(urlFilterRules.count) rules) | dns=\(routerDNSSummary)")
        for schema in endpointSchemas {
            lines.append("\n[\(schema.endpoint)] reachable=\(schema.reachable) (\(schema.durationMs) ms)")
            if let err = schema.error {
                lines.append("  error: \(err)")
            }
            if !schema.formActions.isEmpty {
                lines.append("  formActions: \(schema.formActions.joined(separator: ", "))")
            }
            if !schema.inputNames.isEmpty {
                lines.append("  inputNames: \(schema.inputNames.joined(separator: ", "))")
            }
            for (varName, keys) in schema.jsVariables.sorted(by: { $0.key < $1.key }) {
                lines.append("  var \(varName): [\(keys.joined(separator: ", "))]")
            }
        }
        return lines.joined(separator: "\n")
    }
}

enum NokiaSecurityParser {
    private static let redactedKeys: Set<String> = [
        "csrf_token", "token", "nonce", "pubkey", "enckey", "enciv",
        "password", "passwd", "pwd", "wpakey", "presharedkey", "secret",
        "radius_pwd", "radius_pwd2", "account_key", "wepkey1"
    ]

    static func inspectSchema(endpoint: String, html: String, durationMs: Int) -> RedactedEndpointSchema {
        let jsVars = extractJSVariableKeys(from: html)
        let actions = extractMatches(pattern: #"<form[^>]*action\s*=\s*['"]([^'"]+)['"]"#, in: html)
        let rawInputs = extractMatches(pattern: #"<(?:input|select|textarea)[^>]*name\s*=\s*['"]([^'"]+)['"]"#, in: html)
        let safeInputs = Array(Set(rawInputs.filter { !redactedKeys.contains($0.lowercased()) })).sorted()

        return RedactedEndpointSchema(
            id: endpoint,
            endpoint: endpoint,
            reachable: true,
            durationMs: durationMs,
            jsVariables: jsVars,
            formActions: Array(Set(actions)).sorted(),
            inputNames: safeInputs,
            error: nil
        )
    }

    static func buildReport(
        bundle: DashboardBundle?,
        dnsConnected: Bool,
        pages: [(endpoint: String, html: String?, durationMs: Int, error: String?)]
    ) -> SecurityAuditReport {
        var findings: [SecurityAuditFinding] = []
        var schemas: [RedactedEndpointSchema] = []

        var pageHTMLByEndpoint: [String: String] = [:]
        for item in pages {
            if let html = item.html {
                pageHTMLByEndpoint[item.endpoint] = html
                schemas.append(inspectSchema(endpoint: item.endpoint, html: html, durationMs: item.durationMs))
            } else {
                schemas.append(RedactedEndpointSchema(
                    id: item.endpoint,
                    endpoint: item.endpoint,
                    reachable: false,
                    durationMs: item.durationMs,
                    jsVariables: [:],
                    formActions: [],
                    inputNames: [],
                    error: item.error
                ))
            }
        }

        // 1. Device Trust & Private MAC Check
        if let bundle {
            let active = bundle.devices.filter(\.isActive)
            let unrecognized = active.filter(\.isUnrecognized)
            let privateActive = active.filter(\.isPrivateMAC)

            if unrecognized.isEmpty {
                findings.append(SecurityAuditFinding(
                    id: "trust-ok",
                    category: "Devices",
                    title: "All \(active.count) Active Devices Are Trusted",
                    detail: "Every currently active device on your LAN/Wi-Fi is in your trusted baseline.",
                    recommendation: "Keep reviewing newly joined devices in the Devices tab.",
                    severity: .good
                ))
            } else {
                findings.append(SecurityAuditFinding(
                    id: "trust-unrecognized",
                    category: "Devices",
                    title: "\(unrecognized.count) Unrecognized Active Device\(unrecognized.count == 1 ? "" : "s") Detected",
                    detail: "Active devices not yet marked Trusted: \(unrecognized.prefix(4).map(\.displayName).joined(separator: ", "))\(unrecognized.count > 4 ? "..." : "").",
                    recommendation: "Open Devices to label and Trust known hardware, or block unknown MACs in your router MAC filter.",
                    severity: .warning
                ))
            }

            if !privateActive.isEmpty {
                findings.append(SecurityAuditFinding(
                    id: "private-mac-info",
                    category: "Devices",
                    title: "\(privateActive.count) Active Device\(privateActive.count == 1 ? " Uses" : "s Use") Private / Randomized MAC",
                    detail: "Apple/Android devices randomize MAC addresses per Wi-Fi network, which can create new unrecognized entries if Wi-Fi is forgotten/rejoined.",
                    recommendation: "On home family devices, consider disabling 'Private Wi-Fi Address' for your home SSID if you use strict MAC allowlisting.",
                    severity: .info
                ))
            }

            // 2. Wi-Fi Security & WPS Audit
            let bands = [bundle.band5, bundle.band24].compactMap { $0 }
            let wpsOnBands = bands.filter { $0.enabled && $0.wpsEnabled }
            if !wpsOnBands.isEmpty {
                findings.append(SecurityAuditFinding(
                    id: "wifi-wps",
                    category: "Wi-Fi",
                    title: "WPS Is Enabled on \(wpsOnBands.map { $0.band.rawValue }.joined(separator: " & "))",
                    detail: "Wi-Fi Protected Setup (WPS) increases exposure to PIN/push-button brute-force attacks on nearby radios.",
                    recommendation: "Disable WPS in your Nokia router's WLAN security page unless actively pairing a legacy printer.",
                    severity: .warning
                ))
            } else if !bands.isEmpty {
                findings.append(SecurityAuditFinding(
                    id: "wifi-wps-ok",
                    category: "Wi-Fi",
                    title: "WPS Disabled Across Active Wi-Fi Bands",
                    detail: "WPS PIN pairing is turned off on your active Wi-Fi radios.",
                    recommendation: "No action needed.",
                    severity: .good
                ))
            }

            let legacyCrypto = bands.filter { $0.enabled && $0.securityProfile != .wpa2AES }
            if !legacyCrypto.isEmpty {
                findings.append(SecurityAuditFinding(
                    id: "wifi-tkip",
                    category: "Wi-Fi",
                    title: "Mixed WPA/TKIP Mode Active on \(legacyCrypto.map { $0.band.rawValue }.joined(separator: " & "))",
                    detail: "Legacy TKIP compatibility lowers encryption strength and can limit 802.11n/ac link speeds.",
                    recommendation: "Switch Security Mode to 'WPA2-Personal (AES)' in the Wi-Fi Controls tab.",
                    severity: .warning
                ))
            } else if !bands.isEmpty {
                findings.append(SecurityAuditFinding(
                    id: "wifi-aes-ok",
                    category: "Wi-Fi",
                    title: "WPA2-Personal (AES) Enforced",
                    detail: "Active Wi-Fi bands use AES-CCMP encryption without legacy TKIP fallback.",
                    recommendation: "No action needed.",
                    severity: .good
                ))
            }

            let isolatedBands = bands.filter { $0.enabled && $0.isolationEnabled }
            if !isolatedBands.isEmpty {
                findings.append(SecurityAuditFinding(
                    id: "wifi-ap-isolation",
                    category: "Wi-Fi",
                    title: "AP / Client Isolation Active on \(isolatedBands.map { $0.band.rawValue }.joined(separator: " & "))",
                    detail: "Client Isolation blocks direct Wi-Fi communication to smart TVs, AirPlay speakers, and printers (useful for guest networks, disruptive for home casting).",
                    recommendation: "If you cannot connect your Mac to your TV, turn OFF AP / Client Isolation in Wi-Fi Controls.",
                    severity: .info
                ))
            }
        }

        // 3. Firewall Audit (firewall.cgi)
        var firewallSummary = "Unavailable"
        if let fwHTML = pageHTMLByEndpoint["firewall.cgi"] {
            let parsed = parseFirewall(from: fwHTML)
            firewallSummary = parsed.summary
            findings.append(parsed.finding)
        } else {
            findings.append(SecurityAuditFinding(
                id: "fw-unreached",
                category: "Router Firewall",
                title: "Firewall Status Not Checked Yet",
                detail: "Connect to your router and run Security Audit to inspect firewall.cgi.",
                recommendation: "Run Security Audit while logged into the router.",
                severity: .info
            ))
        }

        // 4. WAN Remote Admin Exposure Audit (access_control.cgi)
        var remoteSummary = "Unavailable"
        if let acHTML = pageHTMLByEndpoint["access_control.cgi"] {
            let parsed = parseAccessControl(from: acHTML)
            remoteSummary = parsed.summary
            findings.append(parsed.finding)
        }

        // 5. MAC Filter Audit (macfilter.cgi)
        var macMode = "Unavailable"
        var macRules: [RouterMACFilterEntry] = []
        if let mfHTML = pageHTMLByEndpoint["macfilter.cgi"] {
            let parsed = parseMACFilter(from: mfHTML)
            macMode = parsed.mode
            macRules = parsed.rules
            findings.append(parsed.finding)
        }

        // 6. Router DNS & HTTPS Site Protection Audit
        let rawDNS = bundle?.wanStatus.dnsServers ?? "—"
        let dnsHTML = pageHTMLByEndpoint["dns.cgi"]
        let parsedDNS = parseRouterDNS(wanDNS: rawDNS, dnsHTML: dnsHTML)
        let routerDNSSummary = parsedDNS.summary

        if dnsConnected {
            findings.append(SecurityAuditFinding(
                id: "dns-monitor-active",
                category: "Site & HTTPS Protection",
                title: "DNS Site Monitor & Blocker Connected",
                detail: "Router DNS: \(routerDNSSummary). Live per-device domain query logs and HTTPS site/app blocking are active.",
                recommendation: "Ensure your Nokia router LAN/WAN DNS points to your filtering resolver so all Wi-Fi devices are covered.",
                severity: .good
            ))
        } else {
            findings.append(SecurityAuditFinding(
                id: "dns-monitor-missing",
                category: "Site & HTTPS Protection",
                title: "No HTTPS Site Blocker / Query Monitor Connected",
                detail: "Router currently uses DNS: \(routerDNSSummary). Stock Nokia G-140W-F firmware does not support syslog or HTTPS URL filtering.",
                recommendation: "Connect NextDNS or AdGuard Home in the Site Activity tab and point router DNS to it for real per-device site history & HTTPS blocking.",
                severity: .warning
            ))
        }

        // 7. HTTP URL Filter Check (urlfilter.cgi)
        var urlMode = "Unavailable"
        var urlRules: [RouterURLFilterEntry] = []
        if let ufHTML = pageHTMLByEndpoint["urlfilter.cgi"] {
            let parsed = parseURLFilter(from: ufHTML)
            urlMode = parsed.mode
            urlRules = parsed.rules
            findings.append(SecurityAuditFinding(
                id: "urlfilter-limit",
                category: "Router URL Filter",
                title: "Nokia URL Filter: \(parsed.mode) (\(parsed.rules.count) rules) — HTTP Only",
                detail: "Nokia ONT URL filtering inspects plain HTTP (port 80) only and does NOT block HTTPS websites or mobile app domains.",
                recommendation: "Use NextDNS or AdGuard Home for reliable HTTPS website and app blocking.",
                severity: .info
            ))
        }

        let sortedFindings = findings.sorted { $0.severity > $1.severity }
        return SecurityAuditReport(
            generatedAt: Date(),
            findings: sortedFindings,
            macFilterMode: macMode,
            macFilterRules: macRules,
            urlFilterMode: urlMode,
            urlFilterRules: urlRules,
            firewallSummary: firewallSummary,
            remoteAccessSummary: remoteSummary,
            routerDNSSummary: routerDNSSummary,
            endpointSchemas: schemas
        )
    }

    // MARK: - Individual Endpoint Parsers (Resilient across Nokia ISP variants)

    private static func parseFirewall(from html: String) -> (summary: String, finding: SecurityAuditFinding) {
        let vars = extractAllJSObjects(from: html)
        let flat = flattenValues(vars)

        let enabledStr = firstValue(in: flat, matchingKeys: ["enable", "firewallenable", "fw_enable", "spi_enable"])
        let levelStr = firstValue(in: flat, matchingKeys: ["level", "firewalllevel", "securitylevel", "fw_level", "firewall_level"])
        let dosStr = firstValue(in: flat, matchingKeys: ["dos", "dosprotect", "anti_dos", "dosp_enable"])

        let checkedRadio = extractMatches(
            pattern: #"<input[^>]*name\s*=\s*['"][^'"]*(?:level|firewall)[^'"]*['"][^>]*checked[^>]*value\s*=\s*['"]([^'"]+)['"]"#,
            in: html
        ).first ?? extractMatches(
            pattern: #"<option[^>]*selected[^>]*value\s*=\s*['"]([^'"]+)['"]"#,
            in: html
        ).first

        let level = levelStr ?? checkedRadio ?? "Detected"
        let isOff = enabledStr?.lowercased() == "0" || enabledStr?.lowercased() == "false" || level.lowercased() == "off" || level.lowercased() == "low"

        let summary = [
            enabledStr.map { ($0 == "1" || $0.lowercased() == "true") ? "Enabled" : "Disabled" },
            levelStr ?? checkedRadio,
            dosStr.map { ($0 == "1" || $0.lowercased() == "true") ? "DoS Protect On" : "DoS Protect Off" }
        ].compactMap { $0 }.joined(separator: " · ")

        let displaySummary = summary.isEmpty ? "Configured on router" : summary

        if isOff {
            return (
                displaySummary,
                SecurityAuditFinding(
                    id: "fw-weak",
                    category: "Router Firewall",
                    title: "Router Firewall Level Is Low or Disabled (\(displaySummary))",
                    detail: "A disabled or Low router firewall offers minimal protection against unsolicited WAN probes.",
                    recommendation: "Set Nokia Firewall Level to Medium or High and enable DoS protection in router security settings.",
                    severity: .warning
                )
            )
        }

        return (
            displaySummary,
            SecurityAuditFinding(
                id: "fw-ok",
                category: "Router Firewall",
                title: "Router Firewall Active (\(displaySummary))",
                detail: "firewall.cgi responded and indicates active firewall filtering.",
                recommendation: "Keep Firewall at Medium or High with DoS protection enabled.",
                severity: .good
            )
        )
    }

    private static func parseAccessControl(from html: String) -> (summary: String, finding: SecurityAuditFinding) {
        let vars = extractAllJSObjects(from: html) + extractAllJSArraysAsDicts(from: html)
        var wanExposedServices: [String] = []

        for dict in vars {
            let flat = flattenValues([dict])
            let combinedKeys = flat.map { "\($0.key.lowercased())=\($0.value.lowercased())" }.joined(separator: " ")
            let isWAN = combinedKeys.contains("wan") || combinedKeys.contains("remote")
            if isWAN {
                for (k, v) in flat {
                    let lk = k.lowercased()
                    let lv = v.lowercased()
                    let isEnabled = (lv == "1" || lv == "true" || lv == "on" || lv == "enable" || lv == "enabled")
                    if isEnabled && (lk.contains("http") || lk.contains("telnet") || lk.contains("ssh") || lk.contains("ftp") || lk.contains("wan") || lk.contains("enable")) {
                        wanExposedServices.append("\(k): \(v)")
                    }
                }
            }
        }

        if !wanExposedServices.isEmpty {
            let summary = "WAN access flags active (\(wanExposedServices.prefix(3).joined(separator: ", ")))"
            return (
                summary,
                SecurityAuditFinding(
                    id: "wan-admin-exposed",
                    category: "WAN Exposure",
                    title: "Potential WAN Remote Admin Service Enabled",
                    detail: "access_control.cgi reports active WAN/remote access flags: \(wanExposedServices.prefix(4).joined(separator: ", ")).",
                    recommendation: "Disable HTTP, Telnet, SSH, and FTP access on the WAN interface so attackers on the internet cannot reach your router login page.",
                    severity: .critical
                )
            )
        }

        return (
            "LAN Only / No WAN admin exposure found",
            SecurityAuditFinding(
                id: "wan-admin-ok",
                category: "WAN Exposure",
                title: "No WAN Remote Admin Exposure Detected",
                detail: "access_control.cgi showed no enabled WAN HTTP/Telnet/SSH administration services.",
                recommendation: "Keep remote WAN management disabled.",
                severity: .good
            )
        )
    }

    private static func parseMACFilter(from html: String) -> (mode: String, rules: [RouterMACFilterEntry], finding: SecurityAuditFinding) {
        let objs = extractAllJSObjects(from: html)
        let arrs = extractAllJSArraysAsDicts(from: html)
        let flat = flattenValues(objs)

        let modeRaw = firstValue(in: flat, matchingKeys: ["mode", "filtermode", "macfiltermode", "policy", "enable", "wlanmacfilter"])
        let mode: String
        switch modeRaw?.lowercased() {
        case "0", "false", "disable", "disabled", "off", "none":
            mode = "Disabled"
        case "1", "allow", "whitelist", "white", "permit":
            mode = "Allow List"
        case "2", "deny", "block", "blacklist", "black", "drop":
            mode = "Block List"
        case .some(let other) where !other.isEmpty:
            mode = other
        default:
            mode = "Not Enabled"
        }

        var rules: [RouterMACFilterEntry] = []
        for (idx, item) in arrs.enumerated() {
            let itemFlat = flattenValues([item])
            if let mac = firstValue(in: itemFlat, matchingKeys: ["mac", "macaddr", "macaddress", "srcmac", "destmac"]),
               mac.contains(":") || mac.contains("-") {
                let target = firstValue(in: itemFlat, matchingKeys: ["ssid", "interface", "port", "name", "desc"]) ?? "Wi-Fi / LAN"
                let enRaw = firstValue(in: itemFlat, matchingKeys: ["enable", "active", "status"]) ?? "1"
                let enabled = enRaw == "1" || enRaw.lowercased() == "true"
                rules.append(RouterMACFilterEntry(
                    id: "\(idx)-\(mac.lowercased())",
                    macAddress: mac.lowercased(),
                    target: target,
                    enabled: enabled
                ))
            }
        }

        let finding = SecurityAuditFinding(
            id: "macfilter-status",
            category: "Device Blocking",
            title: "Router MAC Filter: \(mode) (\(rules.count) rule\(rules.count == 1 ? "" : "s"))",
            detail: rules.isEmpty
                ? "No hardware MAC filter rules are currently active on macfilter.cgi."
                : "Active router rules cover \(rules.prefix(3).map(\.macAddress).joined(separator: ", "))\(rules.count > 3 ? "..." : "").",
            recommendation: "Use 'Copy Redacted Schema' below if you want 1-click router MAC blocking tailored to your exact firmware build.",
            severity: .info
        )
        return (mode, rules, finding)
    }

    private static func parseURLFilter(from html: String) -> (mode: String, rules: [RouterURLFilterEntry]) {
        let objs = extractAllJSObjects(from: html)
        let arrs = extractAllJSArraysAsDicts(from: html)
        let flat = flattenValues(objs)

        let modeRaw = firstValue(in: flat, matchingKeys: ["enable", "mode", "urlfiltermode", "policy"])
        let mode: String
        switch modeRaw?.lowercased() {
        case "0", "false", "disable", "disabled", "off": mode = "Disabled"
        case "1", "true", "on", "enable", "deny", "blacklist": mode = "Blacklist"
        case "2", "allow", "whitelist": mode = "Whitelist"
        case .some(let s) where !s.isEmpty: mode = s
        default: mode = "Inactive"
        }

        var rules: [RouterURLFilterEntry] = []
        for (idx, item) in arrs.enumerated() {
            let itemFlat = flattenValues([item])
            if let url = firstValue(in: itemFlat, matchingKeys: ["url", "url_address", "domain", "host", "keyword"]),
               !url.isEmpty {
                rules.append(RouterURLFilterEntry(id: "\(idx)-\(url)", pattern: url, mode: mode))
            }
        }
        return (mode, rules)
    }

    private static func parseRouterDNS(wanDNS: String, dnsHTML: String?) -> (summary: String, customDNSFound: Bool) {
        var ips: [String] = []
        if !wanDNS.isEmpty && wanDNS != "—" {
            ips.append(contentsOf: wanDNS.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) })
        }
        if let dnsHTML {
            let objs = extractAllJSObjects(from: dnsHTML)
            let flat = flattenValues(objs)
            for key in ["dns1", "dns2", "primarydns", "secondarydns", "dnsservers", "server1", "server2"] {
                if let val = firstValue(in: flat, matchingKeys: [key]), !val.isEmpty, val != "0.0.0.0" {
                    ips.append(val)
                }
            }
        }
        let unique = Array(NSOrderedSet(array: ips)) as? [String] ?? ips
        let summary = unique.isEmpty ? "ISP Default" : unique.joined(separator: ", ")
        let knownFilteredOrPublic = unique.contains { ip in
            ip.hasPrefix("45.90.") || ip == "1.1.1.1" || ip == "1.1.1.3" || ip == "9.9.9.9" || ip == "94.140.14.14" || ip.hasPrefix("192.168.")
        }
        return (summary, knownFilteredOrPublic)
    }

    // MARK: - Generic JS & HTML Extraction Helpers

    private static func extractJSVariableKeys(from html: String) -> [String: [String]] {
        var result: [String: [String]] = [:]
        let names = extractMatches(pattern: #"(?:var\s+)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[{\[]"#, in: html)
        for name in Set(names) {
            if redactedKeys.contains(name.lowercased()) { continue }
            if let obj = try? NokiaParser.extractJSObject(named: name, from: html) {
                let keys = obj.keys.filter { !redactedKeys.contains($0.lowercased()) }.sorted()
                result[name] = keys
            } else if let arr = try? NokiaParser.extractJSArray(named: name, from: html) {
                if let first = arr.first as? [String: Any] {
                    let keys = first.keys.filter { !redactedKeys.contains($0.lowercased()) }.sorted()
                    result["\(name)[\(arr.count)]"] = keys
                } else {
                    result["\(name)[\(arr.count)]"] = []
                }
            }
        }
        return result
    }

    private static func extractAllJSObjects(from html: String) -> [[String: Any]] {
        let names = Set(extractMatches(pattern: #"(?:var\s+)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\{"#, in: html))
        return names.compactMap { try? NokiaParser.extractJSObject(named: $0, from: html) }
    }

    private static func extractAllJSArraysAsDicts(from html: String) -> [[String: Any]] {
        let names = Set(extractMatches(pattern: #"(?:var\s+)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\["#, in: html))
        var out: [[String: Any]] = []
        for name in names {
            if let arr = try? NokiaParser.extractJSArray(named: name, from: html) {
                for el in arr {
                    if let d = el as? [String: Any] {
                        out.append(d)
                    }
                }
            }
        }
        return out
    }

    private static func flattenValues(_ dicts: [[String: Any]]) -> [String: String] {
        var out: [String: String] = [:]
        func walk(_ dict: [String: Any]) {
            for (k, v) in dict {
                if redactedKeys.contains(k.lowercased()) { continue }
                if let nested = v as? [String: Any] {
                    walk(nested)
                } else if let s = v as? String {
                    out[k] = s
                } else if let b = v as? Bool {
                    out[k] = b ? "1" : "0"
                } else if let n = v as? NSNumber {
                    out[k] = n.stringValue
                }
            }
        }
        dicts.forEach(walk)
        return out
    }

    private static func firstValue(in dict: [String: String], matchingKeys candidates: [String]) -> String? {
        for cand in candidates {
            if let match = dict.first(where: { $0.key.lowercased() == cand.lowercased() }), !match.value.isEmpty {
                return match.value
            }
        }
        for cand in candidates {
            if let match = dict.first(where: { $0.key.lowercased().contains(cand.lowercased()) }), !match.value.isEmpty {
                return match.value
            }
        }
        return nil
    }

    private static func extractMatches(pattern: String, in text: String) -> [String] {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
            return []
        }
        let matches = regex.matches(in: text, range: NSRange(text.startIndex..., in: text))
        return matches.compactMap { m in
            guard m.numberOfRanges > 1, let range = Range(m.range(at: 1), in: text) else { return nil }
            return String(text[range])
        }
    }
}
