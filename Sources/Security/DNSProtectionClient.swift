import Foundation

enum DNSQueryDisposition: String, Sendable {
    case blocked = "Blocked"
    case allowed = "Allowed"
    case relayed = "Relayed"
}

struct DNSQueryEntry: Identifiable, Sendable {
    let id: String
    let timestamp: Date
    let domain: String
    let rootDomain: String
    let clientIP: String
    let clientName: String
    let disposition: DNSQueryDisposition
    let reason: String
}

struct DNSBlockedDomainEntry: Identifiable, Sendable {
    let id: String // domain
    let domain: String
    let active: Bool
}

struct DNSServiceToggle: Identifiable, Sendable {
    let id: String
    let name: String
    let category: String
    let active: Bool // true = blocked
}

struct DNSProtectionBundle: Sendable {
    let provider: DNSProviderType
    let queries: [DNSQueryEntry]
    let blockedDomains: [DNSBlockedDomainEntry]
    let services: [DNSServiceToggle]
    let fetchedAt: Date
}

enum DNSProtectionError: LocalizedError {
    case notConfigured
    case invalidEndpoint
    case authFailed
    case apiError(String)

    var errorDescription: String? {
        switch self {
        case .notConfigured:
            return "No DNS site monitor is configured yet."
        case .invalidEndpoint:
            return "Invalid NextDNS Profile ID or AdGuard Home URL."
        case .authFailed:
            return "Authentication failed. Check your API key or AdGuard Home login."
        case .apiError(let msg):
            return msg
        }
    }
}

actor DNSProtectionClient {
    static let curatedServices: [(id: String, name: String, category: String)] = [
        ("youtube", "YouTube", "Video"),
        ("tiktok", "TikTok", "Social"),
        ("instagram", "Instagram", "Social"),
        ("facebook", "Facebook", "Social"),
        ("twitter", "X / Twitter", "Social"),
        ("snapchat", "Snapchat", "Social"),
        ("reddit", "Reddit", "Social"),
        ("discord", "Discord", "Chat"),
        ("roblox", "Roblox", "Gaming"),
        ("netflix", "Netflix", "Video"),
        ("twitch", "Twitch", "Video"),
        ("steam", "Steam", "Gaming")
    ]

    private let session: URLSession
    private let nextdnsBaseOverride: URL?
    private var activeCreds: DNSProviderCredentials?

    init(nextdnsBaseOverride: URL? = nil, timeout: TimeInterval = 15) {
        self.nextdnsBaseOverride = nextdnsBaseOverride
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout + 10
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        self.session = URLSession(configuration: config)
    }

    func setCredentials(_ creds: DNSProviderCredentials?) {
        self.activeCreds = creds
    }

    func fetchBundle(knownDevices: [MergedNetworkDevice]) async throws -> DNSProtectionBundle {
        guard let creds = activeCreds else {
            throw DNSProtectionError.notConfigured
        }
        switch creds.provider {
        case .nextdns:
            return try await fetchNextDNS(creds: creds, knownDevices: knownDevices)
        case .adguardHome:
            return try await fetchAdGuard(creds: creds, knownDevices: knownDevices)
        }
    }

    func blockDomain(_ rawDomain: String) async throws {
        guard let creds = activeCreds else { throw DNSProtectionError.notConfigured }
        let domain = normalizeDomain(rawDomain)
        guard !domain.isEmpty, domain.contains(".") else {
            throw DNSProtectionError.apiError("Please enter a valid domain name such as youtube.com or tiktok.com.")
        }

        switch creds.provider {
        case .nextdns:
            let url = try nextdnsURL(profile: creds.endpointOrProfile, suffix: "denylist")
            let body = try JSONSerialization.data(withJSONObject: ["id": domain, "active": true])
            let (http, data) = try await sendJSON(url: url, method: "POST", body: body, headers: ["X-Api-Key": creds.secret])
            try validateNextDNSResponse(http: http, data: data)
        case .adguardHome:
            let base = try adguardBaseURL(creds.endpointOrProfile)
            let (_, existingRules) = try await fetchAdGuardFiltering(base: base, creds: creds)
            let targetRule = "||\(domain)^"
            var nextRules = existingRules.filter { $0.trimmingCharacters(in: .whitespacesAndNewlines) != targetRule }
            nextRules.insert(targetRule, at: 0)
            let payload = try JSONSerialization.data(withJSONObject: ["rules": nextRules])
            let url = base.appendingPathComponent("control/filtering/set_rules")
            let (http, _) = try await sendJSON(url: url, method: "POST", body: payload, headers: adguardHeaders(creds))
            guard (200...299).contains(http.statusCode) else {
                throw DNSProtectionError.apiError("AdGuard Home rejected rule update (HTTP \(http.statusCode)).")
            }
        }
    }

    func setDomainBlocked(domain rawDomain: String, active: Bool) async throws {
        guard let creds = activeCreds else { throw DNSProtectionError.notConfigured }
        let domain = normalizeDomain(rawDomain)

        switch creds.provider {
        case .nextdns:
            let url = try nextdnsURL(profile: creds.endpointOrProfile, suffix: "denylist/\(domain)")
            let body = try JSONSerialization.data(withJSONObject: ["active": active])
            let (http, data) = try await sendJSON(url: url, method: "PATCH", body: body, headers: ["X-Api-Key": creds.secret])
            try validateNextDNSResponse(http: http, data: data)
        case .adguardHome:
            if active {
                try await blockDomain(domain)
            } else {
                try await removeBlockedDomain(domain)
            }
        }
    }

    func removeBlockedDomain(_ rawDomain: String) async throws {
        guard let creds = activeCreds else { throw DNSProtectionError.notConfigured }
        let domain = normalizeDomain(rawDomain)

        switch creds.provider {
        case .nextdns:
            let url = try nextdnsURL(profile: creds.endpointOrProfile, suffix: "denylist/\(domain)")
            let (http, data) = try await sendJSON(url: url, method: "DELETE", body: nil, headers: ["X-Api-Key": creds.secret])
            try validateNextDNSResponse(http: http, data: data)
        case .adguardHome:
            let base = try adguardBaseURL(creds.endpointOrProfile)
            let (_, existingRules) = try await fetchAdGuardFiltering(base: base, creds: creds)
            let targetRule = "||\(domain)^"
            let nextRules = existingRules.filter { $0.trimmingCharacters(in: .whitespacesAndNewlines) != targetRule }
            let payload = try JSONSerialization.data(withJSONObject: ["rules": nextRules])
            let url = base.appendingPathComponent("control/filtering/set_rules")
            let (http, _) = try await sendJSON(url: url, method: "POST", body: payload, headers: adguardHeaders(creds))
            guard (200...299).contains(http.statusCode) else {
                throw DNSProtectionError.apiError("AdGuard Home rejected rule removal (HTTP \(http.statusCode)).")
            }
        }
    }

    func setServiceBlocked(serviceID: String, blocked: Bool) async throws {
        guard let creds = activeCreds else { throw DNSProtectionError.notConfigured }
        switch creds.provider {
        case .nextdns:
            let patchURL = try nextdnsURL(profile: creds.endpointOrProfile, suffix: "parentalControl/services/\(serviceID)")
            let body = try JSONSerialization.data(withJSONObject: ["active": blocked])
            let (http, data) = try await sendJSON(url: patchURL, method: "PATCH", body: body, headers: ["X-Api-Key": creds.secret])
            if http.statusCode == 404 {
                // Service not yet in profile list; replace services array cleanly
                let current = try await fetchNextDNSProfileServices(creds: creds)
                var updated = current.filter { ($0["id"] as? String) != serviceID }
                if blocked {
                    updated.append(["id": serviceID, "active": true])
                }
                let putURL = try nextdnsURL(profile: creds.endpointOrProfile, suffix: "parentalControl/services")
                let putBody = try JSONSerialization.data(withJSONObject: updated)
                let (putHTTP, putData) = try await sendJSON(url: putURL, method: "PUT", body: putBody, headers: ["X-Api-Key": creds.secret])
                try validateNextDNSResponse(http: putHTTP, data: putData)
            } else {
                try validateNextDNSResponse(http: http, data: data)
            }

        case .adguardHome:
            let base = try adguardBaseURL(creds.endpointOrProfile)
            let (currentIDs, schedule, usesLegacy) = try await fetchAdGuardBlockedServices(base: base, creds: creds)
            var nextSet = Set(currentIDs)
            if blocked {
                nextSet.insert(serviceID)
            } else {
                nextSet.remove(serviceID)
            }
            let nextIDs = Array(nextSet).sorted()
            if usesLegacy {
                let url = base.appendingPathComponent("control/blocked_services/set")
                let payload = try JSONSerialization.data(withJSONObject: nextIDs)
                let (http, _) = try await sendJSON(url: url, method: "POST", body: payload, headers: adguardHeaders(creds))
                guard (200...299).contains(http.statusCode) else {
                    throw DNSProtectionError.apiError("AdGuard Home rejected service update (HTTP \(http.statusCode)).")
                }
            } else {
                let url = base.appendingPathComponent("control/blocked_services/update")
                var obj: [String: Any] = ["ids": nextIDs]
                if let schedule { obj["schedule"] = schedule }
                let payload = try JSONSerialization.data(withJSONObject: obj)
                let (http, _) = try await sendJSON(url: url, method: "PUT", body: payload, headers: adguardHeaders(creds))
                guard (200...299).contains(http.statusCode) else {
                    throw DNSProtectionError.apiError("AdGuard Home rejected service update (HTTP \(http.statusCode)).")
                }
            }
        }
    }

    // MARK: - NextDNS Implementation

    private func fetchNextDNS(creds: DNSProviderCredentials, knownDevices: [MergedNetworkDevice]) async throws -> DNSProtectionBundle {
        let profileURL = try nextdnsURL(profile: creds.endpointOrProfile, suffix: "")
        let logsURL = try nextdnsURL(profile: creds.endpointOrProfile, suffix: "logs?limit=120")
        let denyURL = try nextdnsURL(profile: creds.endpointOrProfile, suffix: "denylist")
        let headers = ["X-Api-Key": creds.secret]

        async let profileResp = sendJSON(url: profileURL, method: "GET", body: nil, headers: headers)
        async let logsResp = sendJSON(url: logsURL, method: "GET", body: nil, headers: headers)
        async let denyResp = sendJSON(url: denyURL, method: "GET", body: nil, headers: headers)

        let (pHTTP, pData) = try await profileResp
        try validateNextDNSResponse(http: pHTTP, data: pData)
        let (lHTTP, lData) = try await logsResp
        try validateNextDNSResponse(http: lHTTP, data: lData)
        let (dHTTP, dData) = try await denyResp
        try validateNextDNSResponse(http: dHTTP, data: dData)

        let deviceByIP = Dictionary(knownDevices.map { ($0.ipAddress, $0.displayName) }, uniquingKeysWith: { a, _ in a })

        // Parse logs
        let logsRoot = (try? JSONSerialization.jsonObject(with: lData) as? [String: Any]) ?? [:]
        let logItems = (logsRoot["data"] as? [[String: Any]]) ?? []
        let queries: [DNSQueryEntry] = logItems.enumerated().map { idx, item in
            let domain = (item["domain"] as? String) ?? ""
            let root = (item["root"] as? String) ?? domain
            let tsStr = (item["timestamp"] as? String) ?? ""
            let ts = parseISO8601(tsStr) ?? Date()
            let status = ((item["status"] as? String) ?? "default").lowercased()
            let disp: DNSQueryDisposition = (status == "blocked") ? .blocked : ((status == "relayed") ? .relayed : .allowed)
            let clientIP = (item["clientIp"] as? String) ?? "—"
            let devObj = item["device"] as? [String: Any]
            let devName = (devObj?["name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? deviceByIP[clientIP]
                ?? clientIP
            let reasons = ((item["reasons"] as? [[String: Any]]) ?? []).compactMap { $0["name"] as? String }.joined(separator: ", ")

            return DNSQueryEntry(
                id: "\(idx)-\(tsStr)-\(domain)",
                timestamp: ts,
                domain: domain,
                rootDomain: root,
                clientIP: clientIP,
                clientName: devName,
                disposition: disp,
                reason: reasons
            )
        }

        // Parse denylist
        let denyRoot = (try? JSONSerialization.jsonObject(with: dData) as? [String: Any]) ?? [:]
        let denyItems = (denyRoot["data"] as? [[String: Any]]) ?? []
        let blockedDomains: [DNSBlockedDomainEntry] = denyItems.compactMap { item in
            guard let id = item["id"] as? String, !id.isEmpty else { return nil }
            let active = (item["active"] as? Bool) ?? true
            return DNSBlockedDomainEntry(id: id, domain: id, active: active)
        }

        // Parse parental control services
        let pRoot = (try? JSONSerialization.jsonObject(with: pData) as? [String: Any]) ?? [:]
        let pDataObj = (pRoot["data"] as? [String: Any]) ?? [:]
        let pcObj = (pDataObj["parentalControl"] as? [String: Any]) ?? [:]
        let svcArr = (pcObj["services"] as? [[String: Any]]) ?? []
        let activeMap = Dictionary(svcArr.compactMap { dict -> (String, Bool)? in
            guard let id = dict["id"] as? String else { return nil }
            return (id.lowercased(), (dict["active"] as? Bool) ?? true)
        }, uniquingKeysWith: { a, _ in a })

        let services = Self.curatedServices.map { meta in
            DNSServiceToggle(
                id: meta.id,
                name: meta.name,
                category: meta.category,
                active: activeMap[meta.id] ?? false
            )
        }

        return DNSProtectionBundle(
            provider: .nextdns,
            queries: queries,
            blockedDomains: blockedDomains,
            services: services,
            fetchedAt: Date()
        )
    }

    private func fetchNextDNSProfileServices(creds: DNSProviderCredentials) async throws -> [[String: Any]] {
        let profileURL = try nextdnsURL(profile: creds.endpointOrProfile, suffix: "")
        let (http, data) = try await sendJSON(url: profileURL, method: "GET", body: nil, headers: ["X-Api-Key": creds.secret])
        try validateNextDNSResponse(http: http, data: data)
        let pRoot = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        let pDataObj = (pRoot["data"] as? [String: Any]) ?? [:]
        let pcObj = (pDataObj["parentalControl"] as? [String: Any]) ?? [:]
        return (pcObj["services"] as? [[String: Any]]) ?? []
    }

    private func nextdnsURL(profile: String, suffix: String) throws -> URL {
        let cleanProfile = profile.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanProfile.isEmpty else { throw DNSProtectionError.invalidEndpoint }
        let base = nextdnsBaseOverride ?? URL(string: "https://api.nextdns.io/")!
        let path = suffix.isEmpty ? "profiles/\(cleanProfile)" : "profiles/\(cleanProfile)/\(suffix)"
        guard let url = URL(string: path, relativeTo: base)?.absoluteURL else {
            throw DNSProtectionError.invalidEndpoint
        }
        return url
    }

    private func validateNextDNSResponse(http: HTTPURLResponse, data: Data) throws {
        if http.statusCode == 401 || http.statusCode == 403 {
            throw DNSProtectionError.authFailed
        }
        if let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let errors = root["errors"] as? [[String: Any]],
           let first = errors.first {
            let detail = (first["detail"] as? String) ?? (first["code"] as? String) ?? "NextDNS API error"
            throw DNSProtectionError.apiError(detail)
        }
        guard (200...299).contains(http.statusCode) else {
            throw DNSProtectionError.apiError("NextDNS returned HTTP \(http.statusCode).")
        }
    }

    // MARK: - AdGuard Home Implementation

    private func fetchAdGuard(creds: DNSProviderCredentials, knownDevices: [MergedNetworkDevice]) async throws -> DNSProtectionBundle {
        let base = try adguardBaseURL(creds.endpointOrProfile)
        let headers = adguardHeaders(creds)

        let queryURL = URL(string: "control/querylog?limit=120", relativeTo: base)!.absoluteURL
        async let qResp = sendJSON(url: queryURL, method: "GET", body: nil, headers: headers)
        async let fResp = fetchAdGuardFiltering(base: base, creds: creds)
        async let sResp = fetchAdGuardBlockedServices(base: base, creds: creds)

        let (qHTTP, qData) = try await qResp
        if qHTTP.statusCode == 401 || qHTTP.statusCode == 403 {
            throw DNSProtectionError.authFailed
        }
        guard (200...299).contains(qHTTP.statusCode) else {
            throw DNSProtectionError.apiError("AdGuard Home returned HTTP \(qHTTP.statusCode) on querylog.")
        }

        let (blockedDomains, _) = try await fResp
        let (blockedIDs, _, _) = try await sResp
        let blockedSet = Set(blockedIDs.map { $0.lowercased() })
        let deviceByIP = Dictionary(knownDevices.map { ($0.ipAddress, $0.displayName) }, uniquingKeysWith: { a, _ in a })

        let qRoot = (try? JSONSerialization.jsonObject(with: qData) as? [String: Any]) ?? [:]
        let items = (qRoot["data"] as? [[String: Any]]) ?? []
        let queries: [DNSQueryEntry] = items.enumerated().map { idx, item in
            let question = (item["question"] as? [String: Any]) ?? [:]
            let domain = ((question["name"] as? String) ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "."))
            let tsStr = (item["time"] as? String) ?? ""
            let ts = parseISO8601(tsStr) ?? Date()
            let clientIP = (item["client"] as? String) ?? "—"
            let clientInfo = item["client_info"] as? [String: Any]
            let clientName = (clientInfo?["name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? deviceByIP[clientIP]
                ?? clientIP
            let reason = (item["reason"] as? String) ?? ""
            let isBlocked = reason.lowercased().contains("filtered") || reason.lowercased().contains("blocked")

            return DNSQueryEntry(
                id: "\(idx)-\(tsStr)-\(domain)",
                timestamp: ts,
                domain: domain,
                rootDomain: domain,
                clientIP: clientIP,
                clientName: clientName,
                disposition: isBlocked ? .blocked : .allowed,
                reason: reason
            )
        }

        let services = Self.curatedServices.map { meta in
            DNSServiceToggle(
                id: meta.id,
                name: meta.name,
                category: meta.category,
                active: blockedSet.contains(meta.id)
            )
        }

        return DNSProtectionBundle(
            provider: .adguardHome,
            queries: queries,
            blockedDomains: blockedDomains,
            services: services,
            fetchedAt: Date()
        )
    }

    private func fetchAdGuardFiltering(base: URL, creds: DNSProviderCredentials) async throws -> ([DNSBlockedDomainEntry], [String]) {
        let url = base.appendingPathComponent("control/filtering/status")
        let (http, data) = try await sendJSON(url: url, method: "GET", body: nil, headers: adguardHeaders(creds))
        if http.statusCode == 401 || http.statusCode == 403 { throw DNSProtectionError.authFailed }
        guard (200...299).contains(http.statusCode) else {
            throw DNSProtectionError.apiError("AdGuard Home filtering status failed (HTTP \(http.statusCode)).")
        }
        let root = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        let rawRules = (root["user_rules"] as? [String]) ?? []
        let domains: [DNSBlockedDomainEntry] = rawRules.compactMap { rule in
            let trimmed = rule.trimmingCharacters(in: .whitespacesAndNewlines)
            guard trimmed.hasPrefix("||"), trimmed.hasSuffix("^") else { return nil }
            let dom = String(trimmed.dropFirst(2).dropLast(1))
            guard !dom.isEmpty else { return nil }
            return DNSBlockedDomainEntry(id: dom, domain: dom, active: true)
        }
        return (domains, rawRules)
    }

    private func fetchAdGuardBlockedServices(base: URL, creds: DNSProviderCredentials) async throws -> ([String], Any?, Bool) {
        let modernURL = base.appendingPathComponent("control/blocked_services/get")
        let (http, data) = try await sendJSON(url: modernURL, method: "GET", body: nil, headers: adguardHeaders(creds))
        if http.statusCode == 404 {
            let legacyURL = base.appendingPathComponent("control/blocked_services/list")
            let (lHTTP, lData) = try await sendJSON(url: legacyURL, method: "GET", body: nil, headers: adguardHeaders(creds))
            guard (200...299).contains(lHTTP.statusCode) else {
                return ([], nil, true)
            }
            let ids = (try? JSONSerialization.jsonObject(with: lData) as? [String]) ?? []
            return (ids, nil, true)
        }
        guard (200...299).contains(http.statusCode) else {
            return ([], nil, false)
        }
        let root = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        let ids = (root["ids"] as? [String]) ?? []
        return (ids, root["schedule"], false)
    }

    private func adguardBaseURL(_ raw: String) throws -> URL {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw DNSProtectionError.invalidEndpoint }
        if !trimmed.hasPrefix("http://") && !trimmed.hasPrefix("https://") {
            trimmed = "http://\(trimmed)"
        }
        if !trimmed.hasSuffix("/") { trimmed += "/" }
        guard let url = URL(string: trimmed) else {
            throw DNSProtectionError.invalidEndpoint
        }
        return url
    }

    private func adguardHeaders(_ creds: DNSProviderCredentials) -> [String: String] {
        guard !creds.username.isEmpty || !creds.secret.isEmpty else { return [:] }
        let token = Data("\(creds.username):\(creds.secret)".utf8).base64EncodedString()
        return ["Authorization": "Basic \(token)"]
    }

    // MARK: - HTTP & Helpers

    private func sendJSON(url: URL, method: String, body: Data?, headers: [String: String]) async throws -> (HTTPURLResponse, Data) {
        var req = URLRequest(url: url)
        req.httpMethod = method
        for (k, v) in headers {
            req.setValue(v, forHTTPHeaderField: k)
        }
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw DNSProtectionError.apiError("Non-HTTP response received.")
        }
        return (http, data)
    }

    private func normalizeDomain(_ raw: String) -> String {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        cleaned = cleaned.replacingOccurrences(of: "https://", with: "")
        cleaned = cleaned.replacingOccurrences(of: "http://", with: "")
        if let slash = cleaned.firstIndex(of: "/") {
            cleaned = String(cleaned[..<slash])
        }
        if cleaned.hasPrefix("www.") {
            cleaned = String(cleaned.dropFirst(4))
        }
        return cleaned.trimmingCharacters(in: CharacterSet(charactersIn: "."))
    }

    private func parseISO8601(_ str: String) -> Date? {
        let f1 = ISO8601DateFormatter()
        f1.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f1.date(from: str) { return d }
        let f2 = ISO8601DateFormatter()
        f2.formatOptions = [.withInternetDateTime]
        return f2.date(from: str)
    }
}
