import Foundation

enum RouterError: LocalizedError {
    case invalidHost
    case notAuthenticated
    case invalidCredentials
    case unexpectedResponse(String)
    case missingSafetyData(String)
    case networkError(String)

    var errorDescription: String? {
        switch self {
        case .invalidHost:
            return "Invalid router IP address or hostname."
        case .notAuthenticated:
            return "Please log in to your router first."
        case .invalidCredentials:
            return "Router rejected the username or password. Please check your login details."
        case .unexpectedResponse(let msg):
            return "Unexpected response from router: \(msg)"
        case .missingSafetyData(let msg):
            return "Aborted change to protect your router: \(msg)"
        case .networkError(let msg):
            return "Could not reach router: \(msg)"
        }
    }
}

actor RouterClient {
    private let session: URLSession
    private let endpointTimeout: TimeInterval
    private let staInfoTimeout: TimeInterval
    private let applyVerifyDelayNs: UInt64

    private var credentials: RouterCredentials?
    private var decKey: Data?
    private var decIV: Data?
    private var cachedPubKey: String?
    private var cookieJar: [String: String] = [:]
    private var staInfoCircuitOpen: Bool = false

    init(
        endpointTimeout: TimeInterval = 15,
        staInfoTimeout: TimeInterval = 10,
        applyVerifyDelayNs: UInt64 = 3_000_000_000
    ) {
        self.endpointTimeout = endpointTimeout
        self.staInfoTimeout = staInfoTimeout
        self.applyVerifyDelayNs = applyVerifyDelayNs
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.timeoutIntervalForRequest = max(20, endpointTimeout + 5)
        config.timeoutIntervalForResource = 90
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.httpMaximumConnectionsPerHost = 1
        self.session = URLSession(configuration: config)
    }

    var isLoggedIn: Bool {
        credentials != nil && decKey != nil && decIV != nil
    }

    var currentHost: String? {
        credentials?.routerHost
    }

    func clearSession() {
        credentials = nil
        decKey = nil
        decIV = nil
        cachedPubKey = nil
        cookieJar.removeAll()
        staInfoCircuitOpen = false
    }

    func login(credentials: RouterCredentials) async throws {
        cookieJar.removeAll()
        staInfoCircuitOpen = false
        let base = try makeBaseURL(host: credentials.routerHost)
        let t0 = Date()
        let (_, _, loginHTML) = try await rawGet(url: base, timeout: endpointTimeout)
        let tokens = try NokiaParser.extractLoginTokens(from: loginHTML)
        self.cachedPubKey = tokens.pubkey

        let newDecKey = try NokiaCrypto.randomBytes(count: 16)
        let newDecIV = try NokiaCrypto.randomBytes(count: 16)
        let encKeyParam = NokiaCrypto.base64URLEscape(newDecKey.base64EncodedString())
        let encIVParam = NokiaCrypto.base64URLEscape(newDecIV.base64EncodedString())

        let postData =
            "&username=\(NokiaCrypto.encodeURIComponent(credentials.username))" +
            "&password=\(NokiaCrypto.encodeURIComponent(credentials.password))" +
            "&csrf_token=\(tokens.token)" +
            "&nonce=\(tokens.nonce)" +
            "&enckey=\(encKeyParam)" +
            "&enciv=\(encIVParam)"

        let encryptedBody = try NokiaCrypto.encryptPostData(pemPublicKey: tokens.pubkey, plaintext: postData)
        let loginURL = base.appendingPathComponent("login.cgi")
        let (response, _, bodyText) = try await rawPost(url: loginURL, body: encryptedBody, timeout: endpointTimeout)
        let ms = Int(Date().timeIntervalSince(t0) * 1000)

        guard response.statusCode == 299 else {
            let reason = bodyText.lowercased().contains("locked")
                ? "Router temporarily locked login attempts (HTTP \(response.statusCode))."
                : "HTTP \(response.statusCode) returned by /login.cgi"
            DiagnosticsLogger.shared.record(
                level: .error,
                category: "RouterAuth",
                message: "Router login failed for \(credentials.routerHost)",
                reason: reason
            )
            throw RouterError.invalidCredentials
        }

        self.credentials = credentials
        self.decKey = newDecKey
        self.decIV = newDecIV
        DiagnosticsLogger.shared.record(
            level: .info,
            category: "RouterAuth",
            message: "Logged in to \(credentials.routerHost) in \(ms) ms (HTTP 299)"
        )
    }

    func fetchDashboard(
        nicknames: [String: DeviceNicknameRecord],
        forceProbeStaInfo: Bool = false
    ) async throws -> DashboardBundle {
        var diagnostics: [EndpointDiagnostic] = []
        var warnings: [String] = []
        var successCount = 0

        // 1. Device & Fiber status
        var deviceInfo = RouterDeviceInfo.fallback
        await probeEndpoint(path: "device_status.cgi", label: "Router & Fiber Status", timeout: endpointTimeout, diagnostics: &diagnostics) { html in
            deviceInfo = parseDeviceInfo(from: html)
            successCount += 1
        } onFailure: { reason in
            warnings.append("Router hardware/fiber status unavailable (\(reason)).")
        }

        // 2. WAN status
        var wanStatus = WANStatusInfo.fallback
        await probeEndpoint(path: "show_wan_status.cgi?ipv4", label: "WAN IP & DNS", timeout: endpointTimeout, diagnostics: &diagnostics) { html in
            wanStatus = parseWANStatus(from: html)
            successCount += 1
        } onFailure: { reason in
            warnings.append("WAN IP status unavailable (\(reason)).")
        }

        // 3. 2.4 GHz config
        var band24: WiFiBandSettings?
        await probeEndpoint(path: "wlan_config.cgi", label: "2.4 GHz Settings", timeout: endpointTimeout, diagnostics: &diagnostics) { html in
            band24 = try parseWiFiBand(band: .band24GHz, wlID: "1", from: html).settings
            successCount += 1
        } onFailure: { reason in
            warnings.append("2.4 GHz Wi-Fi config unavailable (\(reason)).")
        }

        // 4. 5 GHz config
        var band5: WiFiBandSettings?
        await probeEndpoint(path: "wlan_config.cgi?v=11ac", label: "5 GHz Settings", timeout: endpointTimeout, diagnostics: &diagnostics) { html in
            band5 = try parseWiFiBand(band: .band5GHz, wlID: "5", from: html).settings
            successCount += 1
        } onFailure: { reason in
            warnings.append("5 GHz Wi-Fi config unavailable (\(reason)).")
        }

        // 5. LAN DHCP / device table
        var lanHTML = ""
        await probeEndpoint(path: "lan_status.cgi?wlan", label: "LAN Device List", timeout: endpointTimeout, diagnostics: &diagnostics) { html in
            lanHTML = html
            successCount += 1
        } onFailure: { reason in
            warnings.append("LAN device table unavailable (\(reason)).")
        }

        // 6. Wireless station radio metrics (circuit-breaker protected if router firmware stalls sta_info.cgi)
        var staHTML = ""
        if staInfoCircuitOpen && !forceProbeStaInfo {
            let fallbackMsg = "Paused after timeout to keep router fast (use Re-Probe All in History & Logs to retry)"
            diagnostics.append(EndpointDiagnostic(
                endpoint: "sta_info.cgi",
                label: "Wi-Fi Signal Table",
                status: .fallback,
                durationMs: 0,
                message: fallbackMsg
            ))
            if !lanHTML.isEmpty {
                warnings.append("Showing connected devices from router LAN table (Wi-Fi Signal Table paused after timeout).")
            }
        } else {
            let staStart = Date()
            do {
                let html = try await authenticatedGet(path: "sta_info.cgi", timeout: staInfoTimeout)
                staHTML = html
                staInfoCircuitOpen = false
                successCount += 1
                let ms = Int(Date().timeIntervalSince(staStart) * 1000)
                diagnostics.append(EndpointDiagnostic(
                    endpoint: "sta_info.cgi",
                    label: "Wi-Fi Signal Table",
                    status: .ok,
                    durationMs: ms,
                    message: "Loaded wireless station signal & link rates"
                ))
            } catch {
                staInfoCircuitOpen = true
                let ms = Int(Date().timeIntervalSince(staStart) * 1000)
                let reason = error.localizedDescription
                let fallbackMsg = lanHTML.isEmpty
                    ? "Could not load wireless metrics"
                    : "Used LAN device table fallback (band & IP shown; per-device Wi-Fi dBm hidden)"
                diagnostics.append(EndpointDiagnostic(
                    endpoint: "sta_info.cgi",
                    label: "Wi-Fi Signal Table",
                    status: lanHTML.isEmpty ? .failed : .fallback,
                    durationMs: ms,
                    message: "\(reason). \(fallbackMsg)"
                ))
                DiagnosticsLogger.shared.record(
                    level: .fallback,
                    category: "RouterSync",
                    message: "sta_info.cgi failed after \(ms) ms (circuit-breaker armed for session)",
                    reason: reason,
                    fallbackUsed: fallbackMsg
                )
                if !lanHTML.isEmpty {
                    warnings.append("Per-device Wi-Fi signal strength timed out; showing devices from router LAN table.")
                } else {
                    warnings.append("Wireless client table timed out (\(reason)).")
                }
            }
        }

        guard successCount > 0 else {
            let summary = diagnostics.first?.message ?? "All router pages failed to respond."
            DiagnosticsLogger.shared.record(
                level: .error,
                category: "RouterSync",
                message: "Full dashboard sync failed (0/6 endpoints succeeded)",
                reason: summary
            )
            throw RouterError.networkError(summary)
        }

        let devices = mergeDevices(lanHTML: lanHTML, staHTML: staHTML, nicknames: nicknames)
        if !staInfoCircuitOpen || forceProbeStaInfo {
            DiagnosticsLogger.shared.record(
                level: warnings.isEmpty ? .info : .fallback,
                category: "RouterSync",
                message: "Dashboard sync finished (\(successCount)/6 endpoints OK, \(devices.count) devices)",
                reason: warnings.joined(separator: " | "),
                fallbackUsed: warnings.isEmpty ? nil : "Partial dashboard rendered with available endpoints"
            )
        }

        return DashboardBundle(
            deviceInfo: deviceInfo,
            wanStatus: wanStatus,
            band24: band24,
            band5: band5,
            devices: devices,
            endpointHealth: diagnostics,
            warnings: warnings,
            fetchedAt: Date()
        )
    }

    func fetchSecurityAudit(bundle: DashboardBundle?, dnsConnected: Bool) async -> SecurityAuditReport {
        let targets = [
            "firewall.cgi",
            "access_control.cgi",
            "macfilter.cgi",
            "urlfilter.cgi",
            "dns.cgi"
        ]
        var pages: [(endpoint: String, html: String?, durationMs: Int, error: String?)] = []

        if isLoggedIn {
            for path in targets {
                let start = Date()
                do {
                    let html = try await authenticatedGet(path: path, timeout: min(endpointTimeout, 10))
                    let ms = Int(Date().timeIntervalSince(start) * 1000)
                    pages.append((path, html, ms, nil))
                } catch {
                    let ms = Int(Date().timeIntervalSince(start) * 1000)
                    pages.append((path, nil, ms, error.localizedDescription))
                }
            }
            DiagnosticsLogger.shared.record(
                level: .info,
                category: "SecurityAudit",
                message: "Completed read-only security audit across \(pages.filter { $0.html != nil }.count)/\(targets.count) router endpoints"
            )
        }

        return NokiaSecurityParser.buildReport(bundle: bundle, dnsConnected: dnsConnected, pages: pages)
    }

    private func probeEndpoint(
        path: String,
        label: String,
        timeout: TimeInterval,
        diagnostics: inout [EndpointDiagnostic],
        onSuccess: (String) throws -> Void,
        onFailure: (String) -> Void
    ) async {
        let start = Date()
        do {
            let html = try await authenticatedGet(path: path, timeout: timeout)
            try onSuccess(html)
            let ms = Int(Date().timeIntervalSince(start) * 1000)
            diagnostics.append(EndpointDiagnostic(
                endpoint: path,
                label: label,
                status: .ok,
                durationMs: ms,
                message: "Loaded cleanly"
            ))
        } catch {
            let ms = Int(Date().timeIntervalSince(start) * 1000)
            let reason = error.localizedDescription
            diagnostics.append(EndpointDiagnostic(
                endpoint: path,
                label: label,
                status: .failed,
                durationMs: ms,
                message: reason
            ))
            DiagnosticsLogger.shared.record(
                level: .error,
                category: "RouterSync",
                message: "\(path) failed after \(ms) ms",
                reason: reason
            )
            onFailure(reason)
        }
    }

    func applyWiFiSettings(
        draft: WiFiBandDraft,
        reason: String
    ) async throws -> (before: WiFiConfigSnapshot, after: WiFiBandSettings) {
        let path = (draft.band == .band5GHz) ? "wlan_config.cgi?v=11ac" : "wlan_config.cgi"
        let wlID = (draft.band == .band5GHz) ? "5" : "1"

        let currentHTML = try await authenticatedGet(path: path, timeout: max(endpointTimeout, 2))
        let parsed = try parseWiFiBand(band: draft.band, wlID: wlID, from: currentHTML)

        guard !parsed.pskPlaintext.isEmpty else {
            throw RouterError.missingSafetyData("Could not read current Wi-Fi passphrase from router memory.")
        }
        guard let csrf = NokiaParser.extractCSRFToken(from: currentHTML) else {
            throw RouterError.missingSafetyData("Missing security token (csrf_token) on Wi-Fi settings page.")
        }
        let pubkey = NokiaParser.extractPublicKey(from: currentHTML) ?? cachedPubKey
        guard let pubkey, !pubkey.isEmpty else {
            throw RouterError.missingSafetyData("Missing router encryption key.")
        }

        let snapshot = parsed.settings.toSnapshot(reason: reason)
        LocalDatabase.shared.saveSnapshot(snapshot)

        var pairs: [(String, String)] = []
        if draft.enabled {
            pairs.append(("wl_enable", "on"))
        }

        if draft.band == .band24GHz {
            let mode = parsed.settings.standard.isEmpty ? "b,g,n" : parsed.settings.standard
            pairs.append(("wl_mode", mode))
            pairs.append(("wl_NChannelwidth", draft.bandwidthCode))
        } else {
            pairs.append(("wl_bandwidth", draft.bandwidthCode))
        }

        pairs.append(("banned_channels_value", ""))
        pairs.append(("wl_channel", draft.channel))
        pairs.append(("wl_power", draft.transmitPower))
        pairs.append(("wl_wmm", draft.wmmEnabled ? "1" : "0"))
        pairs.append(("total_max_user", String(parsed.settings.totalMaxUsers)))
        pairs.append(("wl_id", wlID))
        pairs.append(("wl_ssid", parsed.settings.ssid))
        pairs.append(("wl_ssidname", parsed.settings.ssid))
        pairs.append(("wl_en", draft.enabled ? "1" : "0"))
        pairs.append(("wl_broad", parsed.settings.ssidBroadcast ? "1" : "0"))
        pairs.append(("port_mode", "2"))
        pairs.append(("wl_isolation", parsed.settings.isolationEnabled ? "1" : "0"))
        pairs.append(("isReboot", "0"))
        pairs.append(("max_user", String(parsed.settings.maxUsers)))

        if draft.band == .band24GHz {
            pairs.append(("wl_encryptmode", "Private"))
            pairs.append(("wl_weptype", "None"))
            pairs.append(("wepKeyBit", "40-bit"))
            pairs.append(("wepKey1", ""))
            pairs.append(("wl_wpaver", draft.securityProfile == .wpa2AES ? "11i" : "WPAand11i"))
            pairs.append(("wpaenc", draft.securityProfile == .wpa2AES ? "AESEncryption" : "TKIPandAESEncryption"))
        } else {
            pairs.append(("wl_encryptmode", draft.securityProfile == .wpa2AES ? "Private1" : "Private2"))
        }

        pairs.append(("wpaKey", parsed.pskPlaintext))
        pairs.append(("radius_ser", "0.0.0.0"))
        pairs.append(("radius_port", "1812"))
        pairs.append(("radius_pwd", ""))
        pairs.append(("radius_ser2", "0.0.0.0"))
        pairs.append(("radius_port2", "1812"))
        pairs.append(("radius_pwd2", ""))
        pairs.append(("account_port", "1813"))
        pairs.append(("account_key", parsed.accountingSecretPlaintext))
        pairs.append(("account_time", "0"))
        pairs.append(("wl_wps", parsed.settings.wpsEnabled ? "1" : "0"))
        pairs.append(("wl_wpsmode", "pbc"))
        pairs.append(("wl_pin", ""))
        pairs.append(("dnName", "dfault"))
        pairs.append(("newDomain", ""))
        pairs.append(("wanList", "-2"))
        pairs.append(("nofIP", "24"))
        pairs.append(("csrf_token", csrf))

        let encodedForm = NokiaCrypto.formEncode(pairs)
        let encryptedBody = try NokiaCrypto.encryptPostData(pemPublicKey: pubkey, plaintext: encodedForm)

        let saveAction = (draft.band == .band5GHz) ? "wlan_config.cgi?do_config_glb11ac" : "wlan_config.cgi?do_config_glb"
        let base = try makeBaseURL(host: credentials?.routerHost ?? "")
        guard let saveURL = URL(string: saveAction, relativeTo: base)?.absoluteURL else {
            throw RouterError.invalidHost
        }

        let (saveResp, _, saveText) = try await rawPost(url: saveURL, body: encryptedBody, timeout: max(endpointTimeout, 2))
        guard saveResp.statusCode == 200, saveText.contains("success") || !NokiaParser.isLoginPage(saveText) else {
            DiagnosticsLogger.shared.record(
                level: .error,
                category: "WiFiWrite",
                message: "Router rejected \(draft.band.rawValue) update",
                reason: "HTTP \(saveResp.statusCode): \(saveText)"
            )
            throw RouterError.unexpectedResponse("Router returned HTTP \(saveResp.statusCode): \(saveText)")
        }

        var lastError: Error?
        for _ in 1...6 {
            try? await Task.sleep(nanoseconds: applyVerifyDelayNs)
            do {
                let verifyHTML = try await authenticatedGet(path: path, timeout: endpointTimeout)
                let verified = try parseWiFiBand(band: draft.band, wlID: wlID, from: verifyHTML).settings
                LocalDatabase.shared.appendAudit(
                    action: "Updated \(draft.band.rawValue)",
                    details: "Channel: \(draft.channel), Width code: \(draft.bandwidthCode), Power: \(draft.transmitPower)%, Security: \(draft.securityProfile.rawValue)",
                    succeeded: true
                )
                DiagnosticsLogger.shared.record(
                    level: .info,
                    category: "WiFiWrite",
                    message: "Verified \(draft.band.rawValue) update cleanly (Ch \(verified.currentChannelInUse), \(verified.bandwidthDisplay))"
                )
                return (snapshot, verified)
            } catch {
                lastError = error
            }
        }

        DiagnosticsLogger.shared.record(
            level: .error,
            category: "WiFiWrite",
            message: "Verification after \(draft.band.rawValue) update timed out",
            reason: lastError?.localizedDescription ?? "Unknown timeout"
        )
        throw lastError ?? RouterError.networkError("Router applied settings, but reconnection took longer than expected.")
    }

    // MARK: - HTTP Helpers

    private func authenticatedGet(path: String, timeout: TimeInterval = 20) async throws -> String {
        guard let creds = credentials else {
            throw RouterError.notAuthenticated
        }
        let base = try makeBaseURL(host: creds.routerHost)
        guard let url = URL(string: path, relativeTo: base)?.absoluteURL else {
            throw RouterError.invalidHost
        }

        let (_, _, html) = try await rawGet(url: url, timeout: timeout)
        if NokiaParser.isLoginPage(html) {
            DiagnosticsLogger.shared.record(
                level: .fallback,
                category: "RouterAuth",
                message: "Session expired while loading \(path); re-authenticating automatically"
            )
            try await login(credentials: creds)
            let (_, _, retryHTML) = try await rawGet(url: url, timeout: timeout)
            if NokiaParser.isLoginPage(retryHTML) {
                throw RouterError.notAuthenticated
            }
            return retryHTML
        }
        return html
    }

    private func rawGet(url: URL, timeout: TimeInterval) async throws -> (HTTPURLResponse, Data, String) {
        var req = URLRequest(url: url, timeoutInterval: timeout)
        req.httpMethod = "GET"
        req.httpShouldHandleCookies = false
        req.setValue("close", forHTTPHeaderField: "Connection")
        req.setValue("Mozilla/5.0 (Macintosh; Intel Mac OS X) HomeWiFi/1.0", forHTTPHeaderField: "User-Agent")
        applyCookieHeader(to: &req)

        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: req)
        } catch {
            throw RouterError.networkError(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else {
            throw RouterError.unexpectedResponse("Non-HTTP response")
        }
        captureCookies(from: http, url: url)
        let text = String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
        return (http, data, text)
    }

    private func rawPost(url: URL, body: String, timeout: TimeInterval) async throws -> (HTTPURLResponse, Data, String) {
        var req = URLRequest(url: url, timeoutInterval: timeout)
        req.httpMethod = "POST"
        req.httpBody = Data(body.utf8)
        req.httpShouldHandleCookies = false
        req.setValue("close", forHTTPHeaderField: "Connection")
        req.setValue("application/x-www-form-urlencoded; charset=UTF-8", forHTTPHeaderField: "Content-Type")
        req.setValue("XMLHttpRequest", forHTTPHeaderField: "X-Requested-With")
        applyCookieHeader(to: &req)

        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: req)
        } catch {
            throw RouterError.networkError(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else {
            throw RouterError.unexpectedResponse("Non-HTTP response")
        }
        captureCookies(from: http, url: url)
        let text = String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
        return (http, data, text)
    }

    private func applyCookieHeader(to request: inout URLRequest) {
        guard !cookieJar.isEmpty else { return }
        let header = cookieJar
            .sorted { $0.key < $1.key }
            .map { "\($0.key)=\($0.value)" }
            .joined(separator: "; ")
        request.setValue(header, forHTTPHeaderField: "Cookie")
    }

    private func captureCookies(from response: HTTPURLResponse, url: URL) {
        var stringHeaders: [String: String] = [:]
        for (k, v) in response.allHeaderFields {
            if let ks = k as? String, let vs = v as? String {
                stringHeaders[ks] = vs
            }
        }
        let parsed = HTTPCookie.cookies(withResponseHeaderFields: stringHeaders, for: url)
        for cookie in parsed {
            cookieJar[cookie.name] = cookie.value
        }
    }

    private func makeBaseURL(host: String) throws -> URL {
        let trimmed = host
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "http://", with: "")
            .replacingOccurrences(of: "https://", with: "")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty, let url = URL(string: "http://\(trimmed)/") else {
            throw RouterError.invalidHost
        }
        return url
    }

    // MARK: - Parsers

    private func parseDeviceInfo(from html: String) -> RouterDeviceInfo {
        let dev = (try? NokiaParser.extractJSObject(named: "dev_info", from: html)) ?? [:]
        let mem = (try? NokiaParser.extractJSObject(named: "mem_info", from: html)) ?? [:]
        let cpu = (try? NokiaParser.extractJSObject(named: "cpu_temperatureinfo", from: html)) ?? [:]
        let gpon = (try? NokiaParser.extractJSObject(named: "gpon_status", from: html)) ?? [:]

        let model = firstNonEmpty(dev, keys: ["ModelName", "ProductClass", "DeviceName"]) ?? "Nokia G-140W-F"
        let sw = firstNonEmpty(dev, keys: ["SoftwareVersion", "SwVersion"]) ?? "—"
        let hw = firstNonEmpty(dev, keys: ["HardwareVersion", "HwVersion"]) ?? "—"
        let serial = firstNonEmpty(dev, keys: ["SerialNumber", "SN"]) ?? "—"
        let uptime = NokiaParser.int(dev, "UpTime", default: NokiaParser.int(dev, "uptime", default: 0))

        var memPct = NokiaParser.int(mem, "MemoryUsage", default: NokiaParser.int(mem, "mem_usage", default: -1))
        if memPct < 0 {
            let total = NokiaParser.int(mem, "Total", default: NokiaParser.int(mem, "MemTotal", default: 0))
            let free = NokiaParser.int(mem, "Free", default: NokiaParser.int(mem, "MemFree", default: 0))
            if total > 0 {
                memPct = max(0, min(100, Int((Double(total - free) / Double(total)) * 100.0)))
            } else {
                memPct = 0
            }
        }

        let temp = firstNonEmpty(cpu, keys: ["CPUTemp", "Temperature", "cpu_temp", "CpuTemperature", "temperature"]) ?? "—"
        let gponState = firstNonEmpty(gpon, keys: ["Status", "LinkStatus", "PONStatus", "gpon_status"]) ?? "Registered"

        let rawRx = firstNonEmpty(gpon, keys: ["RXPower", "RxPower", "rx_power", "OpticalSignalLevel"]) ?? "—"
        let rx = formatGPONRxPower(rawRx)
        let rawTx = firstNonEmpty(gpon, keys: ["TXPower", "TxPower", "tx_power", "TransmitOpticalLevel"]) ?? "—"
        let tx = formatGPONTxPower(rawTx)

        return RouterDeviceInfo(
            modelName: model,
            softwareVersion: sw,
            hardwareVersion: hw,
            serialNumber: serial,
            uptimeSeconds: uptime,
            memoryUsagePercent: memPct,
            cpuTempCelsius: temp,
            gponLinkStatus: gponState,
            rxPowerDbm: rx,
            txPowerDbm: tx
        )
    }

    private func formatGPONRxPower(_ raw: String) -> String {
        let cleaned = raw.replacingOccurrences(of: "dBm", with: "", options: .caseInsensitive)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let val = Double(cleaned), val > 10.0 {
            // Nokia G-140W-F GPON DOM reports Rx optical power in 0.1 uW (0.0001 mW)
            let dbm = 10.0 * log10(val / 10000.0)
            return String(format: "%.1f", dbm)
        }
        return cleaned.isEmpty ? "—" : cleaned
    }

    private func formatGPONTxPower(_ raw: String) -> String {
        let cleaned = raw.replacingOccurrences(of: "dBm", with: "", options: .caseInsensitive)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let val = Double(cleaned), val > 1000.0 {
            let dbm = 10.0 * log10(val / 100000.0)
            return String(format: "%.1f", dbm)
        }
        return cleaned.isEmpty ? "—" : cleaned
    }

    private func parseWANStatus(from html: String) -> WANStatusInfo {
        let outerList = ((try? NokiaParser.extractJSArray(named: "wan_conns", from: html)) as? [[String: Any]]) ?? []
        var candidates: [[String: Any]] = []
        for entry in outerList {
            if let ppp = entry["pppConns"] as? [[String: Any]] {
                candidates.append(contentsOf: ppp)
            }
            if let ip = entry["ipConns"] as? [[String: Any]] {
                candidates.append(contentsOf: ip)
            }
            candidates.append(entry)
        }

        let primary = candidates.first(where: {
            NokiaParser.str($0, "ConnectionStatus").lowercased() == "connected"
        }) ?? candidates.first(where: {
            !(firstNonEmpty($0, keys: ["ExternalIPAddress", "IPAddress"]) ?? "").isEmpty
        }) ?? candidates.first ?? [:]

        return WANStatusInfo(
            connectionStatus: firstNonEmpty(primary, keys: ["ConnectionStatus", "Status"]) ?? "Unknown",
            serviceName: firstNonEmpty(primary, keys: ["PPPoEACName", "Name", "ServiceList"]) ?? "Fiber WAN",
            externalIPv4: firstNonEmpty(primary, keys: ["ExternalIPAddress", "IPAddress"]) ?? "—",
            dnsServers: firstNonEmpty(primary, keys: ["DNSServers", "DNS"]) ?? "—",
            uptimeSeconds: NokiaParser.int(primary, "Uptime", default: NokiaParser.int(primary, "UpTime", default: 0))
        )
    }

    private struct ParsedWiFiBand {
        let settings: WiFiBandSettings
        let pskPlaintext: String
        let accountingSecretPlaintext: String
    }

    private func parseWiFiBand(band: WiFiBand, wlID: String, from html: String) throws -> ParsedWiFiBand {
        let allConfigs = try NokiaParser.extractJSObject(named: "wlan_config", from: html)
        guard let entry = allConfigs[wlID] as? [String: Any] else {
            throw NokiaParserError.missingField("wlan_config[\(wlID)]")
        }

        let enabled = NokiaParser.bool(entry, "Enable", default: true)
        let ssid = NokiaParser.str(entry, "SSID")
        let broadcast = NokiaParser.bool(entry, "SSIDAdvertisementEnabled", default: true)
        let standard = NokiaParser.str(entry, "Standard", default: band == .band5GHz ? "a,n,ac" : "b,g,n")
        let autoChannel = NokiaParser.bool(entry, "AutoChannelEnable", default: false)
        let channelNum = NokiaParser.str(entry, "Channel", default: "Auto")
        let inUse = NokiaParser.str(entry, "ChannelsInUse", default: channelNum)

        let rawWidthCode = NokiaParser.str(entry, "X_CT_COM_ChannelWidth")
        let rawWidthMHz = NokiaParser.str(entry, "X_ASB_COM_OperatingChannelBandwidth")
        let (bwCode, bwDisplay) = normalizeBandwidth(band: band, code: rawWidthCode, label: rawWidthMHz)

        let txPower = NokiaParser.str(entry, "X_CT_COM_Powerlevel", default: "100")
        let wmm = NokiaParser.bool(entry, "WMMEnable", default: true)
        let isolation = NokiaParser.bool(entry, "IsolationEnable", default: false)
        let wps = NokiaParser.bool(entry, "WPSEnable", default: false)
        let maxUsers = NokiaParser.int(entry, "MaxAssociations", default: 32)
        let totalMax = NokiaParser.int(entry, "TotalMaxUser", default: 32)
        let beaconType = NokiaParser.str(entry, "BeaconType", default: "11i")
        let wpaModes = NokiaParser.str(entry, "WPAEncryptionModes", default: "AESEncryption")

        var pskPlain = ""
        if let key = decKey, let iv = decIV,
           let psks = entry["psks"] as? [String: Any],
           let slot1 = psks["1"] as? [String: Any] {
            let encPSK = NokiaParser.str(slot1, "PreSharedKey")
            pskPlain = NokiaCrypto.decryptRouterString(encPSK, decKey: key, decIV: iv) ?? ""
        }

        var acctPlain = ""
        let acctVarName = (band == .band5GHz) ? "Accounting_5Ghz" : "Accounting_2Ghz"
        if let key = decKey, let iv = decIV,
           let acctAll = try? NokiaParser.extractJSObject(named: acctVarName, from: html),
           let acctEntry = acctAll[wlID] as? [String: Any] {
            let encSecret = NokiaParser.str(acctEntry, "Secret")
            acctPlain = NokiaCrypto.decryptRouterString(encSecret, decKey: key, decIV: iv) ?? ""
        }

        let settings = WiFiBandSettings(
            band: band,
            wlID: Int(wlID) ?? (band == .band5GHz ? 5 : 1),
            enabled: enabled,
            ssid: ssid,
            ssidBroadcast: broadcast,
            standard: standard,
            autoChannel: autoChannel,
            channel: autoChannel ? "Auto" : channelNum,
            currentChannelInUse: inUse,
            bandwidthCode: bwCode,
            bandwidthDisplay: bwDisplay,
            transmitPower: txPower,
            wmmEnabled: wmm,
            isolationEnabled: isolation,
            wpsEnabled: wps,
            maxUsers: maxUsers,
            totalMaxUsers: totalMax,
            beaconType: beaconType,
            wpaEncryptionModes: wpaModes
        )
        return ParsedWiFiBand(settings: settings, pskPlaintext: pskPlain, accountingSecretPlaintext: acctPlain)
    }

    private func mergeDevices(
        lanHTML: String,
        staHTML: String,
        nicknames: [String: DeviceNicknameRecord]
    ) -> [MergedNetworkDevice] {
        let lanEntries = lanHTML.isEmpty ? [] : (((try? NokiaParser.extractJSArray(named: "device_cfg", from: lanHTML)) as? [[String: Any]]) ?? [])
        let staRaw = staHTML.isEmpty ? [] : ((try? NokiaParser.extractJSArray(named: "wlan_client", from: staHTML)) ?? [])

        var flattenedStations: [[String: Any]] = []
        for item in staRaw {
            if let list = item as? [[String: Any]] {
                flattenedStations.append(contentsOf: list)
            } else if let single = item as? [String: Any] {
                flattenedStations.append(single)
            }
        }

        var stationsByMac: [String: [String: Any]] = [:]
        for st in flattenedStations {
            let mac = NokiaParser.str(st, "AssociatedDeviceMACAddress").lowercased()
            guard !mac.isEmpty else { continue }
            let sig = NokiaParser.int(st, "SignalStrength", default: 0)
            if let existing = stationsByMac[mac] {
                let existingSig = NokiaParser.int(existing, "SignalStrength", default: 0)
                if sig < 0 && (existingSig >= 0 || sig > existingSig) {
                    stationsByMac[mac] = st
                }
            } else {
                stationsByMac[mac] = st
            }
        }

        var lanByMac: [String: [String: Any]] = [:]
        for dev in lanEntries {
            let mac = NokiaParser.str(dev, "MACAddress").lowercased()
            if !mac.isEmpty {
                lanByMac[mac] = dev
            }
        }

        let allMacs = Set(lanByMac.keys).union(stationsByMac.keys)
        var results: [MergedNetworkDevice] = []

        for mac in allMacs {
            let lan = lanByMac[mac]
            let sta = stationsByMac[mac]

            let ip = lan.map { NokiaParser.str($0, "IPAddress") } ?? ""
            let host = lan.map { NokiaParser.str($0, "HostName") } ?? ""
            let ifaceType = lan.map { NokiaParser.str($0, "InterfaceType") } ?? ""
            let lanActive = lan.map { NokiaParser.bool($0, "Active", default: false) } ?? false
            let lease = lan.map { NokiaParser.int($0, "LeaseTimeRemaining", default: 0) }

            let ssid = sta.map { NokiaParser.str($0, "SSID") } ?? ""
            let sig = sta.map { NokiaParser.int($0, "SignalStrength", default: 0) }
            let staActive = (sig ?? 0) < 0
            let channel = sta.map { NokiaParser.int($0, "Channel", default: 0) } ?? 0
            let downKbps = sta.map { NokiaParser.int($0, "LastDataDownlinkRate", default: 0) } ?? 0
            let upKbps = sta.map { NokiaParser.int($0, "LastDataUplinkRate", default: 0) } ?? 0
            let std = sta.map { NokiaParser.str($0, "OperatingStandard") }
            let connSec = sta.map { NokiaParser.int($0, "X_ASB_COM_ConnectedTime", default: 0) }

            let band: String
            if ifaceType == "802.11ac" || channel > 14 || ssid.uppercased().contains("5G") {
                band = "5 GHz"
            } else if ifaceType == "802.11" || (channel >= 1 && channel <= 14) || ssid.uppercased().contains("4G") || ssid.uppercased().contains("2.4") {
                band = "2.4 GHz"
            } else if !ifaceType.isEmpty {
                band = ifaceType
            } else {
                band = "Wired / Unknown"
            }

            let nickRecord = nicknames[mac]
            let vendor = MacVendorLookup.vendor(for: mac, hostname: host)
            let isPrivate = MacVendorLookup.isPrivateRandomizedMAC(mac)

            results.append(
                MergedNetworkDevice(
                    id: mac,
                    mac: mac,
                    ipAddress: ip.isEmpty ? "—" : ip,
                    hostname: host,
                    vendor: vendor,
                    nickname: nickRecord?.nickname ?? "",
                    notes: nickRecord?.notes ?? "",
                    isTrusted: nickRecord?.isTrusted ?? false,
                    isPrivateMAC: isPrivate,
                    isActive: lanActive || staActive,
                    band: band,
                    ssid: ssid,
                    signalDbm: staActive ? sig : nil,
                    downlinkMbps: downKbps > 0 ? Double(downKbps) / 1000.0 : nil,
                    uplinkMbps: upKbps > 0 ? Double(upKbps) / 1000.0 : nil,
                    operatingStandard: (std?.isEmpty == false) ? std : nil,
                    connectedSeconds: (connSec ?? 0) > 0 ? connSec : nil,
                    leaseRemainingSeconds: lease
                )
            )
        }

        return results.sorted { a, b in
            if a.isActive != b.isActive { return a.isActive && !b.isActive }
            if a.isUnrecognized != b.isUnrecognized { return a.isUnrecognized && !b.isUnrecognized }
            if a.band != b.band { return a.band > b.band }
            return a.displayName.localizedCaseInsensitiveCompare(b.displayName) == .orderedAscending
        }
    }

    private func normalizeBandwidth(band: WiFiBand, code: String, label: String) -> (String, String) {
        if band == .band5GHz {
            if label.contains("80") || code == "2" { return ("2", "80 MHz") }
            if label.contains("40") || code == "1" { return ("1", "40 MHz") }
            if label.contains("20") || code == "0" { return ("0", "20 MHz") }
            return ("2", "80 MHz")
        } else {
            if label == "20MHz" || code == "0" { return ("0", "20 MHz") }
            if label == "40MHz" || code == "1" { return ("1", "40 MHz") }
            if label.contains("20/40") || code == "2" { return ("2", "20/40 MHz (Auto)") }
            return ("0", "20 MHz")
        }
    }

    private func firstNonEmpty(_ dict: [String: Any], keys: [String]) -> String? {
        for key in keys {
            let value = NokiaParser.str(dict, key).trimmingCharacters(in: .whitespacesAndNewlines)
            if !value.isEmpty {
                return value
            }
        }
        return nil
    }
}
