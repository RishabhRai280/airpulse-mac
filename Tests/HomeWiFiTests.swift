import CommonCrypto
import Darwin
import Foundation
import Security

// MARK: - Lightweight Assertion Harness

private struct TestFailure: Error, CustomStringConvertible {
    let description: String
}

private func assertTrue(_ cond: @autoclosure () -> Bool, _ message: String) throws {
    if !cond() {
        throw TestFailure(description: "Assertion failed: \(message)")
    }
}

private func assertEqual<T: Equatable>(_ actual: T, _ expected: T, _ message: String) throws {
    if actual != expected {
        throw TestFailure(description: "\(message) — expected '\(expected)', got '\(actual)'")
    }
}

private func base64URLDecode(_ escaped: String) -> Data? {
    var b64 = escaped
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
        .replacingOccurrences(of: ".", with: "=")
    let rem = b64.count % 4
    if rem > 0 {
        b64 += String(repeating: "=", count: 4 - rem)
    }
    return Data(base64Encoded: b64)
}

private func parseFormEncoded(_ text: String) -> [String: String] {
    var out: [String: String] = [:]
    for pair in text.split(separator: "&", omittingEmptySubsequences: true) {
        let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        let key = String(parts[0]).removingPercentEncoding ?? String(parts[0])
        let rawVal = parts.count > 1 ? String(parts[1]).replacingOccurrences(of: "+", with: " ") : ""
        let val = rawVal.removingPercentEncoding ?? rawVal
        out[key] = val
    }
    return out
}

// MARK: - Local POSIX-Socket Mock Nokia G-140W-F Router

private final class MockNokiaRouter: @unchecked Sendable {
    enum StaInfoMode {
        case normal
        case timeout
    }

    let port: UInt16
    let pemPublicKey: String
    private let privateKey: SecKey
    private let listenFD: Int32
    private var running = true
    private let queue = DispatchQueue(label: "mock.nokia.router", attributes: .concurrent)
    private let stateLock = NSLock()

    var staInfoMode: StaInfoMode = .normal
    var failNextAuthenticatedRequestAsExpiredSession = false
    var useNokiaCookieRedirectStub = false
    var stallAllEndpoints = false
    var savedChannel5G = "44"
    var savedBandwidth5G = "2"
    var savedIsolation5G = "0"
    var lastSubmittedWPAKey: String?
    var lastSubmittedChannel5G: String?
    var lastSubmittedIsolation5G: String?
    var requestLog: [String] = []

    private var currentSessionSID = "MOCKSID123"
    private var clientDecKey: Data?
    private var clientDecIV: Data?
    private let expectedUser = "MockAdmin"
    private let expectedPass = "MockPass#2026"
    private let mockPSK5GPlain = "MockSuperSecretWiFiKey5G"
    private let mockPSK24Plain = "MockSuperSecretWiFiKey24"
    private let mockCSRF = "csrfMockToken98765"

    init() throws {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048
        ]
        var cfErr: Unmanaged<CFError>?
        guard let priv = SecKeyCreateRandomKey(attrs as CFDictionary, &cfErr),
              let pub = SecKeyCopyPublicKey(priv),
              let pubDER = SecKeyCopyExternalRepresentation(pub, &cfErr) as Data? else {
            throw TestFailure(description: "Failed to create ephemeral test RSA keypair")
        }
        self.privateKey = priv
        let b64 = pubDER.base64EncodedString()
        self.pemPublicKey = "-----BEGIN RSA PUBLIC KEY-----\n\(b64)\n-----END RSA PUBLIC KEY-----"

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw TestFailure(description: "socket() failed")
        }
        var yes: Int32 = 1
        Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            Darwin.close(fd)
            throw TestFailure(description: "bind() failed")
        }
        guard Darwin.listen(fd, 32) == 0 else {
            Darwin.close(fd)
            throw TestFailure(description: "listen() failed")
        }

        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(fd, sa, &len)
            }
        }
        self.port = UInt16(bigEndian: boundAddr.sin_port)
        self.listenFD = fd

        startAcceptLoop()
    }

    var hostString: String { "127.0.0.1:\(port)" }

    func resetRequestLog() {
        stateLock.lock()
        requestLog.removeAll()
        stateLock.unlock()
    }

    func getRequestLog() -> [String] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return requestLog
    }

    func stop() {
        stateLock.lock()
        running = false
        stateLock.unlock()
        Darwin.close(listenFD)
    }

    private func startAcceptLoop() {
        queue.async { [weak self] in
            while let self = self {
                self.stateLock.lock()
                let active = self.running
                self.stateLock.unlock()
                if !active { break }

                var clientAddr = sockaddr_in()
                var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.accept(self.listenFD, sa, &addrLen)
                    }
                }
                if clientFD < 0 { break }
                self.queue.async {
                    self.handleClient(fd: clientFD)
                }
            }
        }
    }

    private func handleClient(fd: Int32) {
        defer { Darwin.close(fd) }
        guard let (method, path, headers, body) = readHTTPRequest(fd: fd) else { return }

        stateLock.lock()
        requestLog.append("\(method) \(path)")
        let shouldStallAll = stallAllEndpoints
        let currentStaMode = staInfoMode
        let sid = currentSessionSID
        let useCookieStub = useNokiaCookieRedirectStub
        stateLock.unlock()

        if shouldStallAll && path != "/" && !path.hasPrefix("/login.cgi") {
            Thread.sleep(forTimeInterval: 1.5)
        }

        if path == "/" {
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: loginHTML())
            return
        }

        if path == "/login.cgi" && method == "POST" {
            handleLogin(fd: fd, body: body)
            return
        }

        let cookieHeader = headers["cookie"] ?? ""
        guard cookieHeader.contains("sid=\(sid)") else {
            let expiredBody = useCookieStub ? cookieRedirectStub() : loginHTML()
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: expiredBody)
            return
        }

        stateLock.lock()
        let expireOnce = failNextAuthenticatedRequestAsExpiredSession
        if expireOnce {
            failNextAuthenticatedRequestAsExpiredSession = false
            currentSessionSID = "MOCKSID999"
        }
        stateLock.unlock()
        if expireOnce {
            let expiredBody = useCookieStub ? cookieRedirectStub() : loginHTML()
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: expiredBody)
            return
        }

        if path == "/device_status.cgi" {
            let html = """
            <script>
            var dev_info = {ModelName: 'G-140W-F', SoftwareVersion: '3FE49354', HardwareVersion: '3FE49160', SerialNumber: 'ALCLMock01', UpTime: 91234};
            var mem_info = {"Total": 248828, "Free": 44164};
            var cpu_temperatureinfo = {"CPUTemp": "42.6\\n"};
            var gpon_status = {Status: 'Up', RXPower: 420, TXPower: 153390};
            </script>
            """
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: html)
        } else if path == "/show_wan_status.cgi?ipv4" {
            let html = """
            <script>
            var wan_conns = [{
                pppConns: [{
                    ConnectionStatus: 'Connected',
                    PPPoEACName: 'Fiber_Internet',
                    ExternalIPAddress: '100.64.10.25',
                    DNSServers: '8.8.8.8,198.51.100.2',
                    Uptime: 88000
                }],
                ipConns: []
            }];
            </script>
            """
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: html)
        } else if path == "/wlan_config.cgi" && method == "GET" {
            let encPSK = encryptForRouterClient(mockPSK24Plain)
            let encAcct = encryptForRouterClient("acct24")
            let html = """
            <script>
            var pubkey = '\(pemPublicKey.replacingOccurrences(of: "\n", with: "\\\n"))';
            var csrf_token = '\(mockCSRF)';
            var wlan_config = {
                1: {
                    Enable: 1, SSID: 'MockHome_24G', SSIDAdvertisementEnabled: 1,
                    Standard: 'b,g,n', AutoChannelEnable: 0, Channel: 11, ChannelsInUse: 11,
                    X_CT_COM_ChannelWidth: '0', X_ASB_COM_OperatingChannelBandwidth: '20MHz',
                    X_CT_COM_Powerlevel: '100', WMMEnable: 1, IsolationEnable: 0, WPSEnable: 0,
                    MaxAssociations: 32, TotalMaxUser: 32, BeaconType: '11i', WPAEncryptionModes: 'AESEncryption',
                    psks: {1: {PreSharedKey: '\(encPSK)'}},
                }
            };
            var Accounting_2Ghz = {1: {Secret: '\(encAcct)'}};
            </script>
            """
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: html)
        } else if path == "/wlan_config.cgi?v=11ac" && method == "GET" {
            stateLock.lock()
            let ch5 = savedChannel5G
            let bw5 = savedBandwidth5G
            let iso5 = savedIsolation5G
            stateLock.unlock()
            let bwLabel = bw5 == "0" ? "20MHz" : (bw5 == "1" ? "40MHz" : "80MHz")
            let encPSK = encryptForRouterClient(mockPSK5GPlain)
            let encAcct = encryptForRouterClient("acct5")
            let html = """
            <script>
            var pubkey = '\(pemPublicKey.replacingOccurrences(of: "\n", with: "\\\n"))';
            var csrf_token = '\(mockCSRF)';
            var wlan_config = {
                5: {
                    Enable: 1, SSID: 'MockHome_5G', SSIDAdvertisementEnabled: 1,
                    Standard: 'a,n,ac', AutoChannelEnable: 0, Channel: \(ch5), ChannelsInUse: \(ch5),
                    X_CT_COM_ChannelWidth: '\(bw5)', X_ASB_COM_OperatingChannelBandwidth: '\(bwLabel)',
                    X_CT_COM_Powerlevel: '100', WMMEnable: 1, IsolationEnable: \(iso5), WPSEnable: 0,
                    MaxAssociations: 32, TotalMaxUser: 32, BeaconType: '11i', WPAEncryptionModes: 'AESEncryption',
                    psks: {1: {PreSharedKey: '\(encPSK)'}},
                }
            };
            var Accounting_5Ghz = {5: {Secret: '\(encAcct)'}};
            </script>
            """
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: html)
        } else if path == "/lan_status.cgi?wlan" {
            let html = """
            <script>
            var device_cfg = [
                {MACAddress: 'f0:18:98:aa:bb:cc', IPAddress: '192.168.1.10', HostName: 'MacBook-Pro', InterfaceType: '802.11ac', Active: true, LeaseTimeRemaining: 43200},
                {MACAddress: '98:fa:2e:11:22:33', IPAddress: '192.168.1.15', HostName: 'PlayStation5', InterfaceType: '802.11', Active: true, LeaseTimeRemaining: 40000}
            ];
            </script>
            """
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: html)
        } else if path == "/sta_info.cgi" {
            if currentStaMode == .timeout {
                Thread.sleep(forTimeInterval: 1.5)
                return
            }
            let html = """
            <script>
            var wlan_client = [[
                {AssociatedDeviceMACAddress: 'f0:18:98:aa:bb:cc', SSID: 'MockHome_5G', SignalStrength: -58, Channel: 44, LastDataDownlinkRate: 585000, LastDataUplinkRate: 520000, OperatingStandard: 'ac', X_ASB_COM_ConnectedTime: 4200}
            ]];
            </script>
            """
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: html)
        } else if path == "/wlan_config.cgi?do_config_glb11ac" && method == "POST" {
            guard let plaintext = decryptIncomingPostBody(body) else {
                sendHTTP(fd: fd, status: 400, statusText: "Bad Request", headers: [:], body: "decrypt failed")
                return
            }
            let params = parseFormEncoded(plaintext)
            guard params["csrf_token"] == mockCSRF else {
                sendHTTP(fd: fd, status: 403, statusText: "Forbidden", headers: [:], body: "bad csrf")
                return
            }
            stateLock.lock()
            lastSubmittedWPAKey = params["wpaKey"]
            lastSubmittedChannel5G = params["wl_channel"]
            lastSubmittedIsolation5G = params["wl_isolation"]
            if let ch = params["wl_channel"], ch != "Auto" {
                savedChannel5G = ch
            }
            if let bw = params["wl_bandwidth"] {
                savedBandwidth5G = bw
            }
            if let iso = params["wl_isolation"] {
                savedIsolation5G = iso
            }
            stateLock.unlock()
            sendHTTP(fd: fd, status: 200, statusText: "OK", headers: [:], body: "success")
        } else {
            sendHTTP(fd: fd, status: 404, statusText: "Not Found", headers: [:], body: "Not found")
        }
    }

    private func cookieRedirectStub() -> String {
        #"<script>var Errorinfo ="Bad request for invalid parameter in the coookie.";window.location.replace('/');</script>"#
    }

    private func loginHTML() -> String {
        """
        <html><script>
        var pubkey = '\(pemPublicKey.replacingOccurrences(of: "\n", with: "\\\n"))';
        var nonce = 'mockNonce12345';
        var token = 'mockToken67890';
        // form action="/login.cgi"
        </script></html>
        """
    }

    private func handleLogin(fd: Int32, body: String) {
        guard let plaintext = decryptIncomingPostBody(body) else {
            sendHTTP(fd: fd, status: 400, statusText: "Bad Request", headers: [:], body: "decrypt failed")
            return
        }
        let params = parseFormEncoded(plaintext)
        guard params["username"] == expectedUser,
              params["password"] == expectedPass,
              params["nonce"] == "mockNonce12345",
              params["csrf_token"] == "mockToken67890",
              let encKeyStr = params["enckey"],
              let encIVStr = params["enciv"],
              let kData = base64URLDecode(encKeyStr),
              let ivData = base64URLDecode(encIVStr),
              kData.count == 16, ivData.count == 16 else {
            sendHTTP(fd: fd, status: 401, statusText: "Unauthorized", headers: [:], body: "Invalid credentials")
            return
        }

        stateLock.lock()
        clientDecKey = kData
        clientDecIV = ivData
        let sid = currentSessionSID
        stateLock.unlock()

        sendHTTP(
            fd: fd,
            status: 299,
            statusText: "OK",
            headers: [
                "Set-Cookie": "sid=\(sid); Path=/; HttpOnly",
                "X-SID": sid
            ],
            body: "ok"
        )
    }

    private func decryptIncomingPostBody(_ body: String) -> String? {
        let params = parseFormEncoded(body)
        guard params["encrypted"] == "1",
              let ctStr = params["ct"],
              let ckStr = params["ck"],
              let ckData = base64URLDecode(ckStr),
              let ctData = base64URLDecode(ctStr) else {
            return nil
        }

        var cfErr: Unmanaged<CFError>?
        guard let rsaPlain = SecKeyCreateDecryptedData(privateKey, .rsaEncryptionPKCS1, ckData as CFData, &cfErr) as Data?,
              let aesInfo = String(data: rsaPlain, encoding: .utf8) else {
            return nil
        }
        let parts = aesInfo.split(separator: " ")
        guard parts.count == 2,
              let aesKey = Data(base64Encoded: String(parts[0])),
              let aesIV = Data(base64Encoded: String(parts[1])) else {
            return nil
        }
        guard let decrypted = try? NokiaCrypto.aes128CBCDecrypt(ciphertext: ctData, key: aesKey, iv: aesIV) else {
            return nil
        }
        return String(data: decrypted, encoding: .utf8)
    }

    private func encryptForRouterClient(_ plaintext: String) -> String {
        stateLock.lock()
        let key = clientDecKey
        let iv = clientDecIV
        stateLock.unlock()
        guard let key, let iv,
              let enc = try? NokiaCrypto.aes128CBCEncrypt(plaintext: Data(plaintext.utf8), key: key, iv: iv) else {
            return ""
        }
        return enc.base64EncodedString()
    }

    private func readHTTPRequest(fd: Int32) -> (String, String, [String: String], String)? {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        var headerEndIndex: Int?
        var expectedBodyLength = 0

        while true {
            let n = Darwin.recv(fd, &chunk, chunk.count, 0)
            if n <= 0 { break }
            buffer.append(chunk, count: n)

            if headerEndIndex == nil,
               let range = buffer.range(of: Data("\r\n\r\n".utf8)) {
                headerEndIndex = range.upperBound
                let headerStr = String(decoding: buffer[..<range.lowerBound], as: UTF8.self)
                for line in headerStr.split(separator: "\r\n") {
                    let parts = line.split(separator: ":", maxSplits: 1)
                    if parts.count == 2 && parts[0].lowercased() == "content-length" {
                        expectedBodyLength = Int(parts[1].trimmingCharacters(in: .whitespaces)) ?? 0
                    }
                }
            }
            if let hdrEnd = headerEndIndex, buffer.count >= hdrEnd + expectedBodyLength {
                break
            }
        }

        guard let hdrEnd = headerEndIndex else { return nil }
        let headerStr = String(decoding: buffer[..<hdrEnd], as: UTF8.self)
        let lines = headerStr.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let reqParts = requestLine.split(separator: " ")
        guard reqParts.count >= 2 else { return nil }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }
        let bodyData = buffer[hdrEnd..<min(buffer.count, hdrEnd + expectedBodyLength)]
        let bodyStr = String(decoding: bodyData, as: UTF8.self)
        return (String(reqParts[0]), String(reqParts[1]), headers, bodyStr)
    }

    private func sendHTTP(fd: Int32, status: Int, statusText: String, headers: [String: String], body: String) {
        let bodyData = Data(body.utf8)
        var head = "HTTP/1.1 \(status) \(statusText)\r\n"
        head += "Content-Type: text/html; charset=utf-8\r\n"
        head += "Content-Length: \(bodyData.count)\r\n"
        head += "Connection: close\r\n"
        for (k, v) in headers {
            head += "\(k): \(v)\r\n"
        }
        head += "\r\n"
        var payload = Data(head.utf8)
        payload.append(bodyData)
        _ = payload.withUnsafeBytes { ptr in
            Darwin.send(fd, ptr.baseAddress, payload.count, 0)
        }
    }
}

// MARK: - Local POSIX-Socket Mock DNS Server (NextDNS & AdGuard Home)

private final class MockDNSServer: @unchecked Sendable {
    let port: UInt16
    private let listenFD: Int32
    private var running = true
    private let queue = DispatchQueue(label: "mock.dns.server", attributes: .concurrent)
    private let lock = NSLock()

    var denylist: [(id: String, active: Bool)] = [("ads.example.com", true)]
    var blockedServices: [String] = ["tiktok"]
    var adguardUserRules: [String] = ["||badsite.example^"]

    init() throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw TestFailure(description: "MockDNSServer socket() failed") }
        var yes: Int32 = 1
        Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else { Darwin.close(fd); throw TestFailure(description: "MockDNSServer bind failed") }
        guard Darwin.listen(fd, 32) == 0 else { Darwin.close(fd); throw TestFailure(description: "MockDNSServer listen failed") }

        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(fd, sa, &len)
            }
        }
        self.port = UInt16(bigEndian: boundAddr.sin_port)
        self.listenFD = fd
        startLoop()
    }

    var baseURL: URL { URL(string: "http://127.0.0.1:\(port)/")! }

    func stop() {
        lock.lock()
        running = false
        lock.unlock()
        Darwin.close(listenFD)
    }

    private func startLoop() {
        queue.async { [weak self] in
            while let self = self {
                self.lock.lock()
                let active = self.running
                self.lock.unlock()
                if !active { break }
                var cAddr = sockaddr_in()
                var cLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let cFD = withUnsafeMutablePointer(to: &cAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.accept(self.listenFD, sa, &cLen)
                    }
                }
                if cFD < 0 { break }
                self.queue.async { self.handle(fd: cFD) }
            }
        }
    }

    private func handle(fd: Int32) {
        defer { Darwin.close(fd) }
        var buf = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        var hdrEnd: Int?
        var bodyLen = 0
        while true {
            let n = Darwin.recv(fd, &chunk, chunk.count, 0)
            if n <= 0 { break }
            buf.append(chunk, count: n)
            if hdrEnd == nil, let r = buf.range(of: Data("\r\n\r\n".utf8)) {
                hdrEnd = r.upperBound
                let hdrStr = String(decoding: buf[..<r.lowerBound], as: UTF8.self)
                for line in hdrStr.split(separator: "\r\n") {
                    let parts = line.split(separator: ":", maxSplits: 1)
                    if parts.count == 2 && parts[0].lowercased() == "content-length" {
                        bodyLen = Int(parts[1].trimmingCharacters(in: .whitespaces)) ?? 0
                    }
                }
            }
            if let end = hdrEnd, buf.count >= end + bodyLen { break }
        }
        guard let end = hdrEnd else { return }
        let hdr = String(decoding: buf[..<end], as: UTF8.self)
        let firstLine = hdr.components(separatedBy: "\r\n").first ?? ""
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return }
        let method = String(parts[0])
        let path = String(parts[1])
        let bodyData = buf[end..<min(buf.count, end + bodyLen)]

        // NextDNS mock routes
        if path == "/profiles/abc123" && method == "GET" {
            lock.lock()
            let svcs = blockedServices.map { ["id": $0, "active": true] }
            lock.unlock()
            sendJSON(fd: fd, status: 200, obj: ["data": ["parentalControl": ["services": svcs]]])
        } else if path.hasPrefix("/profiles/abc123/logs") && method == "GET" {
            sendJSON(fd: fd, status: 200, obj: ["data": [
                ["timestamp": "2026-12-06T10:00:00.000Z", "domain": "m.youtube.com", "root": "youtube.com", "status": "default", "clientIp": "192.168.1.74", "reasons": []],
                ["timestamp": "2026-12-06T09:59:00.000Z", "domain": "api.tiktokv.com", "root": "tiktokv.com", "status": "blocked", "clientIp": "192.168.1.71", "reasons": [["name": "Parental Control"]]]
            ]])
        } else if path == "/profiles/abc123/denylist" && method == "GET" {
            lock.lock()
            let items = denylist.map { ["id": $0.id, "active": $0.active] }
            lock.unlock()
            sendJSON(fd: fd, status: 200, obj: ["data": items])
        } else if path == "/profiles/abc123/denylist" && method == "POST" {
            if let obj = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any],
               let dom = obj["id"] as? String {
                lock.lock()
                denylist.removeAll { $0.id == dom }
                denylist.insert((dom, (obj["active"] as? Bool) ?? true), at: 0)
                lock.unlock()
            }
            sendJSON(fd: fd, status: 204, obj: [:])
        } else if path.hasPrefix("/profiles/abc123/denylist/") && method == "DELETE" {
            let dom = String(path.dropFirst("/profiles/abc123/denylist/".count))
            lock.lock()
            denylist.removeAll { $0.id == dom }
            lock.unlock()
            sendJSON(fd: fd, status: 204, obj: [:])
        } else if path.hasPrefix("/profiles/abc123/parentalControl/services/") && method == "PATCH" {
            let svc = String(path.dropFirst("/profiles/abc123/parentalControl/services/".count))
            if let obj = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any],
               let active = obj["active"] as? Bool {
                lock.lock()
                blockedServices.removeAll { $0 == svc }
                if active { blockedServices.append(svc) }
                lock.unlock()
            }
            sendJSON(fd: fd, status: 204, obj: [:])
        }
        // AdGuard Home mock routes
        else if path.hasPrefix("/control/querylog") && method == "GET" {
            sendJSON(fd: fd, status: 200, obj: ["data": [
                ["time": "2026-12-06T10:02:00Z", "question": ["name": "instagram.com."], "client": "192.168.1.74", "reason": "NotFilteredNotFound"],
                ["time": "2026-12-06T10:01:00Z", "question": ["name": "badsite.example."], "client": "192.168.1.74", "reason": "FilteredBlackList"]
            ]])
        } else if path == "/control/filtering/status" && method == "GET" {
            lock.lock()
            let rules = adguardUserRules
            lock.unlock()
            sendJSON(fd: fd, status: 200, obj: ["user_rules": rules])
        } else if path == "/control/filtering/set_rules" && method == "POST" {
            if let obj = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any],
               let rules = obj["rules"] as? [String] {
                lock.lock()
                adguardUserRules = rules
                lock.unlock()
            }
            sendJSON(fd: fd, status: 200, obj: ["status": "ok"])
        } else if path == "/control/blocked_services/get" && method == "GET" {
            lock.lock()
            let svcs = blockedServices
            lock.unlock()
            sendJSON(fd: fd, status: 200, obj: ["ids": svcs, "schedule": ["time_zone": "Local"]])
        } else if path == "/control/blocked_services/update" && method == "PUT" {
            if let obj = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any],
               let ids = obj["ids"] as? [String] {
                lock.lock()
                blockedServices = ids
                lock.unlock()
            }
            sendJSON(fd: fd, status: 200, obj: ["status": "ok"])
        } else {
            sendJSON(fd: fd, status: 404, obj: ["error": "not found"])
        }
    }

    private func sendJSON(fd: Int32, status: Int, obj: [String: Any]) {
        let data = (status == 204) ? Data() : ((try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{}".utf8))
        let head = "HTTP/1.1 \(status) OK\r\nContent-Type: application/json\r\nContent-Length: \(data.count)\r\nConnection: close\r\n\r\n"
        var payload = Data(head.utf8)
        payload.append(data)
        _ = payload.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, payload.count, 0) }
    }
}

// MARK: - Test Suite Runner

@main
struct HomeWiFiTestSuite {
    @MainActor
    static func main() async {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("HomeWiFiTests-\(UUID().uuidString)", isDirectory: true)
        setenv("HOMEWIFI_DATA_DIR", tempDir.path, 1)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        var passed = 0
        var failed = 0

        func runTest(_ name: String, _ block: () async throws -> Void) async {
            do {
                try await block()
                passed += 1
                print("PASS: \(name)")
            } catch {
                failed += 1
                print("FAIL: \(name) -> \(error)")
            }
        }

        await runTest("1. NokiaParser JS literals & 292-byte cookie-expiry redirect stub") {
            let html = """
            <script>
            var pubkey = '-----BEGIN PUBLIC KEY-----\\\nABC123\\\n-----END PUBLIC KEY-----';
            var nonce = "n123";
            var token = 't456';
            var wlan_config = {
                /* comment */
                5: {
                    Enable: 1,
                    SSID: 'My "Home" WiFi',
                    OptionalField: undefined,
                    Note: 'hello\\nworld', // inline comment
                },
            };
            </script>
            """
            let tokens = try NokiaParser.extractLoginTokens(from: html)
            try assertEqual(tokens.nonce, "n123", "nonce parsed")
            try assertEqual(tokens.token, "t456", "token parsed")
            try assertTrue(tokens.pubkey.contains("\nABC123\n"), "line continuation unwrapped")

            let cfg = try NokiaParser.extractJSObject(named: "wlan_config", from: html)
            let b5 = cfg["5"] as? [String: Any]
            try assertTrue(b5 != nil, "numeric object key 5 decoded")
            try assertEqual(NokiaParser.bool(b5 ?? [:], "Enable"), true, "bool 1")
            try assertEqual(NokiaParser.str(b5 ?? [:], "SSID"), "My \"Home\" WiFi", "quotes unescaped")

            let expiredStub = #"<script>var Errorinfo ="Bad request for invalid parameter in the coookie.";window.location.replace('/');</script>"#
            try assertEqual(NokiaParser.isLoginPage(expiredStub), true, "Nokia cookie-expiry stub detected as expired session")
            try assertEqual(NokiaParser.isLoginPage("<script>var dev_info = {ModelName: 'G-140W-F'};</script>"), false, "Valid CGI page is not treated as login page")
        }

        await runTest("2. NokiaCrypto SPKI/PKCS1 RSA & AES-128-CBC round-trip") {
            let server = try MockNokiaRouter()
            defer { server.stop() }

            let key = try NokiaCrypto.randomBytes(count: 16)
            let iv = try NokiaCrypto.randomBytes(count: 16)
            let secret = "WiFiSamplePayload123"
            let enc = try NokiaCrypto.aes128CBCEncrypt(plaintext: Data(secret.utf8), key: key, iv: iv)
            let dec = NokiaCrypto.decryptRouterString(enc.base64EncodedString(), decKey: key, decIV: iv)
            try assertEqual(dec, secret, "AES decryptRouterString round-trip")

            let body = try NokiaCrypto.encryptPostData(pemPublicKey: server.pemPublicKey, plaintext: "a=1&b=2")
            try assertTrue(body.hasPrefix("encrypted=1&ct=") && body.contains("&ck="), "Nokia POST wire format")
        }

        await runTest("3. MacVendorLookup OUI, private MAC & token-safe device categories") {
            try assertEqual(MacVendorLookup.isPrivateRandomizedMAC("02:11:22:33:44:55"), true, "02 locally administered")
            try assertEqual(MacVendorLookup.isPrivateRandomizedMAC("9e:aa:bb:cc:dd:ee"), true, "9e locally administered")
            try assertEqual(MacVendorLookup.isPrivateRandomizedMAC("98:fa:2e:11:22:33"), false, "PS5 OUI global")
            try assertEqual(MacVendorLookup.vendor(for: "98:fa:2e:11:22:33"), "Sony Interactive (PlayStation)", "Sony vendor")
            try assertEqual(MacVendorLookup.vendor(for: "78:17:35:00:11:22"), "Nokia / Alcatel-Lucent", "Nokia vendor")
            try assertEqual(MacVendorLookup.vendor(for: "ac:a7:f1:b5:6c:49", hostname: "P110"), "TP-Link Tapo", "Tapo OUI")

            try assertEqual(MacVendorLookup.category(name: "Google-Home-Mini", hostname: "Google-Home-Mini", vendor: "Google"), .speaker, "Speaker category")
            try assertEqual(MacVendorLookup.category(name: "P110", hostname: "P110", vendor: "TP-Link Tapo"), .plug, "Smart plug category")
            try assertEqual(MacVendorLookup.category(name: "LGwebOSTV", hostname: "LGwebOSTV", vendor: "LG Electronics"), .tv, "Smart TV category")
            try assertEqual(MacVendorLookup.category(name: "Sony Bravia TV", hostname: "Bravia", vendor: "Sony"), .tv, "Sony TV does not misclassify as console")
            try assertEqual(MacVendorLookup.category(name: "Nothing-phone-1", hostname: "Nothing-phone-1", vendor: "Nothing"), .phone, "Phone category")
            try assertEqual(MacVendorLookup.category(name: "PlayStation5", hostname: "PlayStation5", vendor: "Sony Interactive (PlayStation)"), .console, "Console category")
            try assertEqual(MacVendorLookup.category(name: "Qubo_Light", hostname: "Qubo_Light", vendor: "Qubo Smart Home"), .light, "Smart light category")
            try assertEqual(MacVendorLookup.category(name: "DatabaseServer", hostname: "DatabaseServer", vendor: "Unknown Maker"), .generic, "Substring 'tab' does not misclassify as tablet")
        }

        await runTest("4. LocalDatabase trust baseline, snapshot display & secret scrubbing") {
            DiagnosticsLogger.shared.clear()
            DiagnosticsLogger.shared.record(level: .fallback, category: "TestCat", message: "Fallback test", reason: "Timeout", fallbackUsed: "LAN table")
            let logs = DiagnosticsLogger.shared.loadRecent()
            try assertEqual(logs.count, 1, "Diagnostics persisted 1 log")
            try assertEqual(logs[0].level, .fallback, "Log level stored")

            let snap = WiFiConfigSnapshot(
                id: UUID(), timestamp: Date(), reason: "UnitTest", band: .band5GHz,
                enabled: true, standard: "a,n,ac", channel: "44", bandwidthCode: "2",
                transmitPower: "100", wmmEnabled: true, ssid: "MockHome_5G",
                ssidBroadcast: true, encryptionMode: "Private1", wpaVersion: "11i", wpaCipher: "AESEncryption"
            )
            try assertEqual(snap.bandwidthDisplay, "80 MHz", "Snapshot displays human width")
            LocalDatabase.shared.saveSnapshot(snap)
            let loadedSnaps = LocalDatabase.shared.loadSnapshots()
            try assertEqual(loadedSnaps.count, 1, "Snapshot saved")
            let snapFiles = try FileManager.default.contentsOfDirectory(at: tempDir.appendingPathComponent("snapshots"), includingPropertiesForKeys: nil)
            let jsonText = try String(contentsOf: snapFiles[0], encoding: .utf8)
            try assertTrue(!jsonText.contains("MockSuperSecret"), "Snapshot JSON must never contain passphrase")

            LocalDatabase.shared.trustDevices(macs: ["aa:bb:cc:dd:ee:01"])
            let map = LocalDatabase.shared.loadNicknames()
            try assertEqual(map["aa:bb:cc:dd:ee:01"]?.isTrusted, true, "Trusted baseline saved")
        }

        await runTest("5. RouterClient HTTP 299 login & real Nokia G-140W-F device/GPON/WAN parsing") {
            let server = try MockNokiaRouter()
            defer { server.stop() }

            let client = RouterClient(endpointTimeout: 2, staInfoTimeout: 2, applyVerifyDelayNs: 20_000_000)
            try await client.login(credentials: RouterCredentials(routerHost: server.hostString, username: "MockAdmin", password: "MockPass#2026"))

            let bundle = try await client.fetchDashboard(nicknames: ["98:fa:2e:11:22:33": DeviceNicknameRecord(mac: "98:fa:2e:11:22:33", nickname: "PS5", notes: "", isTrusted: true, firstSeen: Date(), lastSeen: Date())])
            try assertEqual(bundle.endpointHealth.count, 6, "All 6 endpoints probed")
            try assertTrue(bundle.endpointHealth.allSatisfy { $0.status == .ok }, "All 6 endpoints OK")
            try assertTrue(bundle.warnings.isEmpty, "Zero warnings on clean sync")
            try assertEqual(bundle.devices.count, 2, "2 merged devices returned")
            let mac = bundle.devices.first(where: { $0.mac == "f0:18:98:aa:bb:cc" })
            let ps5 = bundle.devices.first(where: { $0.mac == "98:fa:2e:11:22:33" })
            try assertEqual(mac?.signalDbm, -58, "Merged wireless RSSI from sta_info.cgi")
            try assertEqual(mac?.isUnrecognized, true, "New untrusted device flagged unrecognized")
            try assertEqual(ps5?.isUnrecognized, false, "Trusted device not flagged unrecognized")
            try assertEqual(bundle.band5?.currentChannelInUse, "44", "5 GHz channel parsed")

            try assertEqual(bundle.deviceInfo.memoryUsagePercent, 82, "mem_info Total/Free computed as 82%")
            try assertEqual(bundle.deviceInfo.cpuTempCelsius, "42.6", "CPUTemp trimmed cleanly")
            try assertEqual(bundle.deviceInfo.rxPowerDbm, "-13.8", "GPON RXPower 420 -> -13.8 dBm")
            try assertEqual(bundle.wanStatus.connectionStatus, "Connected", "Nested pppConns ConnectionStatus")
            try assertEqual(bundle.wanStatus.externalIPv4, "100.64.10.25", "Nested pppConns ExternalIPAddress")
            try assertEqual(bundle.wanStatus.dnsServers, "8.8.8.8,198.51.100.2", "Nested pppConns DNSServers")
        }

        await runTest("6. sta_info.cgi timeout trips circuit breaker + forceProbeStaInfo overrides it") {
            let server = try MockNokiaRouter()
            defer { server.stop() }
            server.staInfoMode = .timeout
            DiagnosticsLogger.shared.clear()

            let client = RouterClient(endpointTimeout: 2, staInfoTimeout: 0.4, applyVerifyDelayNs: 20_000_000)
            let state = AppState(routerClient: client)
            await state.login(host: server.hostString, username: "MockAdmin", password: "MockPass#2026", saveInKeychain: false)

            try assertEqual(state.connectionPhase, .partial(5, 6), "Initial sync reflects partial 5/6 when sta_info times out")
            try assertEqual(state.routerBundle?.devices.count, 2, "LAN device table fallback kept both devices")
            let staDiag = state.routerBundle?.endpointHealth.first(where: { $0.endpoint == "sta_info.cgi" })
            try assertEqual(staDiag?.status, .fallback, "sta_info.cgi marked Fallback")
            let recentLogs = DiagnosticsLogger.shared.loadRecent()
            try assertTrue(recentLogs.contains(where: { $0.level == .fallback && $0.category == "RouterSync" }), "Structured fallback log persisted")

            server.resetRequestLog()
            await state.refreshRouterOnly(forceProbeStaInfo: false)
            let skippedPaths = server.getRequestLog()
            try assertTrue(!skippedPaths.contains("GET /sta_info.cgi"), "Circuit breaker skipped stalled /sta_info.cgi")

            server.staInfoMode = .normal
            server.resetRequestLog()
            await state.refreshRouterOnly(forceProbeStaInfo: true)
            let probedPaths = server.getRequestLog()
            try assertTrue(probedPaths.contains("GET /sta_info.cgi"), "forceProbeStaInfo: true probed /sta_info.cgi")
            try assertEqual(state.connectionPhase, .synced, "Re-probe restored full 6/6 synced state")
        }

        await runTest("7. Cookie-expiry redirect stub triggers automatic transparent re-authentication") {
            let server = try MockNokiaRouter()
            defer { server.stop() }
            server.useNokiaCookieRedirectStub = true
            DiagnosticsLogger.shared.clear()

            let client = RouterClient(endpointTimeout: 2, staInfoTimeout: 2, applyVerifyDelayNs: 20_000_000)
            try await client.login(credentials: RouterCredentials(routerHost: server.hostString, username: "MockAdmin", password: "MockPass#2026"))
            server.failNextAuthenticatedRequestAsExpiredSession = true

            let bundle = try await client.fetchDashboard(nicknames: [:])
            try assertEqual(bundle.endpointHealth.filter { $0.status == .ok }.count, 6, "Auto re-login recovered 6/6 endpoints")
            let recentLogs = DiagnosticsLogger.shared.loadRecent()
            try assertTrue(recentLogs.contains(where: { $0.category == "RouterAuth" && $0.level == .fallback }), "Re-auth fallback logged")
        }

        await runTest("8. Safe Wi-Fi settings update preserves AES-decrypted PSK, toggles AP isolation & saves snapshot") {
            let server = try MockNokiaRouter()
            defer { server.stop() }
            server.savedIsolation5G = "1"

            let client = RouterClient(endpointTimeout: 2, staInfoTimeout: 2, applyVerifyDelayNs: 20_000_000)
            try await client.login(credentials: RouterCredentials(routerHost: server.hostString, username: "MockAdmin", password: "MockPass#2026"))

            let bundle = try await client.fetchDashboard(nicknames: [:])
            var draft = WiFiBandDraft(from: try assertNotNil(bundle.band5))
            try assertEqual(draft.isolationEnabled, true, "Parsed router AP isolation enabled")
            draft.channel = "149"
            draft.bandwidthCode = "1"
            draft.isolationEnabled = false

            let result = try await client.applyWiFiSettings(draft: draft, reason: "Unit test channel move & disable AP isolation")
            try assertEqual(result.before.channel, "44", "Pre-change snapshot captured channel 44")
            try assertEqual(result.before.isolationEnabled, true, "Pre-change snapshot captured isolation=true")
            try assertEqual(result.after.currentChannelInUse, "149", "Post-verify confirmed channel 149")
            try assertEqual(result.after.isolationEnabled, false, "Post-verify confirmed AP isolation disabled")
            try assertEqual(server.lastSubmittedIsolation5G, "0", "Router received wl_isolation=0")
            try assertEqual(server.lastSubmittedWPAKey, "MockSuperSecretWiFiKey5G", "Router received intact decrypted PSK")
        }

        await runTest("9. Wrong password rejected with RouterError.invalidCredentials & logged") {
            let server = try MockNokiaRouter()
            defer { server.stop() }
            DiagnosticsLogger.shared.clear()

            let client = RouterClient(endpointTimeout: 2, staInfoTimeout: 2, applyVerifyDelayNs: 20_000_000)
            let state = AppState(routerClient: client)
            await state.login(host: server.hostString, username: "MockAdmin", password: "WrongPassword", saveInKeychain: false)

            try assertEqual(state.isLoggedIn, false, "Should not mark logged in on 401")
            try assertEqual(state.connectionPhase, .disconnected, "Phase remains disconnected")
            let errBanner = state.errorBanner ?? ""
            try assertTrue(errBanner.contains("rejected"), "Friendly error banner shown")
            let logs = DiagnosticsLogger.shared.loadRecent()
            try assertTrue(logs.contains(where: { $0.level == .error && $0.category == "RouterAuth" }), "Error logged")
        }

        await runTest("10. NokiaSecurityParser audits firewall, WAN exposure, MAC filter & redacts secrets") {
            let fwHTML = #"<script>var firewall_cfg = {Enable: 1, FirewallLevel: 'Medium', AntiDos: 1};</script><form action="firewall.cgi?do_set"><input name="csrf_token" value="SECRET123"><input name="fw_level" value="Medium"></form>"#
            let acHTML = #"<script>var remote_access = {WanHttpEnable: 1, LanHttpEnable: 1};</script>"#
            let mfHTML = #"<script>var mac_filter_cfg = {Mode: '2'}; var mac_filter_list = [{MACAddress: 'aa:bb:cc:11:22:33', SSID: '5G', Enable: 1}];</script>"#
            let ufHTML = #"<script>var url_filter_cfg = {Enable: 1}; var url_filter_list = [{url_address: 'example.com'}];</script>"#
            let dnsHTML = #"<script>var dns_cfg = {DNSServers: '45.90.28.1'};</script>"#

            let report = NokiaSecurityParser.buildReport(
                bundle: nil,
                dnsConnected: false,
                pages: [
                    ("firewall.cgi", fwHTML, 120, nil),
                    ("access_control.cgi", acHTML, 95, nil),
                    ("macfilter.cgi", mfHTML, 110, nil),
                    ("urlfilter.cgi", ufHTML, 88, nil),
                    ("dns.cgi", dnsHTML, 92, nil)
                ]
            )

            try assertEqual(report.macFilterMode, "Block List", "MAC filter mode 2 -> Block List")
            try assertEqual(report.macFilterRules.count, 1, "Parsed 1 MAC filter rule")
            try assertEqual(report.urlFilterRules.first?.pattern, "example.com", "Parsed URL filter rule")
            try assertTrue(report.criticalCount >= 1, "WAN HTTP enabled flagged critical")
            let schemaText = report.redactedSchemaReportText()
            try assertTrue(!schemaText.contains("SECRET123") && !schemaText.contains("csrf_token"), "Redacted schema stripped csrf_token")
        }

        await runTest("11. DNSProtectionClient supports NextDNS & AdGuard Home logs + blocking") {
            let mockDNS = try MockDNSServer()
            defer { mockDNS.stop() }

            let device = MergedNetworkDevice(
                id: "02:00:00:aa:bb:cc", mac: "02:00:00:aa:bb:cc", ipAddress: "192.168.1.74",
                hostname: "Galaxy-S25-Ultra", vendor: "Samsung", nickname: "Living Room Phone", notes: "",
                isTrusted: true, isPrivateMAC: true, isActive: true, band: "5 GHz", ssid: "Home-5G",
                signalDbm: -55, downlinkMbps: nil, uplinkMbps: nil, operatingStandard: nil,
                connectedSeconds: nil, leaseRemainingSeconds: nil
            )

            // Test NextDNS
            let nextClient = DNSProtectionClient(nextdnsBaseOverride: mockDNS.baseURL, timeout: 3)
            await nextClient.setCredentials(DNSProviderCredentials(provider: .nextdns, endpointOrProfile: "abc123", username: "", secret: "mock-api-key"))
            let nBundle = try await nextClient.fetchBundle(knownDevices: [device])
            try assertEqual(nBundle.queries.count, 2, "NextDNS loaded 2 log entries")
            try assertEqual(nBundle.queries[0].clientName, "Living Room Phone", "Correlated client IP to router device nickname")
            try assertEqual(nBundle.services.first(where: { $0.id == "tiktok" })?.active, true, "TikTok initially blocked")

            try await nextClient.blockDomain("https://www.reddit.com/r/mac")
            try await nextClient.setServiceBlocked(serviceID: "youtube", blocked: true)
            let nUpdated = try await nextClient.fetchBundle(knownDevices: [device])
            try assertTrue(nUpdated.blockedDomains.contains(where: { $0.domain == "reddit.com" }), "Normalized domain added to NextDNS denylist")
            try assertEqual(nUpdated.services.first(where: { $0.id == "youtube" })?.active, true, "YouTube toggled to blocked")

            // Test AdGuard Home
            let agClient = DNSProtectionClient(timeout: 3)
            await agClient.setCredentials(DNSProviderCredentials(provider: .adguardHome, endpointOrProfile: mockDNS.baseURL.absoluteString, username: "admin", secret: "pass"))
            let aBundle = try await agClient.fetchBundle(knownDevices: [device])
            try assertEqual(aBundle.queries.count, 2, "AdGuard Home loaded 2 querylog entries")
            try assertEqual(aBundle.queries[0].clientName, "Living Room Phone", "AdGuard IP mapped to router device nickname")
            try assertEqual(aBundle.blockedDomains.first?.domain, "badsite.example", "AdGuard custom rule parsed")

            try await agClient.blockDomain("shorts.youtube.com")
            let aUpdated = try await agClient.fetchBundle(knownDevices: [device])
            try assertTrue(aUpdated.blockedDomains.contains(where: { $0.domain == "shorts.youtube.com" }), "AdGuard rule added cleanly")
        }

        await runTest("12. LocalLANScanner normalizes ARP MAC octets and filters incomplete/multicast hosts") {
            try assertEqual(LocalLANScanner.normalizeMAC("2:00:00:aa:bb:cc"), "02:00:00:aa:bb:cc", "Zero-padded single-digit octet")
            try assertEqual(LocalLANScanner.normalizeMAC("0E-9D-BF-E1-D8-3D"), "0e:9d:bf:e1:d8:3d", "Hyphens normalized to lowercase colons")

            let sampleARP = """
            ? (192.168.1.254) at 78:17:35:00:11:22 on en0 ifscope [ethernet]
            ? (192.168.1.74) at 2:00:00:aa:bb:cc on en0 ifscope [ethernet]
            ? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]
            ? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
            ? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
            """
            let parsed = LocalLANScanner.parseARPOutput(sampleARP)
            try assertEqual(parsed.count, 2, "Filtered incomplete, broadcast, and multicast ARP lines")
            try assertEqual(parsed[0].ip, "192.168.1.254", "Gateway IP parsed")
            try assertEqual(parsed[1].mac, "02:00:00:aa:bb:cc", "ARP MAC normalized")
        }

        await runTest("13. NetworkTelemetryReader & WiFiDoctor root-cause diagnostics") {
            let t0 = Date()
            let t1 = t0.addingTimeInterval(2.0)
            let prev = InterfaceByteSnapshot(interfaceName: "en0", rxBytes: 1_000_000, txBytes: 200_000, capturedAt: t0)
            let curr = InterfaceByteSnapshot(interfaceName: "en0", rxBytes: 5_194_304, txBytes: 712_000, capturedAt: t1)
            let sample = try assertNotNil(NetworkTelemetryReader.computeRate(previous: prev, current: curr))
            try assertTrue(sample.rxBytesPerSec > 2_000_000, "Rx rate computed cleanly")
            try assertEqual(NetworkTelemetryReader.formatBytesPerSec(2_097_152), "2.0 MB/s", "Human throughput formatting")

            let wifi = MacWiFiStatus(
                interfaceName: "en0", ssid: "Test", bssid: nil, band: "5 GHz",
                channel: 44, channelWidthMHz: 80, rssi: -55, noise: -90,
                transmitRateMbps: 650, phyMode: "802.11ax", security: "WPA3", isConnected: true
            )
            let crowdedNeighbors = (0..<4).map { i in
                NeighborNetwork(id: "c\(i)", ssid: "Net\(i)", bssid: "00:11:22:33:44:0\(i)", band: "5 GHz", channel: 44, widthMHz: 80, rssi: -68, isHidden: false)
            }
            let slowSpeed = SpeedTestRecord(id: UUID(), timestamp: t1, interfaceName: "en0", bandLabel: "5 GHz", downloadMbps: 120, uploadMbps: 25, idleLatencyMs: 18, responsivenessRPM: 140, loadedLatencyMs: 428, endpoint: "edge")
            let report = WiFiDoctor.analyze(
                macWiFi: wifi,
                gatewayPing: PingResult(target: "192.168.1.1", avgMs: 4.0, jitterMs: 1.0, packetLossPercent: 0, reachable: true),
                internetPing: PingResult(target: "1.1.1.1", avgMs: 14.0, jitterMs: 2.0, packetLossPercent: 0, reachable: true),
                latestSpeed: slowSpeed,
                neighbors: crowdedNeighbors,
                dnsBenchmarks: [],
                isVPNActive: false,
                routerBundle: nil,
                devices: [],
                gatewayIP: "192.168.1.1",
                hasScannedLAN: true
            )
            try assertTrue(report.recommendations.contains(where: { $0.id == "channel-crowded" }), "Detects crowded channel")
            try assertTrue(report.recommendations.contains(where: { $0.id == "bufferbloat" }), "Detects low RPM bufferbloat")
            try assertTrue(report.recommendations.contains(where: { $0.id == "possible-ap-isolation" }), "Detects zero-peer LAN isolation")

            let isolatedBand = WiFiBandSettings(
                band: .band5GHz, wlID: 5, enabled: true, ssid: "Home-5G", ssidBroadcast: true,
                standard: "a,n,ac", autoChannel: false, channel: "36", currentChannelInUse: "36",
                bandwidthCode: "2", bandwidthDisplay: "80 MHz", transmitPower: "100",
                wmmEnabled: true, isolationEnabled: true, wpsEnabled: false,
                maxUsers: 32, totalMaxUsers: 32, beaconType: "11i", wpaEncryptionModes: "AESEncryption"
            )
            let isoBundle = DashboardBundle(
                deviceInfo: .fallback, wanStatus: .fallback, band24: nil, band5: isolatedBand,
                devices: [], endpointHealth: [], warnings: [], fetchedAt: t1
            )
            let routerReport = WiFiDoctor.analyze(
                macWiFi: wifi,
                gatewayPing: PingResult(target: "192.168.1.1", avgMs: 4.0, jitterMs: 1.0, packetLossPercent: 0, reachable: true),
                internetPing: PingResult(target: "1.1.1.1", avgMs: 14.0, jitterMs: 2.0, packetLossPercent: 0, reachable: true),
                latestSpeed: nil, neighbors: [], dnsBenchmarks: [], isVPNActive: false, routerBundle: isoBundle
            )
            try assertTrue(routerReport.recommendations.contains(where: { $0.id == "ap-isolation" }), "Detects router AP isolation flag")
        }

        await runTest("14. DNSBenchmark wire query, .mobileconfig XML & RouterDetector") {
            let query = DNSBenchmarkRunner.buildDNSWireQuery(domain: "example.com", txID: 0x1234)
            try assertTrue(query.count == 29, "Valid 29-byte DNS A query for example.com")
            try assertEqual(query[0], 0x12, "Big-endian txID high byte")
            try assertEqual(query[1], 0x34, "Big-endian txID low byte")

            let xml = DNSBenchmarkRunner.buildEncryptedDNSProfileXML(preset: .nextdns, nextDNSProfileID: "demo99")
            let data = Data(xml.utf8)
            let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
            try assertTrue(plist != nil, "Generated .mobileconfig parses as valid Apple plist")
            try assertTrue(xml.contains("https://dns.nextdns.io/demo99"), "Contains custom NextDNS DoH endpoint")

            try assertEqual(RouterDetector.classifyLoginPage(html: "<script>var pubkey=1; var csrf_token=2;</script>"), .nokiaGPON, "Detects Nokia login")
            try assertEqual(RouterDetector.classifyLoginPage(html: "LuCI - OpenWrt", serverHeader: "uhttpd"), .openWrt, "Detects OpenWrt")
            try assertEqual(RouterDetector.classifyLoginPage(html: "<html>Hello</html>"), .generic, "Falls back to generic")
        }

        await runTest("15. DemoDataFactory provides clean synthetic showcase state") {
            let demo = DemoDataFactory.build()
            try assertTrue(demo.routerBundle.devices.count >= 8, "Demo populates LAN devices")
            try assertTrue(demo.throughputHistory.count == 24, "Demo includes live traffic sparkline")
            try assertTrue(demo.heartbeatHistory.count == 24, "Demo includes ping heartbeat timeline")
            try assertTrue(demo.dnsBenchmarks.count == 5, "Demo includes DNS benchmark comparisons")
            try assertTrue(demo.routerBundle.wanStatus.externalIPv4 == "198.51.100.42", "Uses RFC 5737 documentation IP")
        }

        await runTest("16. AppState clears stale live telemetry when Wi-Fi / network goes offline") {
            let state = AppState()
            let demo = DemoDataFactory.build()
            state.macWiFi = MacWiFiStatus(
                interfaceName: "en0", ssid: nil, bssid: nil, band: "Off", channel: 0,
                channelWidthMHz: 0, rssi: 0, noise: 0, transmitRateMbps: 0,
                phyMode: "None", security: "None", isConnected: false, isPowerOn: false
            )
            state.gatewayPing = demo.gatewayPing
            state.internetPing = demo.internetPing
            state.neighbors = demo.neighbors
            state.discoveredLANDevices = demo.routerBundle.devices
            state.routerBundle = demo.routerBundle
            state.currentRxBytesPerSec = 5_000_000
            state.throughputHistory = demo.throughputHistory
            state.heartbeatHistory = demo.heartbeatHistory
            state.isLoggedIn = true
            state.connectionPhase = .synced

            await state.clearLiveNetworkTelemetry(clearRouterSession: true)

            try assertTrue(state.gatewayPing == nil, "Cleared stale gateway ping")
            try assertTrue(state.internetPing == nil, "Cleared stale internet ping")
            try assertTrue(state.neighbors.isEmpty, "Cleared stale neighbors")
            try assertTrue(state.effectiveDevices.isEmpty, "Cleared stale LAN and router devices")
            try assertTrue(state.routerBundle == nil, "Cleared stale router bundle")
            try assertEqual(state.currentRxBytesPerSec, 0, "Zeroed live Rx rate")
            try assertEqual(state.connectionPhase, .disconnected, "Reset connection phase")
            try assertTrue(state.doctorReport?.recommendations.contains(where: { $0.id == "wifi-power-off" }) == true, "Wi-Fi Doctor reflects Wi-Fi radio off")
        }

        print("\nSummary: \(passed) passed, \(failed) failed")
        if failed > 0 {
            exit(1)
        }
    }

    private static func assertNotNil<T>(_ val: T?) throws -> T {
        guard let val else { throw TestFailure(description: "Unexpected nil value") }
        return val
    }
}
