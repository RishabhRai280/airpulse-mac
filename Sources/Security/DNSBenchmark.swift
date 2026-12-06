import Darwin
import Foundation

struct DNSBenchmarkResult: Identifiable, Sendable {
    let id: String
    let name: String
    let ip: String
    let dohURL: String
    let latencyMs: Double
    let reachable: Bool
    let isCurrentSystem: Bool
    let note: String
}

enum EncryptedDNSProfilePreset: String, CaseIterable, Identifiable, Sendable {
    case cloudflare = "Cloudflare (1.1.1.1)"
    case quad9 = "Quad9 Security (Malware Block)"
    case adguard = "AdGuard Public DNS (Ad & Tracker Block)"
    case nextdns = "NextDNS (Your Profile ID)"

    var id: String { rawValue }

    var serverURL: String {
        switch self {
        case .cloudflare: return "https://cloudflare-dns.com/dns-query"
        case .quad9: return "https://dns.quad9.net/dns-query"
        case .adguard: return "https://dns.adguard-dns.com/dns-query"
        case .nextdns: return "https://dns.nextdns.io"
        }
    }

    var bootstrapAddresses: [String] {
        switch self {
        case .cloudflare: return ["1.1.1.1", "1.0.0.1"]
        case .quad9: return ["9.9.9.9", "149.112.112.112"]
        case .adguard: return ["94.140.14.14", "94.140.15.15"]
        case .nextdns: return ["45.90.28.0", "45.90.30.0"]
        }
    }
}

enum DNSBenchmarkRunner {
    static func currentSystemDNSIPs() -> [String] {
        if let text = try? String(contentsOfFile: "/etc/resolv.conf", encoding: .utf8) {
            let ips = text.split(whereSeparator: \.isNewline).compactMap { line -> String? in
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                guard trimmed.hasPrefix("nameserver ") else { return nil }
                let ip = trimmed.replacingOccurrences(of: "nameserver ", with: "").trimmingCharacters(in: .whitespaces)
                return ip.contains(".") ? ip : nil
            }
            if !ips.isEmpty { return ips }
        }
        return []
    }

    static func runAll(gatewayIP: String?) async -> [DNSBenchmarkResult] {
        let sysIP = currentSystemDNSIPs().first ?? gatewayIP
        var targets: [(id: String, name: String, ip: String, doh: String, isSystem: Bool, note: String)] = []
        if let sysIP, !sysIP.isEmpty {
            targets.append(("system", "Current Network DNS", sysIP, "", true, "Default resolver assigned by Wi-Fi / DHCP"))
        }
        targets.append(("cloudflare", "Cloudflare", "1.1.1.1", "https://cloudflare-dns.com/dns-query", false, "Fastest privacy-focused resolver"))
        targets.append(("quad9", "Quad9 Security", "9.9.9.9", "https://dns.quad9.net/dns-query", false, "Blocks known phishing & malware domains"))
        targets.append(("adguard", "AdGuard DNS", "94.140.14.14", "https://dns.adguard-dns.com/dns-query", false, "Built-in ad & tracker filtering"))
        targets.append(("google", "Google DNS", "8.8.8.8", "https://dns.google/dns-query", false, "Anycast public resolver"))

        return await withTaskGroup(of: DNSBenchmarkResult.self) { group in
            for t in targets {
                group.addTask {
                    let median = probeMedianLatency(ip: t.ip, domain: "example.com", attempts: 3)
                    return DNSBenchmarkResult(
                        id: t.id,
                        name: t.name,
                        ip: t.ip,
                        dohURL: t.doh,
                        latencyMs: median ?? 0,
                        reachable: median != nil,
                        isCurrentSystem: t.isSystem,
                        note: t.note
                    )
                }
            }
            var out: [DNSBenchmarkResult] = []
            for await res in group { out.append(res) }
            return out.sorted { a, b in
                if a.reachable != b.reachable { return a.reachable }
                if a.reachable && b.reachable { return a.latencyMs < b.latencyMs }
                return a.name < b.name
            }
        }
    }

    static func buildDNSWireQuery(domain: String, txID: UInt16 = 0x4A2B) -> Data {
        var packet = Data()
        var idBE = txID.bigEndian
        packet.append(Data(bytes: &idBE, count: 2))
        // Flags: standard query, recursion desired (0x0100)
        packet.append(contentsOf: [0x01, 0x00])
        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        packet.append(contentsOf: [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

        for label in domain.split(separator: ".") {
            let utf8 = Array(label.utf8)
            packet.append(UInt8(min(63, utf8.count)))
            packet.append(contentsOf: utf8.prefix(63))
        }
        packet.append(0x00) // Root terminator
        // QTYPE = A (1), QCLASS = IN (1)
        packet.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
        return packet
    }

    static func probeMedianLatency(ip: String, domain: String = "example.com", attempts: Int = 3) -> Double? {
        var samples: [Double] = []
        for i in 0..<attempts {
            if let ms = probeSingleUDP(ip: ip, domain: domain, txID: UInt16(0x4100 + i), timeoutMs: 1200) {
                samples.append(ms)
            }
        }
        guard !samples.isEmpty else { return nil }
        samples.sort()
        return samples[samples.count / 2]
    }

    private static func probeSingleUDP(ip: String, domain: String, txID: UInt16, timeoutMs: Int32) -> Double? {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        let query = buildDNSWireQuery(domain: domain, txID: txID)
        let t0 = DispatchTime.now().uptimeNanoseconds

        let sent = query.withUnsafeBytes { buf in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.sendto(fd, buf.baseAddress, buf.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let ready = Darwin.poll(&pfd, 1, timeoutMs)
        guard ready > 0, (pfd.revents & Int16(POLLIN)) != 0 else { return nil }

        var recvBuf = [UInt8](repeating: 0, count: 512)
        let n = Darwin.recv(fd, &recvBuf, recvBuf.count, 0)
        guard n >= 12 else { return nil }
        let dtNs = DispatchTime.now().uptimeNanoseconds - t0
        return Double(dtNs) / 1_000_000.0
    }

    static func buildEncryptedDNSProfileXML(preset: EncryptedDNSProfilePreset, nextDNSProfileID: String = "") -> String {
        let profileClean = nextDNSProfileID.trimmingCharacters(in: .whitespacesAndNewlines)
        let dohURL: String
        let displayName: String
        if preset == .nextdns, !profileClean.isEmpty {
            dohURL = "https://dns.nextdns.io/\(profileClean)"
            displayName = "AirPulse Encrypted DNS (NextDNS \(profileClean))"
        } else {
            dohURL = preset.serverURL
            displayName = "AirPulse Encrypted DNS (\(preset.rawValue))"
        }

        let ipsXML = preset.bootstrapAddresses.map { "                <string>\($0)</string>" }.joined(separator: "\n")
        let rootUUID = UUID().uuidString
        let payloadUUID = UUID().uuidString

        return """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>PayloadContent</key>
            <array>
                <dict>
                    <key>DNSSettings</key>
                    <dict>
                        <key>DNSProtocol</key>
                        <string>HTTPS</string>
                        <key>ServerAddresses</key>
                        <array>
        \(ipsXML)
                        </array>
                        <key>ServerURL</key>
                        <string>\(dohURL)</string>
                    </dict>
                    <key>PayloadDescription</key>
                    <string>Enables system-wide DNS-over-HTTPS encryption on macOS.</string>
                    <key>PayloadDisplayName</key>
                    <string>\(displayName)</string>
                    <key>PayloadIdentifier</key>
                    <string>local.homewifi.dns.\(payloadUUID)</string>
                    <key>PayloadType</key>
                    <string>com.apple.dnsSettings.managed</string>
                    <key>PayloadUUID</key>
                    <string>\(payloadUUID)</string>
                    <key>PayloadVersion</key>
                    <integer>1</integer>
                </dict>
            </array>
            <key>PayloadDescription</key>
            <string>Generated locally by HomeWiFi / AirPulse. Double-click to install in System Settings → Privacy &amp; Security → Profiles.</string>
            <key>PayloadDisplayName</key>
            <string>\(displayName)</string>
            <key>PayloadIdentifier</key>
            <string>local.homewifi.dns.root.\(rootUUID)</string>
            <key>PayloadOrganization</key>
            <string>HomeWiFi / AirPulse</string>
            <key>PayloadRemovalDisallowed</key>
            <false/>
            <key>PayloadType</key>
            <string>Configuration</string>
            <key>PayloadUUID</key>
            <string>\(rootUUID)</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
        </plist>
        """
    }
}
