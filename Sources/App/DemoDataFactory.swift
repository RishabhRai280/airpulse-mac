import Foundation

enum DemoDataFactory {
    struct Payload {
        let macWiFi: MacWiFiStatus
        let gatewayIP: String
        let gatewayPing: PingResult
        let internetPing: PingResult
        let throughputHistory: [ThroughputSample]
        let heartbeatHistory: [HeartbeatSample]
        let speedHistory: [SpeedTestRecord]
        let routerBundle: DashboardBundle
        let neighbors: [NeighborNetwork]
        let dnsBundle: DNSProtectionBundle
        let dnsBenchmarks: [DNSBenchmarkResult]
        let securityAudit: SecurityAuditReport
        let snapshots: [WiFiConfigSnapshot]
        let auditLog: [AuditEntry]
        let diagnosticLogs: [DiagnosticLogEntry]
    }

    static func build() -> Payload {
        let now = Date()

        let macWiFi = MacWiFiStatus(
            interfaceName: "en0",
            ssid: "AirPulse-Studio-5G",
            bssid: "78:17:35:00:aa:01",
            band: "5 GHz",
            channel: 36,
            channelWidthMHz: 80,
            rssi: -51,
            noise: -92,
            transmitRateMbps: 866,
            phyMode: "802.11ax (Wi-Fi 6)",
            security: "WPA2/WPA3 Personal",
            isConnected: true
        )

        let gwPing = PingResult(target: "192.168.1.1", avgMs: 3.9, jitterMs: 0.7, packetLossPercent: 0, reachable: true)
        let netPing = PingResult(target: "1.1.1.1", avgMs: 11.4, jitterMs: 1.2, packetLossPercent: 0, reachable: true)

        let throughputHistory: [ThroughputSample] = (0..<24).map { idx in
            let t = now.addingTimeInterval(Double(idx - 23) * 2.0)
            let wave = sin(Double(idx) * 0.55)
            let rx = max(350_000, 6_200_000 + wave * 4_400_000 + Double((idx * 173_000) % 1_900_000))
            let tx = max(120_000, 1_450_000 + cos(Double(idx) * 0.45) * 900_000)
            return ThroughputSample(timestamp: t, rxBytesPerSec: rx, txBytesPerSec: tx)
        }

        let heartbeatHistory: [HeartbeatSample] = (0..<24).map { idx in
            let t = now.addingTimeInterval(Double(idx - 23) * 4.0)
            let gw = 3.4 + abs(sin(Double(idx) * 0.6)) * 1.8
            let net = 10.6 + abs(cos(Double(idx) * 0.4)) * 3.1
            return HeartbeatSample(timestamp: t, gatewayMs: gw, internetMs: net)
        }

        let speedHistory: [SpeedTestRecord] = [
            SpeedTestRecord(id: UUID(), timestamp: now.addingTimeInterval(-120), interfaceName: "en0", bandLabel: "5 GHz (Ch 36)", downloadMbps: 412.6, uploadMbps: 388.4, idleLatencyMs: 11.4, responsivenessRPM: 1180, loadedLatencyMs: 50.8, endpoint: "edge-demo.cloudflare.net"),
            SpeedTestRecord(id: UUID(), timestamp: now.addingTimeInterval(-3600), interfaceName: "en0", bandLabel: "5 GHz (Ch 36)", downloadMbps: 398.1, uploadMbps: 374.0, idleLatencyMs: 12.1, responsivenessRPM: 1120, loadedLatencyMs: 53.5, endpoint: "edge-demo.cloudflare.net"),
            SpeedTestRecord(id: UUID(), timestamp: now.addingTimeInterval(-7200), interfaceName: "en0", bandLabel: "5 GHz (Ch 36)", downloadMbps: 405.8, uploadMbps: 381.2, idleLatencyMs: 11.8, responsivenessRPM: 1155, loadedLatencyMs: 51.9, endpoint: "edge-demo.cloudflare.net"),
            SpeedTestRecord(id: UUID(), timestamp: now.addingTimeInterval(-14400), interfaceName: "en0", bandLabel: "5 GHz (Ch 36)", downloadMbps: 389.0, uploadMbps: 360.5, idleLatencyMs: 13.0, responsivenessRPM: 1040, loadedLatencyMs: 57.7, endpoint: "edge-demo.cloudflare.net"),
            SpeedTestRecord(id: UUID(), timestamp: now.addingTimeInterval(-28800), interfaceName: "en0", bandLabel: "5 GHz (Ch 36)", downloadMbps: 416.2, uploadMbps: 391.9, idleLatencyMs: 11.2, responsivenessRPM: 1210, loadedLatencyMs: 49.5, endpoint: "edge-demo.cloudflare.net")
        ]

        let devices: [MergedNetworkDevice] = [
            MergedNetworkDevice(id: "f0:18:98:01:02:03", mac: "f0:18:98:01:02:03", ipAddress: "192.168.1.12", hostname: "MacBook-Pro-Studio", vendor: "Apple", nickname: "This Mac (Studio)", notes: "Primary workstation", isTrusted: true, isPrivateMAC: false, isActive: true, band: "5 GHz", ssid: "AirPulse-Studio-5G", signalDbm: -51, downlinkMbps: 866, uplinkMbps: 780, operatingStandard: "802.11ax (Wi-Fi 6)", connectedSeconds: 48200, leaseRemainingSeconds: 82000),
            MergedNetworkDevice(id: "a4:83:e7:11:22:33", mac: "a4:83:e7:11:22:33", ipAddress: "192.168.1.24", hostname: "Living-Room-Apple-TV", vendor: "Apple", nickname: "Living Room Apple TV", notes: "AirPlay · 4K HDR", isTrusted: true, isPrivateMAC: false, isActive: true, band: "5 GHz", ssid: "AirPulse-Studio-5G", signalDbm: -48, downlinkMbps: 780, uplinkMbps: 650, operatingStandard: "802.11ac", connectedSeconds: 184000, leaseRemainingSeconds: 74000),
            MergedNetworkDevice(id: "98:fa:2e:44:55:66", mac: "98:fa:2e:44:55:66", ipAddress: "192.168.1.31", hostname: "PlayStation5", vendor: "Sony Interactive (PlayStation)", nickname: "PlayStation 5", notes: "Desk console", isTrusted: true, isPrivateMAC: false, isActive: true, band: "5 GHz", ssid: "AirPulse-Studio-5G", signalDbm: -56, downlinkMbps: 650, uplinkMbps: 520, operatingStandard: "802.11ax", connectedSeconds: 9200, leaseRemainingSeconds: 78000),
            MergedNetworkDevice(id: "48:a6:b8:77:88:99", mac: "48:a6:b8:77:88:99", ipAddress: "192.168.1.40", hostname: "Sonos-Era-100", vendor: "Sonos", nickname: "Sonos Era 100", notes: "AirPlay Speaker", isTrusted: true, isPrivateMAC: false, isActive: true, band: "5 GHz", ssid: "AirPulse-Studio-5G", signalDbm: -61, downlinkMbps: 433, uplinkMbps: 300, operatingStandard: "802.11ac", connectedSeconds: 221000, leaseRemainingSeconds: 61000),
            MergedNetworkDevice(id: "00:1b:a9:22:33:44", mac: "00:1b:a9:22:33:44", ipAddress: "192.168.1.45", hostname: "Brother-HL-L2395DW", vendor: "Brother Industries", nickname: "Office Laser Printer", notes: "IPP AirPrint", isTrusted: true, isPrivateMAC: false, isActive: true, band: "2.4 GHz", ssid: "AirPulse-Studio-2G", signalDbm: -63, downlinkMbps: 144, uplinkMbps: 144, operatingStandard: "802.11n", connectedSeconds: 512000, leaseRemainingSeconds: 45000),
            MergedNetworkDevice(id: "02:aa:bb:cc:dd:01", mac: "02:aa:bb:cc:dd:01", ipAddress: "192.168.1.52", hostname: "Pixel-9-Pro", vendor: "Private / Randomized MAC", nickname: "Pixel 9 Pro", notes: "", isTrusted: true, isPrivateMAC: true, isActive: true, band: "5 GHz", ssid: "AirPulse-Studio-5G", signalDbm: -54, downlinkMbps: 866, uplinkMbps: 720, operatingStandard: "802.11ax", connectedSeconds: 18400, leaseRemainingSeconds: 69000),
            MergedNetworkDevice(id: "00:17:88:55:66:77", mac: "00:17:88:55:66:77", ipAddress: "192.168.1.60", hostname: "Philips-hue", vendor: "Signify (Philips Hue)", nickname: "Hue Bridge", notes: "Wired Ethernet", isTrusted: true, isPrivateMAC: false, isActive: true, band: "Ethernet", ssid: "LAN", signalDbm: nil, downlinkMbps: 1000, uplinkMbps: 1000, operatingStandard: "1000BASE-T", connectedSeconds: 950000, leaseRemainingSeconds: 70000),
            MergedNetworkDevice(id: "0e:34:56:78:9a:bc", mac: "0e:34:56:78:9a:bc", ipAddress: "192.168.1.88", hostname: "Guest-Phone", vendor: "Private / Randomized MAC", nickname: "", notes: "", isTrusted: false, isPrivateMAC: true, isActive: true, band: "2.4 GHz", ssid: "AirPulse-Studio-2G", signalDbm: -69, downlinkMbps: 72, uplinkMbps: 72, operatingStandard: "802.11n", connectedSeconds: 1420, leaseRemainingSeconds: 84000)
        ]

        let band5 = WiFiBandSettings(
            band: .band5GHz, wlID: 5, enabled: true, ssid: "AirPulse-Studio-5G", ssidBroadcast: true,
            standard: "a,n,ac,ax", autoChannel: false, channel: "36", currentChannelInUse: "36",
            bandwidthCode: "2", bandwidthDisplay: "80 MHz", transmitPower: "100", wmmEnabled: true,
            isolationEnabled: false, wpsEnabled: false, maxUsers: 32, totalMaxUsers: 64,
            beaconType: "11i", wpaEncryptionModes: "AESEncryption"
        )
        let band24 = WiFiBandSettings(
            band: .band24GHz, wlID: 1, enabled: true, ssid: "AirPulse-Studio-2G", ssidBroadcast: true,
            standard: "b,g,n", autoChannel: false, channel: "6", currentChannelInUse: "6",
            bandwidthCode: "0", bandwidthDisplay: "20 MHz", transmitPower: "75", wmmEnabled: true,
            isolationEnabled: false, wpsEnabled: false, maxUsers: 32, totalMaxUsers: 64,
            beaconType: "11i", wpaEncryptionModes: "AESEncryption"
        )

        let routerBundle = DashboardBundle(
            deviceInfo: RouterDeviceInfo(
                modelName: "G-140W-F",
                softwareVersion: "3FE49000DEMO01",
                hardwareVersion: "3FE47150DEMO",
                serialNumber: "DEMO00012345",
                uptimeSeconds: 1_232_520,
                memoryUsagePercent: 61,
                cpuTempCelsius: "41.2",
                gponLinkStatus: "Up",
                rxPowerDbm: "-14.2",
                txPowerDbm: "2.1"
            ),
            wanStatus: WANStatusInfo(
                connectionStatus: "Connected",
                serviceName: "Fiber-500-Demo",
                externalIPv4: "198.51.100.42",
                dnsServers: "1.1.1.1, 9.9.9.9",
                uptimeSeconds: 1_232_400
            ),
            band24: band24,
            band5: band5,
            devices: devices,
            endpointHealth: [
                EndpointDiagnostic(endpoint: "device_status.cgi", label: "Router & Fiber Status", status: .ok, durationMs: 142, message: "Loaded cleanly"),
                EndpointDiagnostic(endpoint: "show_wan_status.cgi?ipv4", label: "WAN IP & DNS", status: .ok, durationMs: 118, message: "Loaded cleanly"),
                EndpointDiagnostic(endpoint: "wlan_config.cgi", label: "2.4 GHz Settings", status: .ok, durationMs: 165, message: "Loaded cleanly"),
                EndpointDiagnostic(endpoint: "wlan_config.cgi?v=11ac", label: "5 GHz Settings", status: .ok, durationMs: 158, message: "Loaded cleanly"),
                EndpointDiagnostic(endpoint: "lan_status.cgi?wlan", label: "LAN Device Table", status: .ok, durationMs: 194, message: "Loaded cleanly"),
                EndpointDiagnostic(endpoint: "sta_info.cgi", label: "Wi-Fi Signal Table", status: .ok, durationMs: 210, message: "Loaded cleanly")
            ],
            warnings: [],
            fetchedAt: now
        )

        let neighbors: [NeighborNetwork] = [
            NeighborNetwork(id: "n1", ssid: "AirPulse-Studio-5G", bssid: "78:17:35:00:aa:01", band: "5 GHz", channel: 36, widthMHz: 80, rssi: -51, isHidden: false),
            NeighborNetwork(id: "n2", ssid: "MapleApt_Mesh_5G", bssid: "10:22:33:44:55:01", band: "5 GHz", channel: 149, widthMHz: 80, rssi: -71, isHidden: false),
            NeighborNetwork(id: "n3", ssid: "CoffeeRoasters_5G", bssid: "10:22:33:44:55:02", band: "5 GHz", channel: 149, widthMHz: 80, rssi: -79, isHidden: false),
            NeighborNetwork(id: "n4", ssid: "SkylineFiber_5G", bssid: "10:22:33:44:55:03", band: "5 GHz", channel: 44, widthMHz: 80, rssi: -83, isHidden: false),
            NeighborNetwork(id: "n5", ssid: "Harbor_WiFi", bssid: "10:22:33:44:55:04", band: "5 GHz", channel: 161, widthMHz: 80, rssi: -86, isHidden: false),
            NeighborNetwork(id: "n6", ssid: "AirPulse-Studio-2G", bssid: "78:17:35:00:aa:02", band: "2.4 GHz", channel: 6, widthMHz: 20, rssi: -47, isHidden: false),
            NeighborNetwork(id: "n7", ssid: "Oak_2.4G", bssid: "20:33:44:55:66:01", band: "2.4 GHz", channel: 1, widthMHz: 20, rssi: -68, isHidden: false),
            NeighborNetwork(id: "n8", ssid: "Neighbor_Legacy", bssid: "20:33:44:55:66:02", band: "2.4 GHz", channel: 1, widthMHz: 40, rssi: -74, isHidden: false),
            NeighborNetwork(id: "n9", ssid: "Cafe_FreeWiFi", bssid: "20:33:44:55:66:03", band: "2.4 GHz", channel: 11, widthMHz: 20, rssi: -77, isHidden: false)
        ]

        let dnsQueries: [DNSQueryEntry] = [
            DNSQueryEntry(id: "q1", timestamp: now.addingTimeInterval(-8), domain: "api.github.com", rootDomain: "github.com", clientIP: "192.168.1.12", clientName: "This Mac (Studio)", disposition: .allowed, reason: "Verified"),
            DNSQueryEntry(id: "q2", timestamp: now.addingTimeInterval(-19), domain: "metrics.icloud.com", rootDomain: "icloud.com", clientIP: "192.168.1.12", clientName: "This Mac (Studio)", disposition: .allowed, reason: ""),
            DNSQueryEntry(id: "q3", timestamp: now.addingTimeInterval(-31), domain: "ads-sdk.tracker.example", rootDomain: "tracker.example", clientIP: "192.168.1.52", clientName: "Pixel 9 Pro", disposition: .blocked, reason: "NextDNS Ads & Trackers"),
            DNSQueryEntry(id: "q4", timestamp: now.addingTimeInterval(-44), domain: "play.googleapis.com", rootDomain: "googleapis.com", clientIP: "192.168.1.24", clientName: "Living Room Apple TV", disposition: .allowed, reason: ""),
            DNSQueryEntry(id: "q5", timestamp: now.addingTimeInterval(-58), domain: "telemetry.gaming.example", rootDomain: "gaming.example", clientIP: "192.168.1.31", clientName: "PlayStation 5", disposition: .blocked, reason: "Blocklist"),
            DNSQueryEntry(id: "q6", timestamp: now.addingTimeInterval(-72), domain: "api.spotify.com", rootDomain: "spotify.com", clientIP: "192.168.1.40", clientName: "Sonos Era 100", disposition: .allowed, reason: ""),
            DNSQueryEntry(id: "q7", timestamp: now.addingTimeInterval(-95), domain: "log.tiktokv.example", rootDomain: "tiktokv.example", clientIP: "192.168.1.88", clientName: "Guest Phone", disposition: .blocked, reason: "App Block: TikTok")
        ]

        let dnsBundle = DNSProtectionBundle(
            provider: .nextdns,
            queries: dnsQueries,
            blockedDomains: [
                DNSBlockedDomainEntry(id: "tracker.example", domain: "tracker.example", active: true),
                DNSBlockedDomainEntry(id: "ads.example.net", domain: "ads.example.net", active: true)
            ],
            services: [
                DNSServiceToggle(id: "tiktok", name: "TikTok", category: "Social", active: true),
                DNSServiceToggle(id: "instagram", name: "Instagram", category: "Social", active: false),
                DNSServiceToggle(id: "youtube", name: "YouTube", category: "Video", active: false),
                DNSServiceToggle(id: "roblox", name: "Roblox", category: "Gaming", active: false),
                DNSServiceToggle(id: "reddit", name: "Reddit", category: "Social", active: false),
                DNSServiceToggle(id: "twitch", name: "Twitch", category: "Video", active: false),
                DNSServiceToggle(id: "steam", name: "Steam", category: "Gaming", active: false),
                DNSServiceToggle(id: "netflix", name: "Netflix", category: "Video", active: false)
            ],
            fetchedAt: now
        )

        let dnsBenchmarks: [DNSBenchmarkResult] = [
            DNSBenchmarkResult(id: "cloudflare", name: "Cloudflare", ip: "1.1.1.1", dohURL: "https://cloudflare-dns.com/dns-query", latencyMs: 11.2, reachable: true, isCurrentSystem: false, note: "Fastest privacy-focused resolver"),
            DNSBenchmarkResult(id: "quad9", name: "Quad9 Security", ip: "9.9.9.9", dohURL: "https://dns.quad9.net/dns-query", latencyMs: 14.8, reachable: true, isCurrentSystem: false, note: "Blocks known phishing & malware domains"),
            DNSBenchmarkResult(id: "adguard", name: "AdGuard DNS", ip: "94.140.14.14", dohURL: "https://dns.adguard-dns.com/dns-query", latencyMs: 17.6, reachable: true, isCurrentSystem: false, note: "Built-in ad & tracker filtering"),
            DNSBenchmarkResult(id: "google", name: "Google DNS", ip: "8.8.8.8", dohURL: "https://dns.google/dns-query", latencyMs: 19.1, reachable: true, isCurrentSystem: false, note: "Anycast public resolver"),
            DNSBenchmarkResult(id: "system", name: "Current Network DNS", ip: "192.168.1.1", dohURL: "", latencyMs: 24.5, reachable: true, isCurrentSystem: true, note: "Default resolver assigned by Wi-Fi / DHCP")
        ]

        let securityAudit = SecurityAuditReport(
            generatedAt: now,
            findings: [
                SecurityAuditFinding(id: "f1", category: "Wi-Fi", title: "WPA2/WPA3 AES Encryption Active", detail: "Both 5 GHz and 2.4 GHz radios enforce AES encryption with WPS disabled.", recommendation: "Keep WPS off and use WPA2-AES or WPA3.", severity: .good),
                SecurityAuditFinding(id: "f2", category: "Firewall", title: "WAN Admin Port Closed", detail: "Router web login is unreachable from the internet (WAN HTTP/HTTPS disabled).", recommendation: "Continue restricting management to LAN only.", severity: .good),
                SecurityAuditFinding(id: "f3", category: "DNS Shield", title: "Encrypted DNS Filtering Active (NextDNS)", detail: "Per-device domain logging and blocklists are active across LAN clients.", recommendation: "Review newly blocked trackers in Site Activity.", severity: .good),
                SecurityAuditFinding(id: "f4", category: "Devices", title: "1 Unrecognized Guest Device Active", detail: "192.168.1.88 (Private MAC) is currently online and not yet marked Trusted.", recommendation: "Verify or label it in Connected Devices.", severity: .warning)
            ],
            macFilterMode: "Disabled (Monitor Mode)",
            macFilterRules: [],
            urlFilterMode: "Managed via NextDNS",
            urlFilterRules: [],
            firewallSummary: "Enabled (Medium + Anti-DoS)",
            remoteAccessSummary: "WAN Disabled (LAN Only)",
            routerDNSSummary: "1.1.1.1, 9.9.9.9",
            endpointSchemas: []
        )

        let snapshots = [
            WiFiConfigSnapshot(
                id: UUID(), timestamp: now.addingTimeInterval(-86400),
                reason: "Moved 5 GHz from Ch 149 to quiet Ch 36",
                band: .band5GHz, enabled: true, standard: "a,n,ac,ax", channel: "149",
                bandwidthCode: "2", transmitPower: "100", wmmEnabled: true,
                ssid: "AirPulse-Studio-5G", ssidBroadcast: true,
                encryptionMode: "Private1", wpaVersion: "11i", wpaCipher: "AESEncryption"
            )
        ]

        let auditLog = [
            AuditEntry(id: UUID(), timestamp: now.addingTimeInterval(-600), action: "Blocked Domain", details: "tracker.example", succeeded: true),
            AuditEntry(id: UUID(), timestamp: now.addingTimeInterval(-86400), action: "5 GHz Channel Optimization", details: "Ch 149 -> Ch 36 (80 MHz)", succeeded: true)
        ]

        let diagnosticLogs = [
            DiagnosticLogEntry(id: UUID(), timestamp: now.addingTimeInterval(-10), level: .info, category: "WiFiDoctor", message: "Full network health check scored A+ (95/100)", reason: "", fallbackUsed: nil),
            DiagnosticLogEntry(id: UUID(), timestamp: now.addingTimeInterval(-45), level: .info, category: "Bonjour", message: "Resolved 4 local AirPlay/IPP/HomeKit services", reason: "", fallbackUsed: nil),
            DiagnosticLogEntry(id: UUID(), timestamp: now.addingTimeInterval(-90), level: .info, category: "RouterSync", message: "6/6 Nokia endpoints synced cleanly (avg 164 ms)", reason: "", fallbackUsed: nil)
        ]

        return Payload(
            macWiFi: macWiFi,
            gatewayIP: "192.168.1.1",
            gatewayPing: gwPing,
            internetPing: netPing,
            throughputHistory: throughputHistory,
            heartbeatHistory: heartbeatHistory,
            speedHistory: speedHistory,
            routerBundle: routerBundle,
            neighbors: neighbors,
            dnsBundle: dnsBundle,
            dnsBenchmarks: dnsBenchmarks,
            securityAudit: securityAudit,
            snapshots: snapshots,
            auditLog: auditLog,
            diagnosticLogs: diagnosticLogs
        )
    }
}
