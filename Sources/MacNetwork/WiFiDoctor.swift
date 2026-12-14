import Foundation

enum DoctorSeverity: String, Sendable {
    case optimal = "Optimal"
    case tip = "Tip"
    case warning = "Needs Attention"
    case critical = "Issue"
}

struct DoctorRecommendation: Identifiable, Sendable {
    let id: String
    let severity: DoctorSeverity
    let title: String
    let detail: String
    let actionHint: String
}

struct WiFiDoctorReport: Sendable {
    let generatedAt: Date
    let healthScore: Int
    let grade: String
    let summary: String
    let recommendations: [DoctorRecommendation]
}

enum WiFiDoctor {
    static func analyze(
        macWiFi: MacWiFiStatus,
        gatewayPing: PingResult?,
        internetPing: PingResult?,
        latestSpeed: SpeedTestRecord?,
        neighbors: [NeighborNetwork],
        dnsBenchmarks: [DNSBenchmarkResult],
        isVPNActive: Bool,
        routerBundle: DashboardBundle? = nil,
        devices: [MergedNetworkDevice] = [],
        gatewayIP: String? = nil,
        hasScannedLAN: Bool = false
    ) -> WiFiDoctorReport {
        var recs: [DoctorRecommendation] = []
        var score = 100

        // 1. Wi-Fi Signal & SNR
        if !macWiFi.isPowerOn {
            score -= 45
            recs.append(DoctorRecommendation(
                id: "wifi-power-off",
                severity: .critical,
                title: "Mac Wi-Fi Radio Is Turned Off",
                detail: "Wi-Fi is currently turned off on \(macWiFi.interfaceName).",
                actionHint: gatewayPing?.reachable == true
                    ? "Running on wired/USB gateway (\(gatewayIP ?? "active link")). Turn Wi-Fi on for wireless diagnostics."
                    : "Turn Wi-Fi on in Control Center or System Settings to connect."
            ))
        } else if !macWiFi.isConnected {
            score -= 45
            recs.append(DoctorRecommendation(
                id: "wifi-disconnected",
                severity: .critical,
                title: "Mac Wi-Fi Is Disconnected",
                detail: "No active Wi-Fi interface link detected on \(macWiFi.interfaceName).",
                actionHint: "Reconnect to your Wi-Fi network in Control Center."
            ))
        } else {
            let snr = macWiFi.noise < 0 ? (macWiFi.rssi - macWiFi.noise) : 30
            if macWiFi.rssi < -74 || snr < 18 {
                score -= 22
                recs.append(DoctorRecommendation(
                    id: "weak-signal",
                    severity: .warning,
                    title: "Weak Wi-Fi Signal (\(macWiFi.rssi) dBm · SNR \(snr) dB)",
                    detail: "Link rate (\(Int(macWiFi.transmitRateMbps)) Mbps) drops sharply below -72 dBm.",
                    actionHint: "Move closer to the router, reduce walls in between, or try 2.4 GHz for longer reach."
                ))
            } else {
                recs.append(DoctorRecommendation(
                    id: "signal-healthy",
                    severity: .optimal,
                    title: "Strong Radio Link (\(macWiFi.rssi) dBm · \(Int(macWiFi.transmitRateMbps)) Mbps)",
                    detail: "Connected on \(macWiFi.band) Channel \(macWiFi.channel) (\(macWiFi.channelWidthMHz) MHz, SNR \(snr) dB).",
                    actionHint: "No placement adjustments needed."
                ))
            }

            // 2. Band Guidance
            if macWiFi.band == "2.4 GHz" {
                let has5GNeighbors = neighbors.contains { $0.band == "5 GHz" }
                if has5GNeighbors {
                    score -= 10
                    recs.append(DoctorRecommendation(
                        id: "band-24",
                        severity: .tip,
                        title: "Connected on Slower 2.4 GHz Band",
                        detail: "2.4 GHz has narrower channels and interference, limiting peak throughput.",
                        actionHint: "Switch to your 5 GHz SSID for faster speeds and lower jitter."
                    ))
                }
            }

            // 3. Channel Congestion Check
            let sameBandNeighbors = neighbors.filter { $0.band == macWiFi.band }
            let coChannelCount = sameBandNeighbors.filter { $0.channel == macWiFi.channel && $0.rssi > -82 }.count
            if coChannelCount > 2, let bestCh = quietestChannel(band: macWiFi.band, neighbors: sameBandNeighbors), bestCh != macWiFi.channel {
                score -= 12
                recs.append(DoctorRecommendation(
                    id: "channel-crowded",
                    severity: .warning,
                    title: "Channel \(macWiFi.channel) Is Crowded (\(coChannelCount) Overlapping Radios)",
                    detail: "Neighbors sharing Channel \(macWiFi.channel) compete for airtime and add latency spikes.",
                    actionHint: "Consider switching your router's \(macWiFi.band) channel to Channel \(bestCh) in Wi-Fi Controls."
                ))
            }
        }

        // 4. Home Wi-Fi vs Upstream ISP Path Isolation
        if let gw = gatewayPing, let net = internetPing {
            if !gw.reachable {
                score -= 30
                recs.append(DoctorRecommendation(
                    id: "gw-unreachable",
                    severity: .critical,
                    title: "Router Gateway Unreachable",
                    detail: "ICMP ping to \(gw.target) failed with 100% loss.",
                    actionHint: "Check your Wi-Fi link or router power/DHCP lease."
                ))
            } else if gw.avgMs > 18 || gw.jitterMs > 10 || gw.packetLossPercent > 0 {
                score -= 18
                recs.append(DoctorRecommendation(
                    id: "lan-jitter",
                    severity: .warning,
                    title: "Local Wi-Fi Congestion (\(String(format: "%.1f", gw.avgMs)) ms to Router)",
                    detail: "Jitter (\(String(format: "%.1f", gw.jitterMs)) ms) is happening inside your local wireless hop before reaching the internet.",
                    actionHint: "Check for crowded channels, heavy local downloads, or weak RSSI."
                ))
            } else if !net.reachable || net.packetLossPercent > 2 {
                score -= 20
                recs.append(DoctorRecommendation(
                    id: "isp-loss",
                    severity: .warning,
                    title: "Upstream ISP Packet Loss (\(String(format: "%.0f", net.packetLossPercent))%)",
                    detail: "Your Mac-to-router Wi-Fi is fast (\(String(format: "%.1f", gw.avgMs)) ms), so packet drops are outside your home.",
                    actionHint: "Inspect fiber/WAN status or contact your ISP if packet loss persists."
                ))
            }
        }

        // 5. Bufferbloat / Responsiveness
        if let speed = latestSpeed {
            if speed.responsivenessRPM > 0 && speed.responsivenessRPM < 220 {
                score -= 12
                recs.append(DoctorRecommendation(
                    id: "bufferbloat",
                    severity: .warning,
                    title: "Bufferbloat Detected (\(Int(speed.responsivenessRPM)) RPM Under Load)",
                    detail: "Latency spikes when uploading or downloading heavily, affecting video calls & gaming.",
                    actionHint: "Enable SQM/QoS on your router if available, or test without large background transfers."
                ))
            } else if speed.responsivenessRPM >= 700 {
                recs.append(DoctorRecommendation(
                    id: "rpm-optimal",
                    severity: .optimal,
                    title: "Low Bufferbloat (\(Int(speed.responsivenessRPM)) RPM)",
                    detail: "Your connection stays responsive even under full load (\(Int(speed.downloadMbps))↓ / \(Int(speed.uploadMbps))↑ Mbps).",
                    actionHint: "Great for video calls, low-latency work, and streaming."
                ))
            }
        }

        // 6. VPN Notice
        if isVPNActive {
            recs.append(DoctorRecommendation(
                id: "vpn-on",
                severity: .tip,
                title: "VPN Tunnel Active",
                detail: "Encrypted VPN routing adds extra hop latency and caps maximum speed tests.",
                actionHint: "Temporarily pause VPN when benchmarking raw ISP throughput."
            ))
        }

        // 7. AP / Client Isolation (TV Casting, AirPlay & LAN Device Reachability)
        if let bundle = routerBundle {
            let isolatedBands = [bundle.band5, bundle.band24].compactMap { $0 }.filter { $0.enabled && $0.isolationEnabled }
            if !isolatedBands.isEmpty {
                let bandNames = isolatedBands.map { $0.band.rawValue }.joined(separator: " & ")
                score -= 14
                recs.append(DoctorRecommendation(
                    id: "ap-isolation",
                    severity: .warning,
                    title: "AP / Client Isolation Enabled (\(bandNames))",
                    detail: "Your router blocks Wi-Fi devices from communicating directly. Smart TVs, AirPlay speakers, Chromecast, and wireless printers cannot be reached.",
                    actionHint: "Turn OFF 'AP / Client Isolation' in Wi-Fi Controls so your Mac can connect to your TV and LAN devices."
                ))
            }
        } else if macWiFi.isConnected,
                  let gw = gatewayPing,
                  gw.reachable,
                  hasScannedLAN {
            let peerDevices = devices.filter { dev in
                guard dev.isActive else { return false }
                if let gatewayIP, dev.ipAddress == gatewayIP { return false }
                if dev.band == "Router" || dev.band == macWiFi.band || dev.band == "This Mac" || dev.nickname == "This Mac" {
                    return false
                }
                return true
            }
            if peerDevices.isEmpty {
                score -= 8
                recs.append(DoctorRecommendation(
                    id: "possible-ap-isolation",
                    severity: .warning,
                    title: "No Local Wi-Fi Peers Reachable (Possible AP Isolation)",
                    detail: "Your Mac reaches your router (\(String(format: "%.1f", gw.avgMs)) ms), but zero other devices answered ARP/mDNS—typical when router AP / Client Isolation blocks TV casting & AirPlay.",
                    actionHint: "Log in to your router and turn OFF AP / Client Isolation (or ensure your Mac & TV are on the same main SSID, not a Guest Wi-Fi)."
                ))
            }
        }

        // 8. DNS Benchmark Guidance
        if let current = dnsBenchmarks.first(where: { $0.isCurrentSystem }),
           let fastest = dnsBenchmarks.filter({ $0.reachable }).min(by: { $0.latencyMs < $1.latencyMs }),
           current.reachable,
           current.latencyMs - fastest.latencyMs > 30 {
            score -= 6
            recs.append(DoctorRecommendation(
                id: "dns-slow",
                severity: .tip,
                title: "Faster DNS Available (\(fastest.name) at \(Int(fastest.latencyMs)) ms)",
                detail: "Your current DNS took \(Int(current.latencyMs)) ms vs \(Int(fastest.latencyMs)) ms on \(fastest.name).",
                actionHint: "Check Security & DNS to benchmark or install an encrypted DNS profile."
            ))
        }

        let clamped = max(10, min(100, score))
        let grade: String
        switch clamped {
        case 92...100: grade = "A+"
        case 82..<92: grade = "A"
        case 70..<82: grade = "B"
        case 55..<70: grade = "C"
        default: grade = "D"
        }

        let issueCount = recs.filter { $0.severity == .warning || $0.severity == .critical }.count
        let summary = issueCount == 0
            ? "Your Mac Wi-Fi, local hop, and path responsiveness look healthy."
            : "\(issueCount) optimization \(issueCount == 1 ? "item" : "items") detected with plain-English fixes."

        return WiFiDoctorReport(
            generatedAt: Date(),
            healthScore: clamped,
            grade: grade,
            summary: summary,
            recommendations: recs
        )
    }

    private static func quietestChannel(band: String, neighbors: [NeighborNetwork]) -> Int? {
        let candidates = (band == "2.4 GHz") ? [1, 6, 11] : [36, 40, 44, 48, 149, 153, 157, 161]
        var scores: [Int: Int] = [:]
        for ch in candidates {
            let nearby = neighbors.filter { abs($0.channel - ch) <= (band == "2.4 GHz" ? 2 : 0) }
            scores[ch] = nearby.reduce(0) { $0 + max(1, 100 + $1.rssi) }
        }
        return candidates.min { (scores[$0] ?? 0) < (scores[$1] ?? 0) }
    }
}
