import Charts
import Combine
import SwiftUI

struct ChannelCongestionPoint: Identifiable {
    let channel: Int
    let count: Int
    let category: String

    var id: Int { channel }
}

private final class NeighborsLocalState: ObservableObject {
    @Published var selectedBand: WiFiBand = .band24GHz
}

struct NeighborsView: View {
    @ObservedObject var appState: AppState
    @StateObject private var local = NeighborsLocalState()

    private var bandSelectionBinding: Binding<WiFiBand> {
        Binding(
            get: { local.selectedBand },
            set: { next in
                guard next != local.selectedBand else { return }
                DispatchQueue.main.async {
                    withAnimation(.spring(response: 0.35, dampingFraction: 0.82)) {
                        local.selectedBand = next
                    }
                }
            }
        )
    }

    private var filteredNeighbors: [NeighborNetwork] {
        appState.neighbors.filter { $0.band == local.selectedBand.rawValue }
    }

    private var quietestChannel: Int {
        let candidates = (local.selectedBand == .band24GHz) ? [1, 6, 11] : [36, 40, 44, 48, 149, 153, 157, 161]
        var scores: [Int: Int] = [:]
        for ch in candidates {
            let nearby = filteredNeighbors.filter { abs($0.channel - ch) <= (local.selectedBand == .band24GHz ? 2 : 0) }
            let penalty = nearby.reduce(0) { acc, net in
                acc + max(1, 100 + net.rssi)
            }
            scores[ch] = penalty
        }
        return candidates.min { (scores[$0] ?? 0) < (scores[$1] ?? 0) } ?? candidates[0]
    }

    private var chartPoints: [ChannelCongestionPoint] {
        let channels = (local.selectedBand == .band24GHz)
            ? Array(1...13)
            : [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161, 165]

        var counts: [Int: Int] = [:]
        for net in filteredNeighbors {
            counts[net.channel, default: 0] += 1
        }

        let activeChannels: [Int]
        if local.selectedBand == .band24GHz {
            activeChannels = channels
        } else {
            let standard = Set([36, 40, 44, 48, 149, 153, 157, 161])
            activeChannels = channels.filter { standard.contains($0) || (counts[$0] ?? 0) > 0 || appState.macWiFi.channel == $0 }
        }

        return activeChannels.map { ch in
            let isMac = appState.macWiFi.band == local.selectedBand.rawValue && appState.macWiFi.channel == ch
            let cat: String
            if isMac {
                cat = "Your Mac Channel"
            } else if ch == quietestChannel {
                cat = "Quietest Pick"
            } else {
                cat = "Other Channels"
            }
            return ChannelCongestionPoint(channel: ch, count: counts[ch] ?? 0, category: cat)
        }
    }

    private var hasRedactedNames: Bool {
        filteredNeighbors.contains(where: \.isHidden)
    }

    var body: some View {
        ResponsiveScrollView { width in
            let pad: CGFloat = width < 640 ? 14 : (width >= 1240 ? 24 : 20)
            let chartHeight: CGFloat = width >= 1240 ? 230 : (width < 560 ? 160 : 190)

            VStack(alignment: .leading, spacing: 14) {
                AdaptiveHeader(isCompact: width < 720, spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Nearby Wi-Fi Channels")
                            .font(.title2.weight(.semibold))
                        Text("Shows how crowded each channel is around your home (read-only scan)")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                } trailing: {
                    HStack(spacing: 10) {
                        AnimatedSegmentedBar(
                            options: WiFiBand.allCases,
                            title: { $0.rawValue },
                            selection: bandSelectionBinding
                        )

                        Button {
                            Task { await appState.scanNeighbors() }
                        } label: {
                            Label(appState.isScanningNeighbors ? "Scanning..." : "Rescan", systemImage: "dot.radiowaves.left.and.right")
                                .symbolEffect(.pulse, isActive: appState.isScanningNeighbors)
                        }
                        .disabled(appState.isScanningNeighbors || (!appState.isDemoMode && !appState.macWiFi.isPowerOn))
                    }
                }

                if !appState.isDemoMode && !appState.macWiFi.isPowerOn {
                    BannerCard(
                        text: "Mac Wi-Fi radio is turned off. Turn Wi-Fi on to scan nearby 2.4 GHz and 5 GHz channels.",
                        style: .warning
                    )
                }

                if width < 540 {
                    VStack(alignment: .leading, spacing: 8) {
                        StatusPill(text: "Quietest pick for \(local.selectedBand.rawValue): Channel \(quietestChannel)", color: .green)
                        StatusPill(text: "\(filteredNeighbors.count) nearby \(local.selectedBand.rawValue) networks", color: .blue)
                    }
                } else {
                    HStack(spacing: 12) {
                        StatusPill(text: "Quietest pick for \(local.selectedBand.rawValue): Channel \(quietestChannel)", color: .green)
                        StatusPill(text: "\(filteredNeighbors.count) nearby \(local.selectedBand.rawValue) networks", color: .blue)
                    }
                }

                if !appState.isLocationAuthorized && hasRedactedNames {
                    BannerCard(
                        text: appState.locationStatus == .notDetermined
                            ? "macOS hides neighbor Wi-Fi names until Location Services is allowed for HomeWiFi. Channel numbers and signal levels are still 100% accurate."
                            : "Location Services is currently off for HomeWiFi. Turn it on in System Settings → Privacy & Security → Location Services, then click Rescan.",
                        style: .info,
                        actionLabel: appState.locationStatus == .notDetermined ? "Unlock Wi-Fi Names" : "Open Location Settings",
                        onAction: {
                            appState.requestLocationPermission()
                        }
                    )
                } else if hasRedactedNames {
                    Label(
                        "Some nearby routers intentionally broadcast a hidden SSID without a public name.",
                        systemImage: "info.circle"
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }

                ModernCard {
                    Label("Networks per Channel", systemImage: "chart.bar.fill")
                        .font(.headline)
                } content: {
                    if chartPoints.isEmpty {
                        Text("No nearby networks found on this band.")
                            .foregroundStyle(.secondary)
                            .frame(height: 160)
                            .frame(maxWidth: .infinity)
                    } else {
                        Chart(chartPoints) { point in
                            BarMark(
                                x: .value("Channel", "Ch \(point.channel)"),
                                y: .value("Networks", point.count)
                            )
                            .foregroundStyle(by: .value("Role", point.category))
                            .cornerRadius(6)
                            .annotation(position: .top) {
                                if point.count > 0 {
                                    Text("\(point.count)")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .chartForegroundStyleScale([
                            "Other Channels": Color.blue.opacity(0.85),
                            "Quietest Pick": Color.green,
                            "Your Mac Channel": Color.orange
                        ])
                        .chartYAxis {
                            AxisMarks(position: .leading)
                        }
                        .frame(height: chartHeight)
                        .padding(.top, 8)
                        .animation(.spring(response: 0.45, dampingFraction: 0.85), value: local.selectedBand)
                    }
                }

                ModernCard {
                    Label("Detected Nearby Networks (\(filteredNeighbors.count))", systemImage: "wifi")
                        .font(.headline)
                } content: {
                    if filteredNeighbors.isEmpty {
                        ContentUnavailableView(
                            "No Networks on \(local.selectedBand.rawValue)",
                            systemImage: "wifi.slash",
                            description: Text("Click Rescan to check nearby Wi-Fi channels.")
                        )
                    } else {
                        VStack(spacing: 4) {
                            ForEach(Array(filteredNeighbors.enumerated()), id: \.element.id) { index, net in
                                HoverHighlightRow {
                                    if width < 540 {
                                        VStack(alignment: .leading, spacing: 6) {
                                            HStack(spacing: 12) {
                                                SignalBarsView(bars: signalBarsForRSSI(net.rssi))
                                                VStack(alignment: .leading, spacing: 2) {
                                                    Text(net.isHidden ? "Nearby Network #\(index + 1) (Name Hidden by macOS)" : net.ssid)
                                                        .font(.headline)
                                                        .lineLimit(1)
                                                    Text("BSSID: \(net.bssid)")
                                                        .font(.caption.monospaced())
                                                        .foregroundStyle(.secondary)
                                                }
                                            }
                                            HStack {
                                                StatusPill(text: "Ch \(net.channel) · \(net.widthMHz) MHz", color: .blue)
                                                Spacer()
                                                Text("\(net.rssi) dBm")
                                                    .font(.callout.monospacedDigit())
                                            }
                                        }
                                    } else {
                                        HStack(spacing: 12) {
                                            SignalBarsView(bars: signalBarsForRSSI(net.rssi))
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(net.isHidden ? "Nearby Network #\(index + 1) (Name Hidden by macOS)" : net.ssid)
                                                    .font(.headline)
                                                    .lineLimit(1)
                                                Text("BSSID: \(net.bssid)")
                                                    .font(.caption.monospaced())
                                                    .foregroundStyle(.secondary)
                                            }
                                            Spacer()
                                            StatusPill(text: "Ch \(net.channel) · \(net.widthMHz) MHz", color: .blue)
                                            Text("\(net.rssi) dBm")
                                                .font(.callout.monospacedDigit())
                                                .frame(width: 72, alignment: .trailing)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .padding(pad)
        }
        .navigationTitle("Neighbor Channels")
    }

    private func signalBarsForRSSI(_ rssi: Int) -> Int {
        if rssi >= -55 { return 4 }
        if rssi >= -68 { return 3 }
        if rssi >= -80 { return 2 }
        return 1
    }
}
