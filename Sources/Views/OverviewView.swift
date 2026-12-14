import Charts
import SwiftUI

private struct PingChartItem: Identifiable {
    let id: String
    let label: String
    let metric: String
    let ms: Double
}

struct OverviewView: View {
    @ObservedObject var appState: AppState

    private var resolvedSSID: String {
        if let macSSID = appState.macWiFi.ssid, !macSSID.isEmpty {
            return macSSID
        }
        if let bundle = appState.routerBundle {
            if appState.macWiFi.band == "5 GHz", let b5 = bundle.band5 {
                return b5.ssid
            }
            if appState.macWiFi.band == "2.4 GHz", let b24 = bundle.band24 {
                return b24.ssid
            }
        }
        return appState.macWiFi.isConnected ? "Connected (Hidden by macOS)" : "Not Connected"
    }

    var body: some View {
        ScrollViewReader { proxy in
        ResponsiveScrollView { width in
            let pad: CGFloat = width < 640 ? 14 : (width >= 1240 ? 24 : 20)
            let isTwoColumn = width >= 740
            let cardWidth = isTwoColumn ? max(280, (width - pad * 2 - 16) / 2) : max(280, width - pad * 2)
            let isCompactCard = cardWidth < 385
            let gaugeSize: CGFloat = width >= 1260 ? 74 : (cardWidth < 360 ? 58 : 66)
            let chartHeight: CGFloat = width >= 1260 ? 132 : (width < 560 ? 96 : 112)

            VStack(alignment: .leading, spacing: 16) {
                headerActions(width: width)

                if let err = appState.errorBanner {
                    BannerCard(text: err, style: .error, actionLabel: "View Logs", onAction: {
                        appState.selectedTab = .history
                    }, onDismiss: {
                        withAnimation(.spring(response: 0.35, dampingFraction: 0.85)) {
                            appState.errorBanner = nil
                        }
                    })
                    .transition(.opacity.combined(with: .move(edge: .top)))
                } else if appState.unrecognizedActiveCount > 0 {
                    BannerCard(
                        text: "\(appState.unrecognizedActiveCount) active device\(appState.unrecognizedActiveCount == 1 ? " is" : "s are") not yet marked Trusted.",
                        style: .warning,
                        actionLabel: "Review Devices",
                        onAction: { appState.selectedTab = .devices }
                    )
                    .transition(.opacity.combined(with: .move(edge: .top)))
                } else if let bundle = appState.routerBundle, !bundle.warnings.isEmpty {
                    BannerCard(
                        text: bundle.warnings.joined(separator: " "),
                        style: .warning,
                        actionLabel: "Diagnostics",
                        onAction: { appState.selectedTab = .history }
                    )
                    .transition(.opacity.combined(with: .move(edge: .top)))
                } else if let msg = appState.statusBanner {
                    BannerCard(text: msg, style: .success, onDismiss: {
                        withAnimation(.spring(response: 0.35, dampingFraction: 0.85)) {
                            appState.statusBanner = nil
                        }
                    })
                    .transition(.opacity.combined(with: .move(edge: .top)))
                }

                if isTwoColumn {
                    // Pro Bento Grid: equal-height rows, aligned top-to-bottom
                    Grid(alignment: .topLeading, horizontalSpacing: 16, verticalSpacing: 16) {
                        GridRow {
                            macWiFiCard(isCompactCard: isCompactCard, gaugeSize: gaugeSize)
                            speedTestCard(isCompactCard: isCompactCard, gaugeSize: gaugeSize)
                        }
                        GridRow {
                            pathHealthCard(chartHeight: chartHeight)
                            routerStatusCard(isCompactCard: isCompactCard, gaugeSize: gaugeSize)
                        }
                    }
                } else {
                    VStack(spacing: 14) {
                        macWiFiCard(isCompactCard: isCompactCard, gaugeSize: gaugeSize)
                        speedTestCard(isCompactCard: isCompactCard, gaugeSize: gaugeSize)
                        pathHealthCard(chartHeight: chartHeight)
                        routerStatusCard(isCompactCard: isCompactCard, gaugeSize: gaugeSize)
                    }
                }

                if let doctor = appState.doctorReport {
                    wifiDoctorCard(doctor: doctor, width: width)
                        .id("wifi-doctor")
                }

                if let bundle = appState.routerBundle, (bundle.band5 != nil || bundle.band24 != nil) {
                    bandsSummaryCard(bundle: bundle, width: width)
                        .transition(.opacity.combined(with: .scale(scale: 0.98)))
                }
            }
            .padding(pad)
            .animation(.spring(response: 0.42, dampingFraction: 0.85), value: appState.routerBundle != nil)
            .animation(.spring(response: 0.35, dampingFraction: 0.85), value: appState.errorBanner)
            .animation(.spring(response: 0.35, dampingFraction: 0.85), value: appState.statusBanner)
        }
        .onChange(of: appState.demoScrollToDoctor) { _, shouldScroll in
            if shouldScroll {
                proxy.scrollTo("wifi-doctor", anchor: .top)
            }
        }
        }
        .navigationTitle("Home Wi-Fi Overview")
    }

    private func headerActions(width: CGFloat) -> some View {
        AdaptiveHeader(isCompact: width < 640, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Live Network Health")
                    .font(.title2.weight(.semibold))
                Text(appState.isLoggedIn
                     ? "Mac Wi-Fi link, speed quality, and Nokia router diagnostics"
                     : "Universal Mac Wi-Fi health, LAN discovery, speed quality, and DNS security")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        } trailing: {
            HStack(spacing: 10) {
                if appState.isLoggedIn {
                    Button("Disconnect Router", role: .destructive) {
                        Task { await appState.logout(forgetKeychain: false) }
                    }
                } else {
                    Button("Connect Nokia Router") {
                        appState.showLoginSheet = true
                    }
                    .buttonStyle(.bordered)
                }
                Button {
                    Task { await appState.refreshAll() }
                } label: {
                    Label(appState.isRefreshing ? "Refreshing..." : "Refresh All", systemImage: "arrow.clockwise")
                        .symbolEffect(.pulse, options: .repeating, isActive: appState.isRefreshing)
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isRefreshing)
            }
        }
    }

    private func macWiFiCard(isCompactCard: Bool, gaugeSize: CGFloat) -> some View {
        ModernCard {
            HStack {
                Label("This Mac's Wi-Fi", systemImage: "laptopcomputer")
                    .font(.headline)
                Spacer()
                StatusPill(
                    text: appState.macWiFi.isConnected ? appState.macWiFi.signalQualityLabel : "Offline",
                    color: signalColor(appState.macWiFi.rssi, connected: appState.macWiFi.isConnected)
                )
            }
        } content: {
            if appState.macWiFi.isConnected {
                let gauges = HStack(spacing: 18) {
                    RingGaugeView(
                        progress: signalNormalized(appState.macWiFi.rssi),
                        valueText: "\(appState.macWiFi.rssi)",
                        unitText: "dBm",
                        caption: "Signal",
                        color: signalColor(appState.macWiFi.rssi, connected: true),
                        size: gaugeSize
                    )
                    RingGaugeView(
                        progress: min(1.0, appState.macWiFi.transmitRateMbps / 866.0),
                        valueText: "\(Int(appState.macWiFi.transmitRateMbps))",
                        unitText: "Mbps",
                        caption: "Link Rate",
                        color: .blue,
                        size: gaugeSize
                    )
                }

                let stats = VStack(alignment: .leading, spacing: 7) {
                    HStack(spacing: 8) {
                        miniStatRow(label: "Network", value: resolvedSSID)
                        if resolvedSSID == "Connected (Hidden by macOS)" && !appState.isLocationAuthorized {
                            Button(appState.locationStatus == .notDetermined ? "Unlock" : "Settings") {
                                appState.requestLocationPermission()
                            }
                            .font(.caption2.weight(.medium))
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                    miniStatRow(label: "Band", value: "\(appState.macWiFi.band) · Ch \(appState.macWiFi.channel) (\(appState.macWiFi.channelWidthMHz) MHz)")
                    miniStatRow(label: "Standard", value: appState.macWiFi.phyMode)
                    miniStatRow(label: "VPN", value: appState.isVPNActive ? "On (Slows tests)" : "Direct LAN")
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                if isCompactCard {
                    VStack(alignment: .leading, spacing: 14) {
                        gauges
                        stats
                    }
                    .padding(.top, 4)
                } else {
                    HStack(alignment: .center, spacing: 18) {
                        gauges
                        stats
                    }
                    .padding(.top, 4)
                }
            } else {
                Text(appState.macWiFi.isPowerOn
                     ? "Mac Wi-Fi is currently disconnected."
                     : "Wi-Fi is turned off on this Mac.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 12)
            }
        }
    }

    private func speedTestCard(isCompactCard: Bool, gaugeSize: CGFloat) -> some View {
        ModernCard {
            HStack {
                Label("Speed & Quality", systemImage: "speedometer")
                    .font(.headline)
                Spacer()
                if let latest = appState.speedHistory.first {
                    Text(latest.timestamp, style: .relative)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        } content: {
            if let latest = appState.speedHistory.first {
                let maxScale = max(150.0, max(latest.downloadMbps, latest.uploadMbps) * 1.15)
                let gauges = HStack(spacing: 16) {
                    RingGaugeView(
                        progress: latest.downloadMbps / maxScale,
                        valueText: String(format: "%.0f", latest.downloadMbps),
                        unitText: "Mbps",
                        caption: "Download",
                        color: .blue,
                        size: gaugeSize
                    )
                    RingGaugeView(
                        progress: latest.uploadMbps / maxScale,
                        valueText: String(format: "%.0f", latest.uploadMbps),
                        unitText: "Mbps",
                        caption: "Upload",
                        color: .green,
                        size: gaugeSize
                    )
                }

                let details = VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 14) {
                        MetricTile(title: "Ping", value: String(format: "%.0f", latest.idleLatencyMs), unit: "ms", color: .orange)
                        MetricTile(title: "Quality", value: String(format: "%.0f", latest.responsivenessRPM), unit: "RPM", color: .purple)
                    }
                    if appState.speedHistory.count > 1 {
                        let recent = Array(appState.speedHistory.prefix(8).reversed())
                        Chart(recent) { item in
                            AreaMark(
                                x: .value("Run", item.timestamp),
                                y: .value("Mbps", item.downloadMbps)
                            )
                            .interpolationMethod(.catmullRom)
                            .foregroundStyle(
                                LinearGradient(
                                    colors: [.blue.opacity(0.28), .blue.opacity(0.02)],
                                    startPoint: .top,
                                    endPoint: .bottom
                                )
                            )
                            LineMark(
                                x: .value("Run", item.timestamp),
                                y: .value("Mbps", item.downloadMbps)
                            )
                            .interpolationMethod(.catmullRom)
                            .lineStyle(StrokeStyle(lineWidth: 2))
                            .foregroundStyle(.blue)
                        }
                        .chartYScale(domain: .automatic(includesZero: false))
                        .chartXAxis(.hidden)
                        .chartYAxis(.hidden)
                        .frame(height: 28)
                    }
                    Text("\(latest.bandLabel) · \(latest.endpoint)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                if isCompactCard {
                    VStack(alignment: .leading, spacing: 14) {
                        gauges
                        details
                    }
                } else {
                    HStack(alignment: .center, spacing: 16) {
                        gauges
                        details
                    }
                }
            } else {
                HStack(spacing: 14) {
                    Image(systemName: "gauge.with.dots.needle.33percent")
                        .font(.system(size: 28))
                        .foregroundStyle(.blue.gradient)
                        .frame(width: 52, height: 52)
                        .background(Color.blue.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    VStack(alignment: .leading, spacing: 3) {
                        Text("No Speed Tests Yet")
                            .font(.subheadline.weight(.semibold))
                        Text("Measures throughput, idle ping, and bufferbloat RPM via Apple networkQuality.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 6)
            }

            Spacer(minLength: 6)

            HStack(spacing: 10) {
                Button {
                    Task { await appState.runSpeedTest(quickMode: false) }
                } label: {
                    Label(appState.isRunningSpeedTest ? "Testing..." : "Run Speed Test", systemImage: "play.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isRunningSpeedTest || (!appState.isDemoMode && !appState.isNetworkReachable && !appState.macWiFi.isConnected))

                Button("Quick Test (8s)") {
                    Task { await appState.runSpeedTest(quickMode: true) }
                }
                .disabled(appState.isRunningSpeedTest || (!appState.isDemoMode && !appState.isNetworkReachable && !appState.macWiFi.isConnected))

                if appState.isRunningSpeedTest {
                    ProgressView().controlSize(.small)
                }
            }
        }
    }

    private var pingChartItems: [PingChartItem] {
        var items: [PingChartItem] = []
        if let gw = appState.gatewayPing, gw.reachable {
            items.append(PingChartItem(id: "gw-avg", label: "Home Router", metric: "Ping", ms: gw.avgMs))
            items.append(PingChartItem(id: "gw-jit", label: "Home Router", metric: "Jitter", ms: gw.jitterMs))
        }
        if let net = appState.internetPing, net.reachable {
            items.append(PingChartItem(id: "net-avg", label: "Internet (1.1.1.1)", metric: "Ping", ms: net.avgMs))
            items.append(PingChartItem(id: "net-jit", label: "Internet (1.1.1.1)", metric: "Jitter", ms: net.jitterMs))
        }
        return items
    }

    private func pathHealthCard(chartHeight: CGFloat) -> some View {
        ModernCard {
            HStack {
                Label("Home vs. Internet Ping", systemImage: "network")
                    .font(.headline)
                Spacer()
                StatusPill(text: pathDiagnosis.label, color: pathDiagnosis.color)
            }
        } content: {
            if !pingChartItems.isEmpty {
                Chart(pingChartItems) { item in
                    BarMark(
                        x: .value("Target", item.label),
                        y: .value("Latency (ms)", item.ms)
                    )
                    .foregroundStyle(by: .value("Metric", item.metric))
                    .position(by: .value("Metric", item.metric))
                    .cornerRadius(4)
                    .annotation(position: .top) {
                        Text(String(format: "%.1f", item.ms))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .chartForegroundStyleScale(["Ping": Color.blue.gradient, "Jitter": Color.orange.gradient])
                .chartYAxis {
                    AxisMarks(position: .leading)
                }
                .frame(height: chartHeight)
            }

            if let gw = appState.gatewayPing {
                LabeledContent("Router (\(gw.target))") {
                    Text(gw.reachable ? String(format: "%.1f ms avg · %.1f ms jitter · %.0f%% loss", gw.avgMs, gw.jitterMs, gw.packetLossPercent) : "Unreachable")
                        .font(.caption.monospacedDigit())
                        .contentTransition(.numericText())
                }
            }
            if let net = appState.internetPing {
                LabeledContent("Internet (1.1.1.1)") {
                    Text(net.reachable ? String(format: "%.1f ms avg · %.1f ms jitter · %.0f%% loss", net.avgMs, net.jitterMs, net.packetLossPercent) : "Unreachable")
                        .font(.caption.monospacedDigit())
                        .contentTransition(.numericText())
                }
            }

            if !appState.heartbeatHistory.isEmpty {
                Divider().opacity(0.35)
                HStack {
                    Text("Live Heartbeat (2s Traffic · 4s Ping)")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("↓ \(NetworkTelemetryReader.formatBytesPerSec(appState.currentRxBytesPerSec)) · ↑ \(NetworkTelemetryReader.formatBytesPerSec(appState.currentTxBytesPerSec))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Chart {
                    ForEach(appState.heartbeatHistory) { sample in
                        if let net = sample.internetMs {
                            LineMark(
                                x: .value("Time", sample.timestamp),
                                y: .value("ms", net),
                                series: .value("Hop", "Internet")
                            )
                            .foregroundStyle(.blue)
                            .interpolationMethod(.catmullRom)
                        }
                        if let gw = sample.gatewayMs {
                            LineMark(
                                x: .value("Time", sample.timestamp),
                                y: .value("ms", gw),
                                series: .value("Hop", "Router")
                            )
                            .foregroundStyle(.teal)
                            .interpolationMethod(.catmullRom)
                        }
                    }
                }
                .chartXAxis(.hidden)
                .chartYAxis(.hidden)
                .frame(height: 36)
            }

            Text(pathDiagnosis.explanation)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func routerStatusCard(isCompactCard: Bool, gaugeSize: CGFloat) -> some View {
        ModernCard {
            HStack {
                Label(appState.isLoggedIn ? "Router & Fiber Line" : "Network Gateway & LAN", systemImage: "wifi.router")
                    .font(.headline)
                Spacer()
                if let bundle = appState.routerBundle {
                    StatusPill(
                        text: bundle.wanStatus.isConnected ? "Fiber Online" : bundle.wanStatus.connectionStatus,
                        color: bundle.wanStatus.isConnected ? .green : .orange
                    )
                } else if appState.isLoggedIn {
                    StatusPill(
                        text: appState.isRefreshing ? "Syncing..." : "Sync Issue",
                        color: .orange
                    )
                } else if !appState.isNetworkReachable && !appState.macWiFi.isConnected {
                    StatusPill(text: "Offline", color: .secondary)
                } else {
                    StatusPill(text: "Universal LAN", color: .blue)
                }
            }
        } content: {
            if let bundle = appState.routerBundle {
                let tempDisplay = bundle.deviceInfo.cpuTempCelsius == "—" ? "—" : "\(bundle.deviceInfo.cpuTempCelsius)°C"
                let gponDisplay = bundle.deviceInfo.rxPowerDbm == "—"
                    ? bundle.deviceInfo.gponLinkStatus
                    : "\(bundle.deviceInfo.gponLinkStatus) · Rx \(bundle.deviceInfo.rxPowerDbm) dBm"

                let gauge = RingGaugeView(
                    progress: Double(bundle.deviceInfo.memoryUsagePercent) / 100.0,
                    valueText: "\(bundle.deviceInfo.memoryUsagePercent)%",
                    unitText: "RAM",
                    caption: "Memory",
                    color: bundle.deviceInfo.memoryUsagePercent > 85 ? .orange : .teal,
                    size: gaugeSize
                )

                let stats = VStack(alignment: .leading, spacing: 7) {
                    miniStatRow(label: "Hardware", value: "\(bundle.deviceInfo.modelName) (\(bundle.deviceInfo.softwareVersion))")
                    miniStatRow(label: "Uptime / CPU", value: "\(bundle.deviceInfo.uptimeFormatted) · \(tempDisplay)")
                    miniStatRow(label: "Fiber GPON", value: gponDisplay)
                    miniStatRow(label: "WAN IP", value: "\(bundle.wanStatus.externalIPv4) (\(bundle.wanStatus.serviceName))")
                    miniStatRow(label: "DNS", value: bundle.wanStatus.dnsServers)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                if isCompactCard {
                    VStack(alignment: .leading, spacing: 12) {
                        gauge
                        stats
                    }
                    .padding(.top, 4)
                } else {
                    HStack(alignment: .center, spacing: 18) {
                        gauge
                        stats
                    }
                    .padding(.top, 6)
                }
            } else if appState.isLoggedIn {
                if appState.isRefreshing {
                    HStack(spacing: 10) {
                        ProgressView().controlSize(.small)
                        Text("Reading router & fiber status...")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 8)
                } else {
                    Text("Router login succeeded, but reading status pages timed out.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    HStack {
                        Button("Retry Sync") {
                            Task { await appState.refreshRouterOnly() }
                        }
                        .buttonStyle(.borderedProminent)
                        Button("View Diagnostic Log") {
                            appState.selectedTab = .history
                        }
                    }
                }
            } else if !appState.isNetworkReachable && !appState.macWiFi.isConnected {
                VStack(alignment: .leading, spacing: 8) {
                    miniStatRow(label: "Status", value: appState.macWiFi.isPowerOn ? "Disconnected" : "Wi-Fi Turned Off")
                    miniStatRow(label: "Gateway", value: "Unavailable (Offline)")
                    miniStatRow(label: "Live Traffic", value: "↓ 0 B/s · ↑ 0 B/s")
                    miniStatRow(label: "LAN Hosts", value: "Cleared while offline")
                    miniStatRow(label: "DNS Shield", value: appState.dnsCredentials?.provider.rawValue ?? "Not configured")
                }
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    miniStatRow(label: "Hardware", value: appState.detectedRouterKind.rawValue)
                    miniStatRow(label: "Gateway", value: appState.gatewayIP ?? "Detecting...")
                    miniStatRow(label: "Live Traffic", value: "↓ \(NetworkTelemetryReader.formatBytesPerSec(appState.currentRxBytesPerSec)) · ↑ \(NetworkTelemetryReader.formatBytesPerSec(appState.currentTxBytesPerSec))")
                    miniStatRow(label: "LAN Hosts", value: "\(appState.effectiveDevices.count) discovered on current Wi-Fi")
                    miniStatRow(label: "DNS Shield", value: appState.dnsCredentials?.provider.rawValue ?? "Not configured")

                    Spacer(minLength: 6)

                    HStack(spacing: 10) {
                        Button("View Discovered Devices") {
                            appState.selectedTab = .devices
                        }
                        .buttonStyle(.bordered)
                        Button("Connect Nokia Router") {
                            appState.showLoginSheet = true
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
            }
        }
    }

    private func wifiDoctorCard(doctor: WiFiDoctorReport, width: CGFloat) -> some View {
        let gradeColor: Color = doctor.healthScore >= 85 ? .green : (doctor.healthScore >= 68 ? .orange : .red)
        return ModernCard {
            AdaptiveHeader(isCompact: width < 640, spacing: 8) {
                HStack(spacing: 8) {
                    Label("Wi-Fi Doctor", systemImage: "stethoscope")
                        .font(.headline)
                    StatusPill(text: "Grade \(doctor.grade) · \(doctor.healthScore)/100", color: gradeColor)
                }
            } trailing: {
                Text(doctor.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        } content: {
            VStack(spacing: 6) {
                ForEach(doctor.recommendations.prefix(4)) { rec in
                    let sevColor: Color = rec.severity == .optimal ? .green : (rec.severity == .tip ? .blue : (rec.severity == .warning ? .orange : .red))
                    let sevIcon: String = rec.severity == .optimal ? "checkmark.circle.fill" : (rec.severity == .tip ? "lightbulb.fill" : "exclamationmark.triangle.fill")
                    HoverHighlightRow {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: sevIcon)
                                .foregroundStyle(sevColor)
                                .font(.callout)
                                .frame(width: 20)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(rec.title)
                                    .font(.callout.weight(.semibold))
                                Text(rec.detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                                Text(rec.actionHint)
                                    .font(.caption2)
                                    .foregroundStyle(sevColor == .green ? Color.secondary : sevColor)
                            }
                            Spacer(minLength: 8)
                            StatusPill(text: rec.severity.rawValue, color: sevColor)
                        }
                    }
                }
            }
        }
    }

    private func bandsSummaryCard(bundle: DashboardBundle, width: CGFloat) -> some View {
        let count5 = bundle.devices.filter { $0.isActive && $0.band == "5 GHz" }.count
        let count24 = bundle.devices.filter { $0.isActive && $0.band == "2.4 GHz" }.count
        let stackBands = width < 720

        return ModernCard {
            HStack {
                Label("Router Wi-Fi Bands", systemImage: "antenna.radiowaves.left.and.right")
                    .font(.headline)
                Spacer()
                Button("Edit Wi-Fi Settings") {
                    withAnimation(.spring(response: 0.35, dampingFraction: 0.85)) {
                        appState.selectedTab = .wifiControls
                    }
                }
            }
        } content: {
            if stackBands {
                VStack(alignment: .leading, spacing: 12) {
                    if let b5 = bundle.band5 {
                        bandMiniRow(b5, activeCount: count5, icon: "bolt.horizontal.fill", tint: .blue)
                    } else {
                        Text("5 GHz settings unavailable (see Diagnostics)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Divider().opacity(0.45)
                    if let b24 = bundle.band24 {
                        bandMiniRow(b24, activeCount: count24, icon: "wave.3.right", tint: .teal)
                    } else {
                        Text("2.4 GHz settings unavailable (see Diagnostics)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            } else {
                HStack(spacing: 16) {
                    if let b5 = bundle.band5 {
                        bandMiniRow(b5, activeCount: count5, icon: "bolt.horizontal.fill", tint: .blue)
                    } else {
                        Text("5 GHz settings unavailable (see Diagnostics)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    Divider().frame(height: 48)
                    if let b24 = bundle.band24 {
                        bandMiniRow(b24, activeCount: count24, icon: "wave.3.right", tint: .teal)
                    } else {
                        Text("2.4 GHz settings unavailable (see Diagnostics)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
        }
    }

    private func bandMiniRow(_ band: WiFiBandSettings, activeCount: Int, icon: String, tint: Color) -> some View {
        HStack(spacing: 12) {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(tint.opacity(0.15))
                .frame(width: 40, height: 40)
                .overlay(
                    Image(systemName: icon)
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(band.enabled ? tint : .secondary)
                )
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text("\(band.band.rawValue): \(band.ssid)")
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                    StatusPill(text: band.enabled ? "On" : "Off", color: band.enabled ? .green : .secondary)
                    StatusPill(text: "\(activeCount) active", color: tint)
                }
                Text("Channel \(band.currentChannelInUse) (\(band.autoChannel ? "Auto" : "Fixed")) · \(band.bandwidthDisplay) · \(band.securitySummary)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer()
        }
    }

    private func miniStatRow(label: String, value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 66, alignment: .leading)
            Text(value)
                .font(.caption.weight(.medium))
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var pathDiagnosis: (label: String, color: Color, explanation: String) {
        if !appState.isDemoMode && !appState.isNetworkReachable && !appState.macWiFi.isConnected {
            return ("Offline", .secondary, "No active Wi-Fi or LAN connection. Connect to Wi-Fi to resume live latency monitoring.")
        }
        guard let gw = appState.gatewayPing, let net = appState.internetPing else {
            return ("Measuring", .secondary, "Measuring response times to your router and the internet.")
        }
        if !gw.reachable {
            return ("Wi-Fi Issue", .red, "Your Mac cannot reach your router. Check Wi-Fi connection.")
        }
        if gw.avgMs > 15 || gw.jitterMs > 10 || gw.packetLossPercent > 0 {
            return ("Home Wi-Fi Slowdown", .orange, "Delay or jitter is happening inside your home Wi-Fi before traffic reaches your fiber line.")
        }
        if !net.reachable || net.packetLossPercent > 2 {
            return ("ISP / Internet Issue", .orange, "Your Mac-to-router Wi-Fi is fast, so slowdowns or packet loss are upstream on the internet side.")
        }
        return ("Healthy", .green, "Home Wi-Fi latency is low (\(String(format: "%.1f", gw.avgMs)) ms) with 0% loss to your router.")
    }

    private func signalNormalized(_ rssi: Int) -> Double {
        let clamped = min(-30, max(-90, rssi))
        return Double(clamped + 90) / 60.0
    }

    private func signalColor(_ rssi: Int, connected: Bool) -> Color {
        guard connected else { return .secondary }
        if rssi >= -55 { return .green }
        if rssi >= -65 { return .blue }
        if rssi >= -75 { return .orange }
        return .red
    }
}

struct VisualGaugeBar: View {
    let value: Double
    let color: Color

    var body: some View {
        GeometryReader { geo in
            let clamped = min(1.0, max(0.04, value))
            ZStack(alignment: .leading) {
                RoundedRectangle(cornerRadius: 4)
                    .fill(Color.secondary.opacity(0.18))
                RoundedRectangle(cornerRadius: 4)
                    .fill(color.gradient)
                    .frame(width: geo.size.width * clamped)
                    .animation(.spring(response: 0.6, dampingFraction: 0.85), value: clamped)
            }
        }
        .frame(height: 8)
    }
}

struct StatusPill: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.caption.weight(.medium))
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}

struct MetricTile: View {
    let title: String
    let value: String
    let unit: String
    let color: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text(value)
                    .font(.title3.weight(.bold).monospacedDigit())
                    .foregroundStyle(color)
                    .lineLimit(1)
                    .contentTransition(.numericText())
                Text(unit)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
    }
}

enum BannerStyle {
    case info
    case success
    case warning
    case error

    var color: Color {
        switch self {
        case .info: return .blue
        case .success: return .green
        case .warning: return .orange
        case .error: return .red
        }
    }

    var icon: String {
        switch self {
        case .info: return "location.circle.fill"
        case .success: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.circle.fill"
        case .error: return "exclamationmark.triangle.fill"
        }
    }
}

struct BannerCard: View {
    let text: String
    let style: BannerStyle
    var actionLabel: String? = nil
    var onAction: (() -> Void)? = nil
    var onDismiss: (() -> Void)? = nil

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: style.icon)
                .foregroundStyle(style.color)
            Text(text)
                .font(.callout)
            Spacer()
            if let actionLabel, let onAction {
                Button(actionLabel) { onAction() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
            if let onDismiss {
                Button {
                    onDismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(10)
        .background(style.color.opacity(0.12))
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(style.color.opacity(0.25), lineWidth: 1)
        )
    }
}
