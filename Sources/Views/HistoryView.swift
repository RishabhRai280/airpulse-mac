import AppKit
import Charts
import Combine
import SwiftUI

private final class HistoryLocalState: ObservableObject {
    @Published var copiedReport: Bool = false
}

struct HistoryView: View {
    @ObservedObject var appState: AppState
    @StateObject private var local = HistoryLocalState()

    private var chronologicalTests: [SpeedTestRecord] {
        Array(appState.speedHistory.prefix(30).reversed())
    }

    var body: some View {
        ResponsiveScrollView { width in
            let pad: CGFloat = width < 640 ? 14 : (width >= 1240 ? 24 : 20)
            let chartHeight: CGFloat = width >= 1240 ? 210 : (width < 560 ? 160 : 185)

            VStack(alignment: .leading, spacing: 18) {
                AdaptiveHeader(isCompact: width < 620, spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Speed History, Endpoint Health & Diagnostics")
                            .font(.title2.weight(.semibold))
                        Text("Track Wi-Fi performance trends, endpoint response times, and structured fallback logs")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                } trailing: {
                    Button {
                        Task { await appState.runSpeedTest(quickMode: false) }
                    } label: {
                        Label(appState.isRunningSpeedTest ? "Running..." : "New Speed Test", systemImage: "play.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(appState.isRunningSpeedTest)
                }

                if width >= 1180 {
                    Grid(alignment: .topLeading, horizontalSpacing: 16, verticalSpacing: 16) {
                        GridRow {
                            speedTrendCard(chartHeight: chartHeight)
                            endpointHealthCard(width: width, chartHeight: chartHeight)
                        }
                    }
                } else {
                    speedTrendCard(chartHeight: chartHeight)
                    endpointHealthCard(width: width, chartHeight: chartHeight)
                }

                diagnosticsCard(width: width)
                recordedTestsCard(width: width)
                auditLogCard
            }
            .padding(pad)
        }
        .navigationTitle("History & Logs")
    }

    private func speedTrendCard(chartHeight: CGFloat) -> some View {
        ModernCard {
            Label("Speed Trend (Download & Upload Mbps)", systemImage: "chart.xyaxis.line")
                .font(.headline)
        } content: {
            if chronologicalTests.isEmpty {
                Text("Run your first speed test to plot download and upload trends.")
                    .foregroundStyle(.secondary)
                    .frame(height: 110)
                    .frame(maxWidth: .infinity)
            } else {
                Chart {
                    ForEach(chronologicalTests) { item in
                        LineMark(
                            x: .value("Time", item.timestamp),
                            y: .value("Mbps", item.downloadMbps),
                            series: .value("Direction", "Download")
                        )
                        .foregroundStyle(.blue)
                        .interpolationMethod(.catmullRom)
                        PointMark(
                            x: .value("Time", item.timestamp),
                            y: .value("Mbps", item.downloadMbps)
                        )
                        .foregroundStyle(.blue)

                        LineMark(
                            x: .value("Time", item.timestamp),
                            y: .value("Mbps", item.uploadMbps),
                            series: .value("Direction", "Upload")
                        )
                        .foregroundStyle(.green)
                        .interpolationMethod(.catmullRom)
                        PointMark(
                            x: .value("Time", item.timestamp),
                            y: .value("Mbps", item.uploadMbps)
                        )
                        .foregroundStyle(.green)
                    }
                }
                .chartForegroundStyleScale(["Download": .blue, "Upload": .green])
                .chartYAxis { AxisMarks(position: .leading) }
                .frame(height: chartHeight)
                .padding(.top, 4)
            }
        }
    }

    private func endpointHealthCard(width: CGFloat, chartHeight: CGFloat) -> some View {
        ModernCard {
            AdaptiveHeader(isCompact: width < 660, spacing: 8) {
                Label("Router Endpoint Health & Latency", systemImage: "waveform.path.ecg")
                    .font(.headline)
            } trailing: {
                if appState.isLoggedIn {
                    HStack(spacing: 8) {
                        Button {
                            Task { await appState.refreshRouterOnly(forceProbeStaInfo: false) }
                        } label: {
                            Label("Quick Sync", systemImage: "arrow.clockwise")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(appState.isRefreshing)

                        Button {
                            Task { await appState.refreshRouterOnly(forceProbeStaInfo: true) }
                        } label: {
                            Label("Re-Probe All", systemImage: "antenna.radiowaves.left.and.right")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(appState.isRefreshing)
                    }
                }
            }
        } content: {
            if let health = appState.routerBundle?.endpointHealth, !health.isEmpty {
                Chart(health) { ep in
                    let plottedMs = (ep.durationMs == 0) ? 0 : max(ep.durationMs, 10)
                    BarMark(
                        x: .value("Module", shortModuleName(ep.endpoint)),
                        y: .value("Response (ms)", plottedMs)
                    )
                    .foregroundStyle(by: .value("Status", ep.status.rawValue))
                    .cornerRadius(6)
                    .annotation(position: .top) {
                        Text(ep.durationMs == 0 ? "Paused" : "\(ep.durationMs) ms")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .chartForegroundStyleScale([
                    EndpointHealthStatus.ok.rawValue: Color.green.gradient,
                    EndpointHealthStatus.fallback.rawValue: Color.orange.gradient,
                    EndpointHealthStatus.failed.rawValue: Color.red.gradient
                ])
                .chartYAxis {
                    AxisMarks(position: .leading)
                }
                .frame(height: chartHeight)
                .padding(.top, 8)

                Divider().opacity(0.45)

                VStack(spacing: 4) {
                    ForEach(health) { ep in
                        HoverHighlightRow {
                            HStack(alignment: .top, spacing: 10) {
                                statusPill(ep.status)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(ep.label)
                                            .font(.callout.weight(.medium))
                                        Text("(\(ep.endpoint))")
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Text(ep.message)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                Spacer()
                                Text(ep.durationMs == 0 ? "Paused" : "\(ep.durationMs) ms")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            } else {
                Text("No router module telemetry captured yet. Connect to your router or run a sync to inspect endpoint latency.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            }
        }
    }

    private func diagnosticsCard(width: CGFloat) -> some View {
        ModernCard {
            AdaptiveHeader(isCompact: width < 680, spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Label("Structured Diagnostics & Fallback Log (\(appState.diagnosticLogs.count))", systemImage: "doc.text.magnifyingglass")
                        .font(.headline)
                    Text("Persisted to ~/Library/Application Support/HomeWiFi/diagnostics.json and OSLog (local.homewifi.dashboard)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } trailing: {
                HStack(spacing: 8) {
                    Button {
                        copyDiagnosticReport()
                    } label: {
                        Label(local.copiedReport ? "Copied Report" : "Copy Diagnostic Report",
                              systemImage: local.copiedReport ? "checkmark" : "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("Clear Logs", role: .destructive) {
                        withAnimation(.easeInOut(duration: 0.25)) {
                            appState.clearDiagnostics()
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(appState.diagnosticLogs.isEmpty)
                }
            }
        } content: {
            if appState.diagnosticLogs.isEmpty {
                Text("No failures or diagnostic events recorded yet.")
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            } else {
                VStack(spacing: 4) {
                    ForEach(appState.diagnosticLogs.prefix(40)) { entry in
                        HoverHighlightRow {
                            HStack(alignment: .top, spacing: 10) {
                                levelIcon(entry.level)
                                    .padding(.top, 2)
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(entry.level.rawValue)
                                            .font(.caption2.weight(.bold))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(levelColor(entry.level).opacity(0.16))
                                            .foregroundStyle(levelColor(entry.level))
                                            .clipShape(Capsule())
                                        Text(entry.category)
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.secondary)
                                        Text(entry.message)
                                            .font(.callout.weight(.medium))
                                    }
                                    if !entry.reason.isEmpty {
                                        Text("Reason: \(entry.reason)")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .textSelection(.enabled)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                    if let fb = entry.fallbackUsed, !fb.isEmpty {
                                        Text("Fallback: \(fb)")
                                            .font(.caption)
                                            .foregroundStyle(.orange)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                                Spacer()
                                Text(entry.timestamp.formatted(date: .abbreviated, time: .standard))
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    private func recordedTestsCard(width: CGFloat) -> some View {
        ModernCard {
            Label("Recorded Speed Tests (\(appState.speedHistory.count))", systemImage: "speedometer")
                .font(.headline)
        } content: {
            if appState.speedHistory.isEmpty {
                Text("No speed tests saved yet.")
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            } else {
                ForEach(appState.speedHistory.prefix(20)) { test in
                    HoverHighlightRow {
                        let metricsText = Text(String(format: "↓ %.1f Mbps  ↑ %.1f Mbps  ·  %.0f ms  ·  %.0f RPM",
                                                      test.downloadMbps,
                                                      test.uploadMbps,
                                                      test.idleLatencyMs,
                                                      test.responsivenessRPM))
                            .font(.callout.monospacedDigit())

                        let infoGroup = VStack(alignment: .leading, spacing: 2) {
                            Text(test.timestamp.formatted(date: .abbreviated, time: .shortened))
                                .font(.callout.weight(.medium))
                            Text("\(test.bandLabel) · \(test.endpoint)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        if width < 660 {
                            VStack(alignment: .leading, spacing: 4) {
                                infoGroup
                                metricsText
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        } else {
                            HStack {
                                infoGroup
                                Spacer()
                                metricsText
                            }
                        }
                    }
                }
            }
        }
    }

    private var auditLogCard: some View {
        ModernCard {
            Label("Local Change Audit Log", systemImage: "checkmark.shield")
                .font(.headline)
        } content: {
            if appState.auditLog.isEmpty {
                Text("No router actions logged yet.")
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            } else {
                ForEach(appState.auditLog.prefix(25)) { entry in
                    HoverHighlightRow {
                        HStack(alignment: .top) {
                            Image(systemName: entry.succeeded ? "checkmark.circle.fill" : "xmark.circle.fill")
                                .foregroundStyle(entry.succeeded ? .green : .red)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.action)
                                    .font(.callout.weight(.medium))
                                Text(entry.details)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(entry.timestamp.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    private func shortModuleName(_ endpoint: String) -> String {
        switch endpoint {
        case "device_status.cgi": return "Hardware"
        case "show_wan_status.cgi?ipv4": return "WAN IP"
        case "wlan_config.cgi": return "2.4 GHz"
        case "wlan_config.cgi?v=11ac": return "5 GHz"
        case "lan_status.cgi?wlan": return "LAN List"
        case "sta_info.cgi": return "Wi-Fi Signal"
        default: return endpoint
        }
    }

    private func copyDiagnosticReport() {
        let report = appState.buildDiagnosticReportText()
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(report, forType: .string)
        local.copiedReport = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
            local.copiedReport = false
        }
    }

    private func statusPill(_ status: EndpointHealthStatus) -> some View {
        let color: Color = {
            switch status {
            case .ok: return .green
            case .fallback: return .orange
            case .failed: return .red
            }
        }()
        return Text(status.rawValue)
            .font(.caption2.weight(.bold))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(0.16))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }

    private func levelIcon(_ level: DiagnosticLevel) -> some View {
        switch level {
        case .info:
            return Image(systemName: "info.circle.fill").foregroundStyle(.blue)
        case .fallback:
            return Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        case .error:
            return Image(systemName: "xmark.octagon.fill").foregroundStyle(.red)
        }
    }

    private func levelColor(_ level: DiagnosticLevel) -> Color {
        switch level {
        case .info: return .blue
        case .fallback: return .orange
        case .error: return .red
        }
    }
}
