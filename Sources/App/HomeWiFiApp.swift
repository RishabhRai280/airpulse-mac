import AppKit
import SwiftUI

final class HomeWiFiAppDelegate: NSObject, NSApplicationDelegate {
    static let reopenNotification = Notification.Name("local.homewifi.reopenMainWindow")

    func applicationDidFinishLaunching(_ notification: Notification) {
        if ProcessInfo.processInfo.arguments.contains("--demo") {
            NSApp.setActivationPolicy(.regular)
            NSApp.activate(ignoringOtherApps: true)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
            let hasVisibleMainWindow = NSApp.windows.contains { $0.canBecomeKey && $0.isVisible }
            if !hasVisibleMainWindow {
                NotificationCenter.default.post(name: Self.reopenNotification, object: nil)
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            NotificationCenter.default.post(name: Self.reopenNotification, object: nil)
        }
        return true
    }
}

@main
struct HomeWiFiApp: App {
    @NSApplicationDelegateAdaptor(HomeWiFiAppDelegate.self) private var appDelegate
    @StateObject private var appState = AppState()

    var body: some Scene {
        Window("Home Wi-Fi Dashboard", id: "main") {
            MainDashboardView(appState: appState)
                .frame(minWidth: 580, minHeight: 480)
                .task {
                    await appState.bootstrap()
                    if appState.isDemoMode {
                        NSApp.setActivationPolicy(.regular)
                        NSApp.activate(ignoringOtherApps: true)
                        for w in NSApp.windows where w.canBecomeKey {
                            w.setContentSize(NSSize(width: 1120, height: 760))
                            w.center()
                            w.makeKeyAndOrderFront(nil)
                        }
                        if let idx = ProcessInfo.processInfo.arguments.firstIndex(of: "--export-demo-frames"),
                           idx + 1 < ProcessInfo.processInfo.arguments.count {
                            let outDir = ProcessInfo.processInfo.arguments[idx + 1]
                            await MainDashboardView.exportDemoFrames(appState: appState, outputDir: outDir)
                        }
                    }
                }
        }
        .defaultSize(width: 1120, height: 760)

        MenuBarExtra {
            MenuBarQuickView(appState: appState)
        } label: {
            MenuBarStatusLabel(title: menuBarTitle, isConnected: appState.macWiFi.isConnected)
        }
    }

    private var menuBarTitle: String {
        if appState.macWiFi.isConnected {
            let band = appState.macWiFi.band == "Unknown" ? "Wi-Fi" : appState.macWiFi.band
            if appState.currentRxBytesPerSec >= 10_240 {
                let rx = NetworkTelemetryReader.formatCompactMenuRate(appState.currentRxBytesPerSec)
                return "\(band) · ↓\(rx)"
            }
            return band
        }
        if appState.isNetworkReachable && appState.gatewayIP != nil {
            if appState.currentRxBytesPerSec >= 10_240 {
                let rx = NetworkTelemetryReader.formatCompactMenuRate(appState.currentRxBytesPerSec)
                return "LAN · ↓\(rx)"
            }
            return "LAN"
        }
        return appState.macWiFi.isPowerOn ? "Offline" : "Wi-Fi Off"
    }
}

struct MainDashboardView: View {
    @ObservedObject var appState: AppState
    private let isExportingFrames = ProcessInfo.processInfo.arguments.contains("--export-demo-frames")

    private var tabSelectionBinding: Binding<DashboardTab> {
        Binding(
            get: { appState.selectedTab },
            set: { next in
                guard next != appState.selectedTab else { return }
                DispatchQueue.main.async {
                    appState.selectedTab = next
                }
            }
        )
    }

    private var loginSheetBinding: Binding<Bool> {
        Binding(
            get: { appState.showLoginSheet },
            set: { next in
                guard next != appState.showLoginSheet else { return }
                DispatchQueue.main.async {
                    appState.showLoginSheet = next
                }
            }
        )
    }

    @ViewBuilder
    private var detailContent: some View {
        switch appState.selectedTab {
        case .overview:
            OverviewView(appState: appState)
        case .devices:
            DevicesView(appState: appState)
        case .security:
            SecurityView(appState: appState)
        case .wifiControls:
            WiFiControlsView(appState: appState)
        case .neighbors:
            NeighborsView(appState: appState)
        case .history:
            HistoryView(appState: appState)
        }
    }

    private var exportHeaderTitle: String {
        switch appState.selectedTab {
        case .overview: return "Home Wi-Fi Overview"
        case .devices: return "Connected Devices"
        case .security: return "Security & DNS Protection"
        case .wifiControls: return "Wi-Fi Radio Controls"
        case .neighbors: return "Neighbor Channels"
        case .history: return "History & Logs"
        }
    }

    var body: some View {
        Group {
            if isExportingFrames {
                HStack(spacing: 0) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Image(systemName: "wifi")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(.blue)
                            Text("AirPulse")
                                .font(.headline.weight(.semibold))
                            Text("Mac")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 12)
                        .padding(.top, 18)
                        .padding(.bottom, 10)

                        ForEach(DashboardTab.allCases) { tab in
                            let selected = appState.selectedTab == tab
                            HStack(spacing: 10) {
                                Image(systemName: tab.symbolName)
                                    .frame(width: 18)
                                Text(tab.rawValue)
                                    .font(.callout.weight(selected ? .semibold : .regular))
                                Spacer()
                            }
                            .foregroundStyle(selected ? Color.white : Color.primary.opacity(0.85))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(selected ? Color.white.opacity(0.16) : Color.clear)
                            )
                            .padding(.horizontal, 10)
                        }

                        Spacer()
                        sidebarFooter
                    }
                    .frame(width: 220)
                    .frame(maxHeight: .infinity)
                    .background(Color(red: 0.145, green: 0.145, blue: 0.155))

                    Rectangle()
                        .fill(Color.white.opacity(0.08))
                        .frame(width: 1)

                    VStack(spacing: 0) {
                        HStack {
                            Text(exportHeaderTitle)
                                .font(.headline.weight(.semibold))
                            Spacer()
                        }
                        .padding(.horizontal, 20)
                        .padding(.vertical, 13)
                        .background(Color(red: 0.12, green: 0.12, blue: 0.13))

                        Rectangle()
                            .fill(Color.white.opacity(0.08))
                            .frame(height: 1)

                        detailContent
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                    .background(Color(red: 0.11, green: 0.11, blue: 0.12))
                }
                .preferredColorScheme(.dark)
            } else {
                NavigationSplitView {
                    List(DashboardTab.allCases, selection: tabSelectionBinding) { tab in
                        Label(tab.rawValue, systemImage: tab.symbolName)
                            .tag(tab)
                    }
                    .listStyle(.sidebar)
                    .safeAreaInset(edge: .bottom) {
                        sidebarFooter
                    }
                    .navigationSplitViewColumnWidth(min: 180, ideal: 215, max: 260)
                } detail: {
                    detailContent
                        .animation(.spring(response: 0.3, dampingFraction: 0.85), value: appState.selectedTab)
                }
            }
        }
        .sheet(isPresented: loginSheetBinding) {
            LoginSheet(appState: appState)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await appState.handleAppBecameActive() }
        }
    }

    private static func styleVisualEffectViewsForOffscreenCapture(in view: NSView) {
        if let vev = view as? NSVisualEffectView {
            vev.material = .windowBackground
            vev.blendingMode = .withinWindow
            vev.state = .inactive
            vev.wantsLayer = true
            vev.layer?.backgroundColor = NSColor(calibratedRed: 0.145, green: 0.145, blue: 0.155, alpha: 1.0).cgColor
        }
        for sub in view.subviews {
            styleVisualEffectViewsForOffscreenCapture(in: sub)
        }
    }

    @MainActor
    static func exportDemoFrames(appState: AppState, outputDir: String) async {
        let dirURL = URL(fileURLWithPath: outputDir, isDirectory: true)
        try? FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)
        NSApp.appearance = NSAppearance(named: .darkAqua)
        if let win = NSApp.windows.first(where: { $0.canBecomeKey && $0.frame.height > 300 }) {
            win.appearance = NSAppearance(named: .darkAqua)
            win.backgroundColor = NSColor(calibratedRed: 0.11, green: 0.11, blue: 0.12, alpha: 1.0)
            win.setContentSize(NSSize(width: 1180, height: 840))
            win.center()
        }
        try? await Task.sleep(nanoseconds: 700_000_000)

        let steps: [(name: String, tab: DashboardTab, subtab: String?, scrollDoctor: Bool)] = [
            ("overview", .overview, nil, false),
            ("wifi_doctor", .overview, nil, true),
            ("devices", .devices, nil, false),
            ("security_audit", .security, "audit", false),
            ("security_activity", .security, "activity", false),
            ("dns_benchmark", .security, "benchmark", false),
            ("neighbors", .neighbors, nil, false)
        ]

        for step in steps {
            appState.demoScrollToDoctor = false
            appState.selectedTab = step.tab
            appState.requestedSecuritySubTab = step.subtab
            try? await Task.sleep(nanoseconds: 450_000_000)
            if step.scrollDoctor {
                appState.demoScrollToDoctor = true
            }
            try? await Task.sleep(nanoseconds: 450_000_000)

            if let win = NSApp.windows.first(where: { $0.canBecomeKey && $0.frame.height > 300 }),
               let targetView = win.contentView {
                let bounds = targetView.bounds
                if let rep = targetView.bitmapImageRepForCachingDisplay(in: bounds) {
                    targetView.cacheDisplay(in: bounds, to: rep)
                    if let png = rep.representation(using: .png, properties: [:]) {
                        try? png.write(to: dirURL.appendingPathComponent("\(step.name).png"), options: .atomic)
                    }
                }
            }
        }
        NSApp.terminate(nil)
    }

    private var phaseColor: Color {
        switch appState.connectionPhase {
        case .synced: return .green
        case .partial, .connecting: return .yellow
        case .syncFailed: return .orange
        case .disconnected: return .secondary
        }
    }

    private var sidebarFooter: some View {
        VStack(alignment: .leading, spacing: 8) {
            Divider()
            HStack(spacing: 8) {
                Image(systemName: "circle.fill")
                    .font(.system(size: 8))
                    .foregroundStyle(phaseColor)
                    .symbolEffect(.pulse, options: .repeating, isActive: appState.connectionPhase == .connecting)
                VStack(alignment: .leading, spacing: 1) {
                    Text(appState.isDemoMode
                         ? "Demo Showcase Mode"
                         : (!appState.isNetworkReachable && !appState.macWiFi.isConnected
                            ? (appState.macWiFi.isPowerOn ? "Disconnected" : "Wi-Fi Turned Off")
                            : appState.connectionPhase.sidebarLabel))
                        .font(.caption.weight(.semibold))
                    Text(appState.isDemoMode
                         ? "Synthetic Data"
                         : (!appState.isNetworkReachable && !appState.macWiFi.isConnected
                            ? "Offline"
                            : (appState.isLoggedIn ? appState.savedHost : appState.detectedRouterKind.rawValue)))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            if appState.isDemoMode {
                Button("Exit Demo Mode") {
                    Task { await appState.exitDemoMode() }
                }
                .font(.caption)
                .buttonStyle(.borderedProminent)
            } else if appState.isLoggedIn {
                HStack(spacing: 10) {
                    if case .syncFailed = appState.connectionPhase {
                        Button("Retry") {
                            Task { await appState.refreshRouterOnly() }
                        }
                        .font(.caption)
                        .buttonStyle(.borderedProminent)
                    }
                    Button("Forget Login") {
                        Task { await appState.logout(forgetKeychain: true) }
                    }
                    .font(.caption)
                    .buttonStyle(.link)
                }
            } else {
                Button("Log In to Router...") {
                    appState.showLoginSheet = true
                }
                .font(.caption)
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(12)
    }
}

struct MenuBarQuickView: View {
    @Environment(\.openWindow) private var openWindow
    @ObservedObject var appState: AppState

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if appState.macWiFi.isConnected {
                Text("Band: \(appState.macWiFi.band) · Ch \(appState.macWiFi.channel) (\(appState.macWiFi.channelWidthMHz) MHz)")
                let snr = appState.macWiFi.noise < 0 ? (appState.macWiFi.rssi - appState.macWiFi.noise) : 0
                Text(snr > 0 ? "Signal: \(appState.macWiFi.rssi) dBm (SNR \(snr) dB)" : "Signal: \(appState.macWiFi.rssi) dBm (\(appState.macWiFi.signalQualityLabel))")
                Text("Live Traffic: ↓ \(NetworkTelemetryReader.formatBytesPerSec(appState.currentRxBytesPerSec)) · ↑ \(NetworkTelemetryReader.formatBytesPerSec(appState.currentTxBytesPerSec))")
                    .monospacedDigit()
                if let hb = appState.heartbeatHistory.last {
                    let gwStr = hb.gatewayMs.map { String(format: "%.1f ms", $0) } ?? "drop"
                    let netStr = hb.internetMs.map { String(format: "%.1f ms", $0) } ?? "drop"
                    Text("Live Ping: Router \(gwStr) · Internet \(netStr)")
                        .monospacedDigit()
                }
            } else if appState.isNetworkReachable && appState.gatewayIP != nil {
                Text("Connected via Wired / USB LAN (\(appState.gatewayIP ?? ""))")
                Text("Live Traffic: ↓ \(NetworkTelemetryReader.formatBytesPerSec(appState.currentRxBytesPerSec)) · ↑ \(NetworkTelemetryReader.formatBytesPerSec(appState.currentTxBytesPerSec))")
                    .monospacedDigit()
            } else {
                Text(appState.macWiFi.isPowerOn ? "Wi-Fi Disconnected" : "Wi-Fi Turned Off")
            }

            if let latest = appState.speedHistory.first {
                Divider()
                Text(String(format: "Last Test: ↓ %.1f / ↑ %.1f Mbps", latest.downloadMbps, latest.uploadMbps))
            }

            let devices = appState.effectiveDevices
            if !devices.isEmpty {
                let active = devices.filter(\.isActive).count
                Text("Active Devices: \(active)")
                if appState.unrecognizedActiveCount > 0 {
                    Text("Unrecognized Active: \(appState.unrecognizedActiveCount)")
                }
            }

            Divider()

            Button("Open Dashboard Window") {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            }

            Button(appState.isRunningSpeedTest ? "Running Speed Test..." : "Run Quick Speed Test (8s)") {
                Task { await appState.runSpeedTest(quickMode: true) }
            }
            .disabled(appState.isRunningSpeedTest || (!appState.isDemoMode && !appState.isNetworkReachable && !appState.macWiFi.isConnected))

            Divider()

            Button(appState.isDemoMode ? "Exit Demo Showcase Mode" : "Demo Showcase Mode") {
                if appState.isDemoMode {
                    Task { await appState.exitDemoMode() }
                } else {
                    appState.enableDemoMode()
                }
            }

            Divider()

            Button("Quit HomeWiFi") {
                NSApp.terminate(nil)
            }
        }
    }
}

private struct MenuBarStatusLabel: View {
    @Environment(\.openWindow) private var openWindow
    let title: String
    let isConnected: Bool

    var body: some View {
        Label {
            Text(title)
        } icon: {
            Image(systemName: isConnected ? "wifi" : "wifi.slash")
        }
        .onReceive(NotificationCenter.default.publisher(for: HomeWiFiAppDelegate.reopenNotification)) { _ in
            if let existing = NSApp.windows.first(where: { $0.canBecomeKey && ($0.identifier?.rawValue.contains("main") ?? false) }) {
                existing.makeKeyAndOrderFront(nil)
            } else {
                openWindow(id: "main")
            }
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}
