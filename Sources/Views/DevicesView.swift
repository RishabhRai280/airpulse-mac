import Charts
import Combine
import SwiftUI

enum DeviceFilter: String, CaseIterable, Identifiable {
    case all = "All"
    case active = "Active"
    case unrecognized = "Unrecognized"
    case band5 = "5 GHz"
    case band24 = "2.4 GHz"

    var id: String { rawValue }
}

private struct BandSlice: Identifiable {
    let label: String
    let count: Int
    let color: Color
    var id: String { label }
}

private final class DevicesLocalState: ObservableObject {
    @Published var filter: DeviceFilter = .active
    @Published var searchText: String = ""
    @Published var editingDevice: MergedNetworkDevice?
    @Published var draftNickname: String = ""
    @Published var draftNotes: String = ""
    @Published var draftTrusted: Bool = true
}

struct DevicesView: View {
    @ObservedObject var appState: AppState
    @StateObject private var local = DevicesLocalState()

    private var editingBinding: Binding<MergedNetworkDevice?> {
        Binding(
            get: { local.editingDevice },
            set: { next in
                DispatchQueue.main.async { local.editingDevice = next }
            }
        )
    }

    private var availableFilters: [DeviceFilter] {
        appState.routerBundle == nil ? [.all, .active, .unrecognized] : DeviceFilter.allCases
    }

    private var filterBinding: Binding<DeviceFilter> {
        Binding(
            get: {
                availableFilters.contains(local.filter) ? local.filter : .active
            },
            set: { next in
                guard next != local.filter else { return }
                DispatchQueue.main.async {
                    withAnimation(.spring(response: 0.35, dampingFraction: 0.82)) {
                        local.filter = next
                    }
                }
            }
        )
    }

    private var allDevices: [MergedNetworkDevice] {
        appState.effectiveDevices
    }

    private var isUniversalMode: Bool {
        appState.routerBundle == nil
    }

    private var filteredDevices: [MergedNetworkDevice] {
        let activeFilter = availableFilters.contains(local.filter) ? local.filter : .active
        return allDevices.filter { dev in
            switch activeFilter {
            case .all: break
            case .active: if !dev.isActive { return false }
            case .unrecognized: if !dev.isUnrecognized { return false }
            case .band5: if dev.band != "5 GHz" { return false }
            case .band24: if dev.band != "2.4 GHz" { return false }
            }

            let q = local.searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if q.isEmpty { return true }
            return dev.displayName.lowercased().contains(q)
                || dev.vendor.lowercased().contains(q)
                || dev.hostname.lowercased().contains(q)
                || dev.ipAddress.lowercased().contains(q)
                || dev.mac.lowercased().contains(q)
        }
    }

    private var bandChartData: [BandSlice] {
        if isUniversalMode {
            let wifi5 = allDevices.filter { $0.isActive && $0.band == "5 GHz" }.count
            let wifi24 = allDevices.filter { $0.isActive && $0.band == "2.4 GHz" }.count
            let gateway = allDevices.filter { $0.isActive && $0.band == "Router" }.count
            let lan = allDevices.filter { $0.isActive && $0.band != "5 GHz" && $0.band != "2.4 GHz" && $0.band != "Router" }.count
            return [
                BandSlice(label: "5 GHz (Mac)", count: wifi5, color: .blue),
                BandSlice(label: "2.4 GHz (Mac)", count: wifi24, color: .teal),
                BandSlice(label: "Gateway / Router", count: gateway, color: .purple),
                BandSlice(label: "Wi-Fi / LAN Hosts", count: lan, color: .indigo)
            ].filter { $0.count > 0 }
        }

        let g5 = allDevices.filter { $0.isActive && $0.band == "5 GHz" }.count
        let g24 = allDevices.filter { $0.isActive && $0.band == "2.4 GHz" }.count
        let wired = allDevices.filter { $0.isActive && $0.band != "5 GHz" && $0.band != "2.4 GHz" }.count
        let idle = allDevices.filter { !$0.isActive }.count
        return [
            BandSlice(label: "5 GHz Active", count: g5, color: .blue),
            BandSlice(label: "2.4 GHz Active", count: g24, color: .teal),
            BandSlice(label: "Wired / Other", count: wired, color: .purple),
            BandSlice(label: "Idle / Offline", count: idle, color: .gray)
        ].filter { $0.count > 0 }
    }

    var body: some View {
        ResponsiveScrollView { width in
            let pad: CGFloat = width < 640 ? 14 : (width >= 1240 ? 24 : 20)

            VStack(alignment: .leading, spacing: 14) {
                if allDevices.isEmpty && (appState.isScanningLAN || appState.isRefreshing) {
                    VStack(spacing: 12) {
                        ProgressView()
                        Text("Scanning Wi-Fi & local network devices...")
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, minHeight: 280)
                } else if allDevices.isEmpty {
                    let isOffline = !appState.isDemoMode && !appState.isNetworkReachable && !appState.macWiFi.isConnected
                    ContentUnavailableView {
                        Label(
                            isOffline ? (appState.macWiFi.isPowerOn ? "Network Disconnected" : "Wi-Fi Is Turned Off") : "No Devices Detected Yet",
                            systemImage: isOffline ? "wifi.slash" : "laptopcomputer.and.iphone"
                        )
                    } description: {
                        Text(isOffline
                             ? "Connect to Wi-Fi or Ethernet to scan active devices on your local network."
                             : "Scan your current Wi-Fi subnet to discover active devices on any router or hotspot.")
                    } actions: {
                        if !isOffline {
                            Button("Scan Wi-Fi Network") {
                                Task { await appState.scanLocalLAN() }
                            }
                            .buttonStyle(.borderedProminent)
                            if !appState.isLoggedIn {
                                Button("Connect Nokia Router") {
                                    appState.showLoginSheet = true
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, minHeight: 280)
                } else {
                    headerBar(width: width)

                    if let bundle = appState.routerBundle, !bundle.warnings.isEmpty {
                        BannerCard(
                            text: bundle.warnings.joined(separator: " "),
                            style: .warning,
                            actionLabel: "Diagnostics",
                            onAction: { appState.selectedTab = .history }
                        )
                    }

                    bandSummaryCard(width: width)
                    filterBar(width: width)

                    if filteredDevices.isEmpty {
                        ContentUnavailableView(
                            "No Matching Devices",
                            systemImage: "magnifyingglass",
                            description: Text("Try switching the filter to All or clearing your search text.")
                        )
                        .frame(maxWidth: .infinity, minHeight: 200)
                    } else {
                        LazyVStack(spacing: 2) {
                            ForEach(filteredDevices) { device in
                                deviceRow(device, width: width)
                                if device.id != filteredDevices.last?.id {
                                    Divider().opacity(0.3).padding(.leading, 60)
                                }
                            }
                        }
                        .padding(8)
                        .background(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(Color(nsColor: .controlBackgroundColor).opacity(0.62))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .strokeBorder(.white.opacity(0.08), lineWidth: 1)
                        )
                        .animation(.spring(response: 0.35, dampingFraction: 0.85), value: filteredDevices.map(\.id))
                    }
                }
            }
            .padding(pad)
        }
        .navigationTitle("Connected Devices")
        .sheet(item: editingBinding) { device in
            nicknameEditorSheet(for: device)
        }
    }

    private func headerBar(width: CGFloat) -> some View {
        AdaptiveHeader(isCompact: width < 640, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Devices on Your Wi-Fi")
                    .font(.title2.weight(.semibold))
                let activeCount = allDevices.filter(\.isActive).count
                let unrec = allDevices.filter { $0.isActive && $0.isUnrecognized }.count
                if isUniversalMode {
                    Text("\(activeCount) discovered on current Wi-Fi · \(unrec) unrecognized · Universal Mac LAN Scan")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .contentTransition(.numericText())
                } else {
                    let g5 = allDevices.filter { $0.isActive && $0.band == "5 GHz" }.count
                    let g24 = allDevices.filter { $0.isActive && $0.band == "2.4 GHz" }.count
                    Text("\(activeCount) active (\(g5) on 5 GHz, \(g24) on 2.4 GHz) · \(unrec) unrecognized · \(allDevices.count) total")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .contentTransition(.numericText())
                }
            }
        } trailing: {
            HStack(spacing: 10) {
                Button {
                    appState.toggleNewDeviceNotifications(!appState.notifyNewDevices)
                } label: {
                    Label(
                        appState.notifyNewDevices ? "Join Alerts On" : "Join Alerts Off",
                        systemImage: appState.notifyNewDevices ? "bell.badge.fill" : "bell.slash"
                    )
                }
                .buttonStyle(.bordered)
                .help("Notify in macOS when a new unrecognized device joins your Wi-Fi")

                if allDevices.contains(where: { $0.isActive && $0.isUnrecognized }) {
                    Button {
                        withAnimation(.spring(response: 0.35, dampingFraction: 0.85)) {
                            appState.trustAllActiveDevices()
                        }
                    } label: {
                        Label("Trust All Active", systemImage: "checkmark.shield")
                    }
                    .buttonStyle(.bordered)
                }
                Button {
                    Task { await appState.refreshAll() }
                } label: {
                    let busy = appState.isRefreshing || appState.isScanningLAN
                    Label(busy ? "Scanning..." : (isUniversalMode ? "Scan Wi-Fi" : "Refresh"), systemImage: "arrow.clockwise")
                        .symbolEffect(.pulse, options: .repeating, isActive: busy)
                }
                .disabled(appState.isRefreshing || appState.isScanningLAN)
            }
        }
    }

    private func bandSummaryCard(width: CGFloat) -> some View {
        let total = max(1, allDevices.count)
        let activeCount = allDevices.filter(\.isActive).count
        let donutSize: CGFloat = width >= 1240 ? 124 : (width < 580 ? 96 : 112)
        let isCompact = width < 580

        return ModernCard {
            HStack {
                Label(isUniversalMode ? "Local Network Breakdown" : "Devices by Band & Activity", systemImage: "chart.pie.fill")
                    .font(.headline)
                Spacer()
                Text(isUniversalMode ? "\(allDevices.count) hosts found" : "\(allDevices.count) remembered")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        } content: {
            let chartView = Group {
                if !bandChartData.isEmpty {
                    ZStack {
                        Chart(bandChartData) { slice in
                            SectorMark(
                                angle: .value("Devices", slice.count),
                                innerRadius: .ratio(0.62),
                                angularInset: 2.5
                            )
                            .cornerRadius(4)
                            .foregroundStyle(slice.color.gradient)
                        }
                        .frame(width: donutSize, height: donutSize)

                        VStack(spacing: 0) {
                            Text("\(activeCount)")
                                .font(.title2.weight(.bold).monospacedDigit())
                                .contentTransition(.numericText())
                            Text(isUniversalMode ? "Online" : "Active")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            let barsView = VStack(alignment: .leading, spacing: 10) {
                ForEach(bandChartData) { slice in
                    HStack(spacing: 10) {
                        Circle()
                            .fill(slice.color)
                            .frame(width: 9, height: 9)
                        Text(slice.label)
                            .font(.callout.weight(.medium))
                            .frame(width: isCompact ? 110 : 126, alignment: .leading)
                        VisualGaugeBar(value: Double(slice.count) / Double(total), color: slice.color)
                        Text("\(slice.count)")
                            .font(.callout.weight(.semibold).monospacedDigit())
                            .frame(width: 28, alignment: .trailing)
                            .contentTransition(.numericText())
                    }
                }
            }
            .frame(maxWidth: .infinity)

            if isCompact {
                VStack(alignment: .leading, spacing: 16) {
                    chartView
                        .frame(maxWidth: .infinity)
                    barsView
                }
            } else {
                HStack(spacing: 24) {
                    chartView
                    barsView
                }
            }
        }
    }

    private func filterBar(width: CGFloat) -> some View {
        let isCompact = width < 700
        return AdaptiveHeader(isCompact: isCompact, spacing: 10) {
            AnimatedSegmentedBar(
                options: availableFilters,
                title: { $0.rawValue },
                selection: filterBinding
            )
        } trailing: {
            TextField("Search name, IP, MAC, maker", text: $local.searchText)
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: isCompact ? .infinity : 260)
        }
    }

    private func deviceRow(_ dev: MergedNetworkDevice, width: CGFloat) -> some View {
        let devCategory = MacVendorLookup.category(name: dev.displayName, hostname: dev.hostname, vendor: dev.vendor)
        let bandColor: Color = dev.band == "5 GHz" ? .blue : (dev.band == "2.4 GHz" ? .teal : .secondary)
        let hostPart = (!dev.hostname.isEmpty && dev.hostname != dev.displayName) ? " · \(dev.hostname)" : ""
        let metadataLine = "\(devCategory.label) · \(dev.vendor)\(hostPart) · \(dev.ipAddress) · \(dev.mac)"
        let isCompactRow = width < 620

        return HoverHighlightRow {
            let infoColumn = VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(dev.displayName)
                        .font(.system(size: 13.5, weight: .semibold))
                        .lineLimit(1)

                    StatusPill(text: dev.band, color: bandColor)

                    if dev.isUnrecognized {
                        StatusPill(text: "Unrecognized", color: .orange)
                    }
                }

                Text(metadataLine)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)

                if !dev.notes.isEmpty {
                    Text("Note: \(dev.notes)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }

            let controlsGroup = HStack(spacing: 10) {
                if dev.signalBars > 0 {
                    SignalBarsView(bars: dev.signalBars)
                }

                VStack(alignment: isCompactRow ? .leading : .trailing, spacing: 2) {
                    Text(dev.signalLabel)
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(dev.isActive ? .primary : .secondary)
                    if let dl = dev.downlinkMbps, let ul = dev.uplinkMbps {
                        Text(String(format: "%.0f / %.0f Mbps link", dl, ul))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    } else if let dl = dev.downlinkMbps {
                        Text(String(format: "%.0f Mbps link", dl))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }

                if isCompactRow {
                    Spacer()
                }

                if dev.isUnrecognized {
                    Button("Trust") {
                        appState.saveNickname(for: dev.mac, nickname: dev.nickname, notes: dev.notes, isTrusted: true)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                Button("Edit") {
                    local.draftNickname = dev.nickname
                    local.draftNotes = dev.notes
                    local.draftTrusted = dev.isTrusted
                    local.editingDevice = dev
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if isCompactRow {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .center, spacing: 12) {
                        DeviceAvatarView(category: devCategory, isActive: dev.isActive)
                        infoColumn
                        Spacer(minLength: 0)
                    }
                    controlsGroup
                        .padding(.leading, 48)
                }
            } else {
                HStack(alignment: .center, spacing: 14) {
                    DeviceAvatarView(category: devCategory, isActive: dev.isActive)
                    infoColumn
                    Spacer()
                    controlsGroup
                }
            }
        }
    }

    private func nicknameEditorSheet(for device: MergedNetworkDevice) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Device Label & Trust")
                .font(.title3.weight(.semibold))

            Text("MAC: \(device.mac) · Maker: \(device.vendor)")
                .font(.caption)
                .foregroundStyle(.secondary)

            Form {
                TextField("Friendly Name", text: $local.draftNickname, prompt: Text("e.g. Living Room TV, My MacBook"))
                TextField("Notes (optional)", text: $local.draftNotes, prompt: Text("e.g. Bedroom smart bulb"))
                Toggle("Mark as Trusted Device", isOn: $local.draftTrusted)
            }
            .formStyle(.grouped)

            HStack {
                Button("Cancel") { local.editingDevice = nil }
                Spacer()
                Button("Save") {
                    appState.saveNickname(
                        for: device.mac,
                        nickname: local.draftNickname,
                        notes: local.draftNotes,
                        isTrusted: local.draftTrusted
                    )
                    local.editingDevice = nil
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(minWidth: 360, idealWidth: 420, maxWidth: 500)
    }
}

struct SignalBarsView: View {
    let bars: Int

    var body: some View {
        HStack(alignment: .bottom, spacing: 2) {
            ForEach(1...4, id: \.self) { idx in
                RoundedRectangle(cornerRadius: 1.5)
                    .fill(idx <= bars ? barColor : Color.secondary.opacity(0.2))
                    .frame(width: 4, height: CGFloat(idx * 4 + 2))
            }
        }
        .frame(height: 20, alignment: .bottom)
    }

    private var barColor: Color {
        switch bars {
        case 4: return .green
        case 3: return .blue
        case 2: return .orange
        default: return .red
        }
    }
}
