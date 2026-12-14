import Combine
import SwiftUI

private final class WiFiControlsLocalState: ObservableObject {
    @Published var selectedBand: WiFiBand = .band5GHz
    @Published var draft: WiFiBandDraft?
    @Published var showApplyConfirm: Bool = false
    @Published var snapshotToRestore: WiFiConfigSnapshot?
}

struct WiFiControlsView: View {
    @ObservedObject var appState: AppState
    @StateObject private var local = WiFiControlsLocalState()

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

    private var currentSettings: WiFiBandSettings? {
        guard let bundle = appState.routerBundle else { return nil }
        return local.selectedBand == .band5GHz ? bundle.band5 : bundle.band24
    }

    private var channelOptions: [String] {
        if local.selectedBand == .band5GHz {
            return ["Auto", "36", "40", "44", "48", "149", "153", "157", "161"]
        } else {
            return ["Auto", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13"]
        }
    }

    private var bandwidthOptions: [(code: String, label: String)] {
        if local.selectedBand == .band5GHz {
            return [
                ("2", "80 MHz (Fastest)"),
                ("1", "40 MHz (Balanced / Longer Range)"),
                ("0", "20 MHz (Narrow / Most Compatible)")
            ]
        } else {
            return [
                ("0", "20 MHz (Recommended — Least Interference)"),
                ("2", "20/40 MHz (Auto)"),
                ("1", "40 MHz")
            ]
        }
    }

    var body: some View {
        ResponsiveScrollView { width in
            let pad: CGFloat = width < 640 ? 14 : (width >= 1240 ? 24 : 20)

            VStack(alignment: .leading, spacing: 18) {
                if !appState.isLoggedIn {
                    ContentUnavailableView {
                        Label("Router Login Needed", systemImage: "wifi.router")
                    } description: {
                        Text("Log in to your Nokia router to view or safely adjust 2.4 GHz and 5 GHz Wi-Fi settings.")
                    } actions: {
                        Button("Connect Router") { appState.showLoginSheet = true }
                            .buttonStyle(.borderedProminent)
                    }
                    .frame(maxWidth: .infinity, minHeight: 280)
                } else {
                    headerView(width: width)

                    if let err = appState.errorBanner {
                        BannerCard(text: err, style: .error, actionLabel: "View Logs", onAction: {
                            appState.selectedTab = .history
                        }, onDismiss: {
                            appState.errorBanner = nil
                        })
                    } else if let msg = appState.statusBanner {
                        BannerCard(text: msg, style: .success, onDismiss: { appState.statusBanner = nil })
                    }

                    let primaryPanel = Group {
                        if let settings = currentSettings {
                            editorForm(settings: settings, width: width)
                        } else if appState.isRefreshing {
                            ModernCard {
                                Label("Loading Settings", systemImage: "wifi.router")
                                    .font(.headline)
                            } content: {
                                HStack(spacing: 12) {
                                    ProgressView().controlSize(.small)
                                    Text("Loading \(local.selectedBand.rawValue) settings from router...")
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                }
                                .padding(.vertical, 6)
                            }
                        } else {
                            ModernCard {
                                Label("\(local.selectedBand.rawValue) Unavailable", systemImage: "exclamationmark.triangle")
                                    .font(.headline)
                            } content: {
                                VStack(alignment: .leading, spacing: 10) {
                                    Text("Check History & Logs for the exact router response or retry syncing.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    HStack {
                                        Button("Retry Sync") {
                                            Task { await appState.refreshRouterOnly() }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        Button("Open Diagnostics") {
                                            appState.selectedTab = .history
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if width >= 1120 {
                        Grid(alignment: .topLeading, horizontalSpacing: 16, verticalSpacing: 16) {
                            GridRow {
                                primaryPanel
                                snapshotsSection
                            }
                        }
                    } else {
                        primaryPanel
                        snapshotsSection
                    }
                }
            }
            .padding(pad)
        }
        .navigationTitle("Safe Wi-Fi Controls")
        .task(id: local.selectedBand) {
            await syncDraftAsync()
        }
        .onChange(of: appState.routerBundle?.fetchedAt) { _, _ in
            Task { @MainActor in
                await syncDraftAsync()
            }
        }
        .confirmationDialog(
            "Apply Wi-Fi Changes to \(local.selectedBand.rawValue)?",
            isPresented: $local.showApplyConfirm,
            titleVisibility: .visible
        ) {
            Button("Save Snapshot & Apply Changes") {
                if let draft = local.draft {
                    Task {
                        await appState.applyWiFiDraft(draft, reason: "User edited \(local.selectedBand.rawValue) in HomeWiFi")
                    }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("A backup snapshot of your current settings will be saved automatically first. Your Wi-Fi may pause for 5–10 seconds while the router applies the update.")
        }
        .confirmationDialog(
            "Restore Saved Wi-Fi Snapshot?",
            isPresented: Binding(
                get: { local.snapshotToRestore != nil },
                set: { if !$0 { local.snapshotToRestore = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Restore Snapshot") {
                if let snap = local.snapshotToRestore {
                    local.snapshotToRestore = nil
                    Task { await appState.restoreSnapshot(snap) }
                }
            }
            Button("Cancel", role: .cancel) { local.snapshotToRestore = nil }
        } message: {
            if let snap = local.snapshotToRestore {
                Text("Restores \(snap.band.rawValue) to Channel \(snap.channel) at \(snap.timestamp.formatted()). Your Wi-Fi name and password remain unchanged.")
            }
        }
    }

    private func headerView(width: CGFloat) -> some View {
        AdaptiveHeader(isCompact: width < 680, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Safe Wi-Fi Tuning")
                    .font(.title2.weight(.semibold))
                Text("Adjust radio channel, width, power, and WPA2 cipher while keeping SSID and passphrase intact.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        } trailing: {
            AnimatedSegmentedBar(
                options: WiFiBand.allCases,
                title: { $0.rawValue },
                selection: bandSelectionBinding
            )
        }
    }

    private func editorForm(settings: WiFiBandSettings, width: CGFloat) -> some View {
        let bindingDraft = Binding<WiFiBandDraft>(
            get: { local.draft ?? WiFiBandDraft(from: settings) },
            set: { next in
                DispatchQueue.main.async { local.draft = next }
            }
        )

        return ModernCard {
            AdaptiveHeader(isCompact: width < 560, spacing: 8) {
                Label("\(settings.band.rawValue) — \(settings.ssid)", systemImage: "slider.horizontal.3")
                    .font(.headline)
            } trailing: {
                StatusPill(
                    text: "Live: Ch \(settings.currentChannelInUse) · \(settings.bandwidthDisplay)",
                    color: .blue
                )
            }
        } content: {
            Form {
                Toggle("Enable \(settings.band.rawValue) Wi-Fi Radio", isOn: bindingDraft.enabled)

                Picker("Channel", selection: bindingDraft.channel) {
                    ForEach(channelOptions, id: \.self) { ch in
                        Text(channelLabel(ch)).tag(ch)
                    }
                }

                Picker("Channel Width", selection: bindingDraft.bandwidthCode) {
                    ForEach(bandwidthOptions, id: \.code) { opt in
                        Text(opt.label).tag(opt.code)
                    }
                }

                Picker("Transmit Power", selection: bindingDraft.transmitPower) {
                    Text("100% (Full Range — Recommended)").tag("100")
                    Text("75%").tag("75")
                    Text("50%").tag("50")
                    Text("25%").tag("25")
                }

                Toggle("WMM (Wi-Fi Multimedia QoS)", isOn: bindingDraft.wmmEnabled)

                Toggle("AP / Client Isolation (Blocks TV Casting & Device-to-Device LAN)", isOn: bindingDraft.isolationEnabled)
                if bindingDraft.isolationEnabled.wrappedValue {
                    Text("When ON, Wi-Fi devices cannot reach smart TVs, AirPlay speakers, or printers on the same network. Turn OFF for home TV casting.")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }

                Picker("Security Mode (Safe Modes Only)", selection: bindingDraft.securityProfile) {
                    ForEach(SafeSecurityProfile.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
            }
            .formStyle(.grouped)

            AdaptiveHeader(isCompact: width < 520, spacing: 10) {
                Button("Reset Form") {
                    local.draft = WiFiBandDraft(from: settings)
                }
                .disabled(!hasPendingChanges(against: settings))
            } trailing: {
                HStack(spacing: 10) {
                    if appState.isApplyingSettings {
                        ProgressView().controlSize(.small)
                        Text("Applying & waiting for Wi-Fi...")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Button("Save Snapshot & Apply") {
                        local.showApplyConfirm = true
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(appState.isApplyingSettings || !hasPendingChanges(against: settings))
                }
            }
        }
    }

    private var snapshotsSection: some View {
        ModernCard {
            Label("Automatic Backup Snapshots (1-Click Undo)", systemImage: "arrow.uturn.backward.circle")
                .font(.headline)
        } content: {
            Text("Saved automatically before each Wi-Fi edit (without passphrases) for 1-click rollback.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if appState.snapshots.isEmpty {
                Text("No snapshots recorded yet.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                ForEach(appState.snapshots.prefix(8)) { snap in
                    HoverHighlightRow {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(snap.band.rawValue) · Channel \(snap.channel) · \(snap.bandwidthDisplay) · Power \(snap.transmitPower)%")
                                    .font(.callout.weight(.medium))
                                Text("\(snap.timestamp.formatted(date: .abbreviated, time: .shortened)) — \(snap.reason)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Restore") {
                                local.snapshotToRestore = snap
                            }
                            .disabled(appState.isApplyingSettings)
                        }
                    }
                }
            }
        }
    }

    private func channelLabel(_ ch: String) -> String {
        if local.selectedBand == .band24GHz {
            if ch == "1" || ch == "6" || ch == "11" {
                return "Channel \(ch) (Non-overlapping — Best)"
            }
        } else if ch == "36" || ch == "40" || ch == "44" || ch == "48" {
            return "Channel \(ch) (Non-DFS — Instant Connect)"
        }
        return ch == "Auto" ? "Auto" : "Channel \(ch)"
    }

    @MainActor
    private func syncDraftAsync() async {
        await Task.yield()
        if let settings = currentSettings {
            local.draft = WiFiBandDraft(from: settings)
        }
    }

    private func hasPendingChanges(against settings: WiFiBandSettings) -> Bool {
        guard let draft = local.draft else { return false }
        return draft != WiFiBandDraft(from: settings)
    }
}
