import Combine
import CoreLocation
import Foundation
import UserNotifications

enum DashboardTab: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case devices = "Devices"
    case security = "Security & DNS"
    case wifiControls = "Wi-Fi Controls"
    case neighbors = "Neighbor Channels"
    case history = "History & Logs"

    var id: String { rawValue }

    var symbolName: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.67percent"
        case .devices: return "laptopcomputer.and.iphone"
        case .security: return "shield.lefthalf.filled"
        case .wifiControls: return "wifi.router"
        case .neighbors: return "chart.bar.xaxis"
        case .history: return "clock.arrow.circlepath"
        }
    }
}

enum RouterConnectionPhase: Equatable {
    case disconnected
    case connecting
    case synced
    case partial(Int, Int)
    case syncFailed(String)

    var sidebarLabel: String {
        switch self {
        case .disconnected: return "Universal Mac Mode"
        case .connecting: return "Connecting..."
        case .synced: return "Router Synced"
        case .partial(let ok, let total): return "Synced (\(ok)/\(total) OK)"
        case .syncFailed: return "Session Active · Retry"
        }
    }
}

@MainActor
final class AppState: ObservableObject {
    @Published var selectedTab: DashboardTab = .overview
    @Published var requestedSecuritySubTab: String?
    @Published var demoScrollToDoctor: Bool = false

    @Published var macWiFi: MacWiFiStatus = WiFiInspector.currentStatus()
    @Published var gatewayIP: String?
    @Published var isVPNActive: Bool = false
    @Published var gatewayPing: PingResult?
    @Published var internetPing: PingResult?

    @Published var routerBundle: DashboardBundle?
    @Published var discoveredLANDevices: [MergedNetworkDevice] = []
    @Published var securityAudit: SecurityAuditReport?
    @Published var neighbors: [NeighborNetwork] = []
    @Published var speedHistory: [SpeedTestRecord] = LocalDatabase.shared.loadSpeedHistory()
    @Published var snapshots: [WiFiConfigSnapshot] = LocalDatabase.shared.loadSnapshots()
    @Published var auditLog: [AuditEntry] = LocalDatabase.shared.loadAuditLog()
    @Published var diagnosticLogs: [DiagnosticLogEntry] = DiagnosticsLogger.shared.loadRecent()
    @Published var nicknames: [String: DeviceNicknameRecord] = LocalDatabase.shared.loadNicknames()

    @Published var dnsCredentials: DNSProviderCredentials? = KeychainStore.loadDNS()
    @Published var dnsBundle: DNSProtectionBundle?
    @Published var isLoadingDNS: Bool = false
    @Published var dnsError: String?

    @Published var isLoggedIn: Bool = false
    @Published var connectionPhase: RouterConnectionPhase = .disconnected
    @Published var showLoginSheet: Bool = false
    @Published var isRefreshing: Bool = false
    @Published var isScanningLAN: Bool = false
    @Published var isAuditingSecurity: Bool = false
    @Published var isRunningSpeedTest: Bool = false
    @Published var isScanningNeighbors: Bool = false
    @Published var isApplyingSettings: Bool = false

    @Published var statusBanner: String?
    @Published var errorBanner: String?

    @Published var locationStatus: CLAuthorizationStatus = LocationPermissionManager.shared.status
    @Published var throughputHistory: [ThroughputSample] = []
    @Published var currentRxBytesPerSec: Double = 0
    @Published var currentTxBytesPerSec: Double = 0
    @Published var heartbeatHistory: [HeartbeatSample] = []
    @Published var doctorReport: WiFiDoctorReport?
    @Published var dnsBenchmarks: [DNSBenchmarkResult] = []
    @Published var isBenchmarkingDNS: Bool = false
    @Published var detectedRouterKind: DetectedRouterKind = .generic
    @Published var isDemoMode: Bool = false
    @Published var notifyNewDevices: Bool = UserDefaults.standard.bool(forKey: "notifyNewDevices")

    @Published var savedHost: String = "192.168.1.254"
    @Published var savedUsername: String = ""

    private let routerClient: RouterClient
    private let dnsClient = DNSProtectionClient()
    private var hasBootstrapped = false
    private var autoRefreshTask: Task<Void, Never>?
    private var liveTelemetryTask: Task<Void, Never>?
    private var activeSilentSyncTask: Task<Void, Never>?
    private var sessionEpoch: Int = 0
    private var prevInterfaceBytes: InterfaceByteSnapshot?
    private var knownUnrecognizedMACs = Set<String>()
    private var telemetryTickCount = 0

    private var locationCancellable: AnyCancellable?

    init(routerClient: RouterClient = RouterClient()) {
        self.routerClient = routerClient
        self.locationCancellable = LocationPermissionManager.shared.$status
            .receive(on: RunLoop.main)
            .sink { [weak self] newStatus in
                self?.locationStatus = newStatus
            }
        LocationPermissionManager.shared.onAuthorized = { [weak self] in
            guard let self else { return }
            Task { @MainActor in
                await self.refreshMacOnly()
                await self.scanNeighbors()
            }
        }
    }

    var isLocationAuthorized: Bool {
        locationStatus == .authorized || locationStatus == .authorizedAlways
    }

    func requestLocationPermission() {
        LocationPermissionManager.shared.requestOrOpenSettings()
    }

    func handleAppBecameActive() async {
        guard !isDemoMode else { return }
        let wasAuthorized = isLocationAuthorized
        LocationPermissionManager.shared.refreshStatus()
        locationStatus = LocationPermissionManager.shared.status
        if isLocationAuthorized && !wasAuthorized {
            await refreshMacOnly()
            await scanNeighbors()
        }
    }

    func recomputeDoctor() {
        doctorReport = WiFiDoctor.analyze(
            macWiFi: macWiFi,
            gatewayPing: gatewayPing,
            internetPing: internetPing,
            latestSpeed: speedHistory.first,
            neighbors: neighbors,
            dnsBenchmarks: dnsBenchmarks,
            isVPNActive: isVPNActive
        )
    }

    func toggleNewDeviceNotifications(_ enabled: Bool) {
        notifyNewDevices = enabled
        UserDefaults.standard.set(enabled, forKey: "notifyNewDevices")
        if enabled && Bundle.main.bundleURL.pathExtension == "app" {
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
    }

    private func notifyIfNewUnrecognizedDevices(_ devices: [MergedNetworkDevice]) {
        let current = Set(devices.filter { $0.isActive && $0.isUnrecognized }.map(\.mac))
        if knownUnrecognizedMACs.isEmpty {
            knownUnrecognizedMACs = current
            return
        }
        let newlyJoined = devices.filter { current.subtracting(knownUnrecognizedMACs).contains($0.mac) }
        knownUnrecognizedMACs.formUnion(current)
        guard notifyNewDevices, !newlyJoined.isEmpty, Bundle.main.bundleURL.pathExtension == "app" else { return }
        for dev in newlyJoined.prefix(3) {
            let content = UNMutableNotificationContent()
            content.title = "New Device on Your Wi-Fi"
            content.body = "\(dev.displayName) (\(dev.ipAddress)) joined your network."
            content.sound = .default
            let req = UNNotificationRequest(identifier: "new-dev-\(dev.mac)", content: content, trigger: nil)
            UNUserNotificationCenter.current().add(req)
        }
    }

    private func startLiveTelemetryLoop() {
        liveTelemetryTask?.cancel()
        prevInterfaceBytes = NetworkTelemetryReader.readInterfaceBytes(preferredInterface: macWiFi.interfaceName)
        liveTelemetryTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                guard !Task.isCancelled, let self else { break }
                self.telemetryTickCount += 1

                if self.isDemoMode {
                    let phase = Double(self.telemetryTickCount) * 0.65
                    let rx = max(420_000, 6_400_000 + sin(phase) * 4_100_000)
                    let tx = max(140_000, 1_500_000 + cos(phase * 0.8) * 850_000)
                    self.currentRxBytesPerSec = rx
                    self.currentTxBytesPerSec = tx
                    self.throughputHistory.append(ThroughputSample(rxBytesPerSec: rx, txBytesPerSec: tx))
                    if self.throughputHistory.count > 30 { self.throughputHistory.removeFirst(self.throughputHistory.count - 30) }
                    if self.telemetryTickCount % 2 == 0 {
                        let gw = 3.5 + abs(sin(phase)) * 1.6
                        let net = 10.8 + abs(cos(phase * 0.7)) * 2.8
                        self.heartbeatHistory.append(HeartbeatSample(gatewayMs: gw, internetMs: net))
                        if self.heartbeatHistory.count > 30 { self.heartbeatHistory.removeFirst(self.heartbeatHistory.count - 30) }
                    }
                    continue
                }

                if let nextBytes = NetworkTelemetryReader.readInterfaceBytes(preferredInterface: self.macWiFi.interfaceName) {
                    if let prev = self.prevInterfaceBytes,
                       let sample = NetworkTelemetryReader.computeRate(previous: prev, current: nextBytes) {
                        self.currentRxBytesPerSec = sample.rxBytesPerSec
                        self.currentTxBytesPerSec = sample.txBytesPerSec
                        self.throughputHistory.append(sample)
                        if self.throughputHistory.count > 30 {
                            self.throughputHistory.removeFirst(self.throughputHistory.count - 30)
                        }
                    }
                    self.prevInterfaceBytes = nextBytes
                }

                if self.telemetryTickCount % 2 == 0, !self.isRunningSpeedTest {
                    let gwTarget = self.gatewayIP ?? self.savedHost
                    async let gwMs = GatewayProbe.pingSingleMs(host: gwTarget)
                    async let netMs = GatewayProbe.pingSingleMs(host: "1.1.1.1")
                    let hb = HeartbeatSample(gatewayMs: await gwMs, internetMs: await netMs)
                    self.heartbeatHistory.append(hb)
                    if self.heartbeatHistory.count > 30 {
                        self.heartbeatHistory.removeFirst(self.heartbeatHistory.count - 30)
                    }
                }
            }
        }
    }

    func enableDemoMode() {
        autoRefreshTask?.cancel()
        sessionEpoch += 1
        let demo = DemoDataFactory.build()
        isDemoMode = true
        macWiFi = demo.macWiFi
        gatewayIP = demo.gatewayIP
        isVPNActive = false
        gatewayPing = demo.gatewayPing
        internetPing = demo.internetPing
        throughputHistory = demo.throughputHistory
        currentRxBytesPerSec = demo.throughputHistory.last?.rxBytesPerSec ?? 0
        currentTxBytesPerSec = demo.throughputHistory.last?.txBytesPerSec ?? 0
        heartbeatHistory = demo.heartbeatHistory
        speedHistory = demo.speedHistory
        routerBundle = demo.routerBundle
        neighbors = demo.neighbors
        dnsCredentials = DNSProviderCredentials(provider: .nextdns, endpointOrProfile: "demo-profile", username: "", secret: "demo-only")
        dnsBundle = demo.dnsBundle
        dnsBenchmarks = demo.dnsBenchmarks
        securityAudit = demo.securityAudit
        snapshots = demo.snapshots
        auditLog = demo.auditLog
        diagnosticLogs = demo.diagnosticLogs
        isLoggedIn = true
        savedHost = "192.168.1.1"
        connectionPhase = .synced
        detectedRouterKind = .nokiaGPON
        errorBanner = nil
        statusBanner = "Demo Showcase Mode active — synthetic network data (zero real credentials or LAN IPs)."
        recomputeDoctor()
        startLiveTelemetryLoop()
    }

    func exitDemoMode() async {
        isDemoMode = false
        hasBootstrapped = false
        routerBundle = nil
        dnsBundle = nil
        dnsCredentials = KeychainStore.loadDNS()
        discoveredLANDevices = []
        throughputHistory = []
        heartbeatHistory = []
        dnsBenchmarks = []
        speedHistory = LocalDatabase.shared.loadSpeedHistory()
        snapshots = LocalDatabase.shared.loadSnapshots()
        auditLog = LocalDatabase.shared.loadAuditLog()
        diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
        isLoggedIn = false
        connectionPhase = .disconnected
        statusBanner = nil
        errorBanner = nil
        await bootstrap()
    }

    func runDNSBenchmark() async {
        guard !isBenchmarkingDNS else { return }
        isBenchmarkingDNS = true
        defer { isBenchmarkingDNS = false }

        if isDemoMode {
            try? await Task.sleep(nanoseconds: 450_000_000)
            dnsBenchmarks = DemoDataFactory.build().dnsBenchmarks
            recomputeDoctor()
            return
        }

        let gw = gatewayIP
        let results = await Task.detached(priority: .userInitiated) {
            await DNSBenchmarkRunner.runAll(gatewayIP: gw)
        }.value
        dnsBenchmarks = results
        recomputeDoctor()
    }

    var effectiveDevices: [MergedNetworkDevice] {
        if let bundle = routerBundle, !bundle.devices.isEmpty {
            return bundle.devices
        }
        return discoveredLANDevices
    }

    var unrecognizedActiveCount: Int {
        effectiveDevices.filter { $0.isActive && $0.isUnrecognized }.count
    }

    func bootstrap() async {
        guard !hasBootstrapped else { return }
        hasBootstrapped = true

        if ProcessInfo.processInfo.arguments.contains("--demo") {
            enableDemoMode()
            let args = ProcessInfo.processInfo.arguments
            if let idx = args.firstIndex(of: "--tab"), idx + 1 < args.count {
                switch args[idx + 1].lowercased() {
                case "overview": selectedTab = .overview
                case "devices": selectedTab = .devices
                case "security": selectedTab = .security
                case "wificontrols", "wifi": selectedTab = .wifiControls
                case "neighbors": selectedTab = .neighbors
                case "history": selectedTab = .history
                default: break
                }
            }
            return
        }

        if let dnsCreds = dnsCredentials {
            await dnsClient.setCredentials(dnsCreds)
        }

        await refreshMacAndPings()
        await scanNeighbors()
        await scanLocalLAN()
        if let gw = gatewayIP {
            detectedRouterKind = await RouterDetector.probeGateway(host: gw)
        }

        if let creds = KeychainStore.load() {
            savedHost = creds.routerHost
            savedUsername = creds.username
            connectionPhase = .connecting
            let epoch = sessionEpoch
            do {
                try await routerClient.login(credentials: creds)
                guard epoch == sessionEpoch else { return }
                isLoggedIn = true
                await refreshRouterOnly()
            } catch {
                guard epoch == sessionEpoch else { return }
                isLoggedIn = false
                connectionPhase = .disconnected
                diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
                errorBanner = "Saved router login unavailable on this network; running Universal Mac & LAN Discovery mode."
            }
        } else if let gw = gatewayIP, !gw.isEmpty {
            savedHost = gw
        }

        if dnsCredentials != nil {
            await refreshDNSProtection()
        }
        securityAudit = NokiaSecurityParser.buildReport(bundle: routerBundle, dnsConnected: dnsCredentials != nil, pages: [])
        recomputeDoctor()
        startAutoRefreshLoop()
        startLiveTelemetryLoop()
    }

    private func startAutoRefreshLoop() {
        autoRefreshTask?.cancel()
        autoRefreshTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 30_000_000_000)
                guard !Task.isCancelled, let self else { break }
                if !self.isApplyingSettings && !self.isRunningSpeedTest && !self.isRefreshing && !self.isAuditingSecurity {
                    await self.refreshMacOnly()
                    if self.isLoggedIn && self.routerBundle != nil && !self.isRunningSpeedTest {
                        let task = Task { @MainActor in
                            await self.refreshRouterOnly(silent: true)
                        }
                        self.activeSilentSyncTask = task
                        await task.value
                        self.activeSilentSyncTask = nil
                    } else if !self.isLoggedIn && !self.isRunningSpeedTest {
                        await self.scanLocalLAN()
                    }
                }
            }
        }
    }

    func refreshMacOnly() async {
        LocationPermissionManager.shared.refreshStatus()
        macWiFi = WiFiInspector.currentStatus()
        gatewayIP = await GatewayProbe.defaultGateway()
        isVPNActive = await GatewayProbe.isVPNActive()
    }

    func refreshMacAndPings() async {
        await refreshMacOnly()
        let gwTarget = gatewayIP ?? savedHost
        async let gwPing = GatewayProbe.ping(host: gwTarget, count: 4)
        async let netPing = GatewayProbe.ping(host: "1.1.1.1", count: 4)
        gatewayPing = await gwPing
        internetPing = await netPing
    }

    func scanLocalLAN() async {
        guard !isScanningLAN else { return }
        isScanningLAN = true
        defer { isScanningLAN = false }

        let gw = gatewayIP
        let currentBand = macWiFi.band
        let discovered = await Task.detached(priority: .userInitiated) {
            await LocalLANScanner.scanCurrentSubnet(gatewayIP: gw)
        }.value

        let merged = buildMergedLANDevices(from: discovered, macBand: currentBand)
        discoveredLANDevices = merged
        notifyIfNewUnrecognizedDevices(merged)
    }

    private func buildMergedLANDevices(from hosts: [DiscoveredLANHost], macBand: String) -> [MergedNetworkDevice] {
        hosts.map { host in
            let rec = nicknames[host.mac]
            let vendor = MacVendorLookup.vendor(for: host.mac, hostname: host.hostname)
            let bandLabel = host.isSelfMac ? (macBand == "Unknown" ? "This Mac" : macBand) : (host.isGateway ? "Router" : "Local LAN")
            return MergedNetworkDevice(
                id: host.mac,
                mac: host.mac,
                ipAddress: host.ipAddress,
                hostname: host.hostname,
                vendor: vendor,
                nickname: rec?.nickname ?? (host.isSelfMac ? "This Mac" : ""),
                notes: rec?.notes ?? "",
                isTrusted: rec?.isTrusted ?? (host.isSelfMac || host.isGateway),
                isPrivateMAC: MacVendorLookup.isPrivateRandomizedMAC(host.mac),
                isActive: true,
                band: bandLabel,
                ssid: "",
                signalDbm: host.isSelfMac && macWiFi.isConnected ? macWiFi.rssi : nil,
                downlinkMbps: host.isSelfMac && macWiFi.isConnected ? macWiFi.transmitRateMbps : nil,
                uplinkMbps: nil,
                operatingStandard: host.isSelfMac && macWiFi.isConnected ? macWiFi.phyMode : nil,
                connectedSeconds: nil,
                leaseRemainingSeconds: nil
            )
        }
        .sorted { a, b in
            if a.isUnrecognized != b.isUnrecognized { return a.isUnrecognized && !b.isUnrecognized }
            return a.ipAddress.compare(b.ipAddress, options: .numeric) == .orderedAscending
        }
    }

    func refreshAll() async {
        if isDemoMode { statusBanner = "Refreshed Demo Showcase telemetry."; return }
        guard !isRefreshing else { return }
        isRefreshing = true
        errorBanner = nil
        defer { isRefreshing = false }

        await refreshMacAndPings()
        if isLoggedIn {
            await refreshRouterOnly()
        } else {
            await scanLocalLAN()
        }
        if dnsCredentials != nil {
            await refreshDNSProtection()
        }
        recomputeDoctor()
    }

    func refreshRouterOnly(silent: Bool = false, forceProbeStaInfo: Bool = false) async {
        if !silent { isRefreshing = true }
        defer { if !silent { isRefreshing = false } }

        let epoch = sessionEpoch
        do {
            let bundle = try await routerClient.fetchDashboard(nicknames: nicknames, forceProbeStaInfo: forceProbeStaInfo)
            guard epoch == sessionEpoch, !Task.isCancelled else { return }
            routerBundle = bundle
            notifyIfNewUnrecognizedDevices(bundle.devices)
            recomputeDoctor()
            diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
            let okCount = bundle.endpointHealth.filter { $0.status == .ok }.count
            let total = bundle.endpointHealth.count
            if okCount == total {
                connectionPhase = .synced
                errorBanner = nil
                if !silent {
                    statusBanner = "Synced with router at \(DateFormatter.localizedString(from: bundle.fetchedAt, dateStyle: .none, timeStyle: .medium))."
                }
            } else {
                connectionPhase = .partial(okCount, total)
                if !silent {
                    statusBanner = "Synced \(okCount)/\(total) router modules (LAN device table active)."
                }
            }
        } catch {
            guard epoch == sessionEpoch, !Task.isCancelled else { return }
            diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
            connectionPhase = .syncFailed(error.localizedDescription)
            if !silent {
                errorBanner = error.localizedDescription
            }
        }
    }

    func login(host: String, username: String, password: String, saveInKeychain: Bool) async {
        sessionEpoch += 1
        let epoch = sessionEpoch
        errorBanner = nil
        statusBanner = nil
        connectionPhase = .connecting
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let creds = RouterCredentials(routerHost: cleanHost, username: cleanUser, password: password)

        do {
            try await routerClient.login(credentials: creds)
            guard epoch == sessionEpoch else { return }
            if saveInKeychain {
                try KeychainStore.save(creds)
            }
            savedHost = cleanHost
            savedUsername = cleanUser
            isLoggedIn = true
            showLoginSheet = false
            LocalDatabase.shared.appendAudit(
                action: "Router Login",
                details: "Connected to \(cleanHost) as \(cleanUser)",
                succeeded: true
            )
            auditLog = LocalDatabase.shared.loadAuditLog()
            diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
            await refreshRouterOnly()
            await runSecurityAudit()
        } catch {
            guard epoch == sessionEpoch else { return }
            connectionPhase = .disconnected
            errorBanner = error.localizedDescription
            LocalDatabase.shared.appendAudit(
                action: "Router Login",
                details: "Failed login to \(cleanHost): \(error.localizedDescription)",
                succeeded: false
            )
            auditLog = LocalDatabase.shared.loadAuditLog()
            diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
        }
    }

    func logout(forgetKeychain: Bool) async {
        sessionEpoch += 1
        await routerClient.clearSession()
        if forgetKeychain {
            KeychainStore.delete()
            savedUsername = ""
        }
        isLoggedIn = false
        connectionPhase = .disconnected
        routerBundle = nil
        await scanLocalLAN()
        securityAudit = NokiaSecurityParser.buildReport(bundle: nil, dnsConnected: dnsCredentials != nil, pages: [])
        statusBanner = forgetKeychain ? "Logged out and removed saved router login from Keychain." : "Switched to Universal Mac Mode."
    }

    func runSpeedTest(quickMode: Bool = false) async {
        guard !isRunningSpeedTest else { return }
        isRunningSpeedTest = true

        autoRefreshTask?.cancel()
        activeSilentSyncTask?.cancel()
        activeSilentSyncTask = nil

        errorBanner = nil
        statusBanner = quickMode ? "Running quick speed test (8s)..." : "Running Apple networkQuality speed test..."
        defer {
            isRunningSpeedTest = false
            startAutoRefreshLoop()
        }

        let currentBand = macWiFi.isConnected ? "\(macWiFi.band) (Ch \(macWiFi.channel))" : "Disconnected"
        do {
            let record = try await SpeedTestRunner.run(bandLabel: currentBand, quickMode: quickMode)
            LocalDatabase.shared.appendSpeedRecord(record)
            speedHistory = LocalDatabase.shared.loadSpeedHistory()
            DiagnosticsLogger.shared.record(
                level: .info,
                category: "SpeedTest",
                message: String(format: "Completed on %@: %.1f Mbps down / %.1f Mbps up (%.0f ms, %.0f RPM)", currentBand, record.downloadMbps, record.uploadMbps, record.idleLatencyMs, record.responsivenessRPM)
            )
            diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
            statusBanner = String(
                format: "Speed test done: %.1f Mbps down / %.1f Mbps up (%.0f ms ping)",
                record.downloadMbps,
                record.uploadMbps,
                record.idleLatencyMs
            )
            await refreshMacAndPings()
        } catch {
            DiagnosticsLogger.shared.record(
                level: .error,
                category: "SpeedTest",
                message: "Speed test failed",
                reason: error.localizedDescription
            )
            diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
            errorBanner = error.localizedDescription
        }
    }

    func scanNeighbors() async {
        guard !isScanningNeighbors else { return }
        isScanningNeighbors = true
        defer { isScanningNeighbors = false }

        let scanned = await Task.detached(priority: .userInitiated) {
            WiFiInspector.scanNeighbors()
        }.value
        neighbors = scanned
        recomputeDoctor()
    }

    // MARK: - Device Trust & Nicknames

    func saveNickname(for mac: String, nickname: String, notes: String, isTrusted: Bool = true) {
        if isDemoMode {
            nicknames[mac] = DeviceNicknameRecord(mac: mac, nickname: nickname, notes: notes, isTrusted: isTrusted, firstSeen: Date(), lastSeen: Date())
            reapplyNicknamesInDeviceLists()
            return
        }
        LocalDatabase.shared.saveNickname(mac: mac, nickname: nickname, notes: notes, isTrusted: isTrusted)
        nicknames = LocalDatabase.shared.loadNicknames()
        reapplyNicknamesInDeviceLists()
    }

    func trustAllActiveDevices() {
        if isDemoMode {
            for dev in effectiveDevices where dev.isActive {
                nicknames[dev.mac] = DeviceNicknameRecord(mac: dev.mac, nickname: dev.nickname, notes: dev.notes, isTrusted: true, firstSeen: Date(), lastSeen: Date())
            }
            reapplyNicknamesInDeviceLists()
            statusBanner = "Marked all active demo devices as Trusted."
            return
        }
        let activeMacs = effectiveDevices.filter(\.isActive).map(\.mac)
        guard !activeMacs.isEmpty else { return }
        LocalDatabase.shared.trustDevices(macs: activeMacs)
        nicknames = LocalDatabase.shared.loadNicknames()
        reapplyNicknamesInDeviceLists()
        statusBanner = "Marked \(activeMacs.count) currently active devices as Trusted."
    }

    private func applyNicknames(to list: [MergedNetworkDevice]) -> [MergedNetworkDevice] {
        list.map { dev in
            let rec = nicknames[dev.id]
            return MergedNetworkDevice(
                id: dev.id,
                mac: dev.mac,
                ipAddress: dev.ipAddress,
                hostname: dev.hostname,
                vendor: dev.vendor,
                nickname: rec?.nickname ?? dev.nickname,
                notes: rec?.notes ?? dev.notes,
                isTrusted: rec?.isTrusted ?? dev.isTrusted,
                isPrivateMAC: dev.isPrivateMAC,
                isActive: dev.isActive,
                band: dev.band,
                ssid: dev.ssid,
                signalDbm: dev.signalDbm,
                downlinkMbps: dev.downlinkMbps,
                uplinkMbps: dev.uplinkMbps,
                operatingStandard: dev.operatingStandard,
                connectedSeconds: dev.connectedSeconds,
                leaseRemainingSeconds: dev.leaseRemainingSeconds
            )
        }
    }

    private func reapplyNicknamesInDeviceLists() {
        if let bundle = routerBundle {
            routerBundle = DashboardBundle(
                deviceInfo: bundle.deviceInfo,
                wanStatus: bundle.wanStatus,
                band24: bundle.band24,
                band5: bundle.band5,
                devices: applyNicknames(to: bundle.devices),
                endpointHealth: bundle.endpointHealth,
                warnings: bundle.warnings,
                fetchedAt: bundle.fetchedAt
            )
        }
        if !discoveredLANDevices.isEmpty {
            discoveredLANDevices = applyNicknames(to: discoveredLANDevices)
        }
    }

    // MARK: - Router Security Audit & DNS Site Monitor

    func runSecurityAudit() async {
        guard !isAuditingSecurity else { return }
        isAuditingSecurity = true
        defer { isAuditingSecurity = false }

        let report = await routerClient.fetchSecurityAudit(
            bundle: routerBundle,
            dnsConnected: dnsCredentials != nil
        )
        securityAudit = report
        diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
    }

    func connectDNSProtection(creds: DNSProviderCredentials, saveInKeychain: Bool) async {
        isLoadingDNS = true
        dnsError = nil
        defer { isLoadingDNS = false }

        await dnsClient.setCredentials(creds)
        do {
            let bundle = try await dnsClient.fetchBundle(knownDevices: effectiveDevices)
            if saveInKeychain {
                try KeychainStore.saveDNS(creds)
            }
            dnsCredentials = creds
            dnsBundle = bundle
            LocalDatabase.shared.appendAudit(
                action: "Connected \(creds.provider.rawValue)",
                details: "Enabled live DNS query logs & HTTPS site blocking",
                succeeded: true
            )
            auditLog = LocalDatabase.shared.loadAuditLog()
            await runSecurityAudit()
        } catch {
            await dnsClient.setCredentials(dnsCredentials)
            dnsError = error.localizedDescription
        }
    }

    func disconnectDNSProtection(forgetKeychain: Bool) async {
        if forgetKeychain {
            KeychainStore.deleteDNS()
        }
        dnsCredentials = nil
        dnsBundle = nil
        dnsError = nil
        await dnsClient.setCredentials(nil)
        await runSecurityAudit()
    }

    func refreshDNSProtection() async {
        guard dnsCredentials != nil, !isLoadingDNS else { return }
        isLoadingDNS = true
        dnsError = nil
        defer { isLoadingDNS = false }

        do {
            dnsBundle = try await dnsClient.fetchBundle(knownDevices: effectiveDevices)
        } catch {
            dnsError = error.localizedDescription
        }
    }

    func blockDomain(_ domain: String) async {
        if isDemoMode, let cur = dnsBundle {
            let clean = domain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
            var domains = cur.blockedDomains.filter { $0.domain != clean }
            domains.insert(DNSBlockedDomainEntry(id: clean, domain: clean, active: true), at: 0)
            dnsBundle = DNSProtectionBundle(provider: cur.provider, queries: cur.queries, blockedDomains: domains, services: cur.services, fetchedAt: Date())
            return
        }
        dnsError = nil
        do {
            try await dnsClient.blockDomain(domain)
            LocalDatabase.shared.appendAudit(action: "Blocked Domain", details: domain, succeeded: true)
            auditLog = LocalDatabase.shared.loadAuditLog()
            await refreshDNSProtection()
        } catch {
            dnsError = error.localizedDescription
        }
    }

    func toggleBlockedDomain(_ domain: String, active: Bool) async {
        dnsError = nil
        do {
            try await dnsClient.setDomainBlocked(domain: domain, active: active)
            await refreshDNSProtection()
        } catch {
            dnsError = error.localizedDescription
        }
    }

    func removeBlockedDomain(_ domain: String) async {
        dnsError = nil
        do {
            try await dnsClient.removeBlockedDomain(domain)
            LocalDatabase.shared.appendAudit(action: "Unblocked Domain", details: domain, succeeded: true)
            auditLog = LocalDatabase.shared.loadAuditLog()
            await refreshDNSProtection()
        } catch {
            dnsError = error.localizedDescription
        }
    }

    func toggleServiceBlock(serviceID: String, blocked: Bool) async {
        if isDemoMode, let cur = dnsBundle {
            let updated = cur.services.map { $0.id == serviceID ? DNSServiceToggle(id: $0.id, name: $0.name, category: $0.category, active: blocked) : $0 }
            dnsBundle = DNSProtectionBundle(provider: cur.provider, queries: cur.queries, blockedDomains: cur.blockedDomains, services: updated, fetchedAt: Date())
            return
        }
        dnsError = nil
        do {
            try await dnsClient.setServiceBlocked(serviceID: serviceID, blocked: blocked)
            LocalDatabase.shared.appendAudit(
                action: blocked ? "Blocked App/Service" : "Allowed App/Service",
                details: serviceID,
                succeeded: true
            )
            auditLog = LocalDatabase.shared.loadAuditLog()
            await refreshDNSProtection()
        } catch {
            dnsError = error.localizedDescription
        }
    }

    // MARK: - Wi-Fi Updates & Snapshots

    func applyWiFiDraft(_ draft: WiFiBandDraft, reason: String) async {
        guard !isApplyingSettings else { return }
        isApplyingSettings = true
        errorBanner = nil
        statusBanner = "Saving \(draft.band.rawValue) settings and verifying reconnection (up to ~15s)..."
        defer { isApplyingSettings = false }

        do {
            let result = try await routerClient.applyWiFiSettings(draft: draft, reason: reason)
            snapshots = LocalDatabase.shared.loadSnapshots()
            auditLog = LocalDatabase.shared.loadAuditLog()
            diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
            await refreshRouterOnly(silent: true)
            await refreshMacAndPings()
            statusBanner = "Applied \(draft.band.rawValue) settings cleanly (Channel \(result.after.autoChannel ? "Auto" : result.after.channel), \(result.after.bandwidthDisplay)). Previous config saved as snapshot."
        } catch {
            snapshots = LocalDatabase.shared.loadSnapshots()
            LocalDatabase.shared.appendAudit(
                action: "Update \(draft.band.rawValue)",
                details: error.localizedDescription,
                succeeded: false
            )
            auditLog = LocalDatabase.shared.loadAuditLog()
            diagnosticLogs = DiagnosticsLogger.shared.loadRecent()
            errorBanner = error.localizedDescription
        }
    }

    func restoreSnapshot(_ snapshot: WiFiConfigSnapshot) async {
        let draft = WiFiBandDraft(from: snapshot)
        await applyWiFiDraft(draft, reason: "Restored snapshot from \(snapshot.timestamp.formatted())")
    }

    func clearDiagnostics() {
        DiagnosticsLogger.shared.clear()
        diagnosticLogs = []
    }

    func buildDiagnosticReportText() -> String {
        var lines: [String] = []
        lines.append("HomeWiFi Diagnostic Report — \(Date().formatted())")
        lines.append("Mac Wi-Fi: connected=\(macWiFi.isConnected), band=\(macWiFi.band), ch=\(macWiFi.channel), width=\(macWiFi.channelWidthMHz)MHz, rssi=\(macWiFi.rssi)dBm, rate=\(Int(macWiFi.transmitRateMbps))Mbps, vpn=\(isVPNActive)")
        if let gw = gatewayPing {
            lines.append("Gateway Ping (\(gw.target)): avg=\(gw.avgMs)ms, jitter=\(gw.jitterMs)ms, loss=\(gw.packetLossPercent)%")
        }
        if let net = internetPing {
            lines.append("Internet Ping (\(net.target)): avg=\(net.avgMs)ms, jitter=\(net.jitterMs)ms, loss=\(net.packetLossPercent)%")
        }
        lines.append("Router Connection: loggedIn=\(isLoggedIn), phase=\(connectionPhase.sidebarLabel), host=\(savedHost)")
        if let health = routerBundle?.endpointHealth {
            lines.append("\nEndpoint Health:")
            for ep in health {
                lines.append("  - [\(ep.status.rawValue)] \(ep.endpoint) (\(ep.durationMs) ms): \(ep.message)")
            }
        }
        lines.append("\nRecent Logs:")
        for entry in diagnosticLogs.prefix(30) {
            lines.append("  [\(entry.timestamp.ISO8601Format())] [\(entry.level.rawValue)] [\(entry.category)] \(entry.message)\(entry.reason.isEmpty ? "" : " | Reason: \(entry.reason)")\(entry.fallbackUsed.map { " | Fallback: \($0)" } ?? "")")
        }
        return lines.joined(separator: "\n")
    }
}
