import AppKit
import Charts
import Combine
import SwiftUI
import UniformTypeIdentifiers

enum SecuritySubTab: String, CaseIterable, Identifiable {
    case audit = "Audit & Router Shield"
    case activity = "Site Activity"
    case blocker = "Site & App Blocker"
    case benchmark = "DNS Speed & Profiles"

    var id: String { rawValue }
}

enum DNSLogStatusFilter: String, CaseIterable, Identifiable {
    case all = "All"
    case blocked = "Blocked"
    case allowed = "Allowed"

    var id: String { rawValue }
}

private struct DomainFrequencyItem: Identifiable {
    let domain: String
    let count: Int
    let blockedCount: Int
    var id: String { domain }
}

private final class SecurityLocalState: ObservableObject {
    @Published var subTab: SecuritySubTab = {
        let args = ProcessInfo.processInfo.arguments
        if let idx = args.firstIndex(of: "--subtab"), idx + 1 < args.count {
            switch args[idx + 1].lowercased() {
            case "activity": return .activity
            case "blocker": return .blocker
            case "benchmark": return .benchmark
            default: return .audit
            }
        }
        return .audit
    }()
    @Published var copiedSchema = false

    // DNS setup draft
    @Published var draftProvider: DNSProviderType = .nextdns
    @Published var draftEndpoint: String = ""
    @Published var draftUsername: String = ""
    @Published var draftSecret: String = ""
    @Published var saveDNSInKeychain: Bool = true

    // Activity filtering
    @Published var querySearch: String = ""
    @Published var selectedDeviceFilter: String = "All Devices"
    @Published var statusFilter: DNSLogStatusFilter = .all

    // Domain blocker input
    @Published var newDomainToBlock: String = ""

    // Encrypted DNS Profile export
    @Published var selectedProfilePreset: EncryptedDNSProfilePreset = .cloudflare
    @Published var customNextDNSID: String = ""
    @Published var exportedProfileNotice: String?
}

struct SecurityView: View {
    @ObservedObject var appState: AppState
    @StateObject private var local = SecurityLocalState()

    private var subTabBinding: Binding<SecuritySubTab> {
        Binding(
            get: { local.subTab },
            set: { next in
                guard next != local.subTab else { return }
                DispatchQueue.main.async {
                    withAnimation(.spring(response: 0.35, dampingFraction: 0.85)) {
                        local.subTab = next
                    }
                }
            }
        )
    }

    private var statusFilterBinding: Binding<DNSLogStatusFilter> {
        Binding(
            get: { local.statusFilter },
            set: { next in
                guard next != local.statusFilter else { return }
                DispatchQueue.main.async {
                    local.statusFilter = next
                }
            }
        )
    }

    var body: some View {
        ResponsiveScrollView { width in
            let pad: CGFloat = width < 640 ? 14 : (width >= 1240 ? 24 : 20)

            VStack(alignment: .leading, spacing: 16) {
                headerBar(width: width)
                postureSummaryCard(width: width)

                if let err = appState.dnsError {
                    BannerCard(text: err, style: .error, onDismiss: {
                        appState.dnsError = nil
                    })
                }

                AnimatedSegmentedBar(
                    options: SecuritySubTab.allCases,
                    title: { $0.rawValue },
                    selection: subTabBinding
                )

                switch local.subTab {
                case .audit:
                    auditSection(width: width)
                case .activity:
                    activitySection(width: width)
                case .blocker:
                    blockerSection(width: width)
                case .benchmark:
                    benchmarkAndProfilesSection(width: width)
                }
            }
            .padding(pad)
        }
        .navigationTitle("Security & DNS Protection")
        .task {
            syncSubTab(appState.requestedSecuritySubTab)
            if appState.securityAudit == nil {
                await appState.runSecurityAudit()
            }
        }
        .onChange(of: appState.requestedSecuritySubTab) { _, next in
            syncSubTab(next)
        }
    }

    private func headerBar(width: CGFloat) -> some View {
        AdaptiveHeader(isCompact: width < 640, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Network Security & Site Protection")
                    .font(.title2.weight(.semibold))
                Text("Router firewall & MAC audit, HTTPS site blocking, and per-device DNS activity")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        } trailing: {
            if appState.isLoggedIn {
                Button {
                    Task { await appState.runSecurityAudit() }
                } label: {
                    Label(appState.isAuditingSecurity ? "Auditing..." : "Run Router Audit", systemImage: "shield.checkered")
                        .symbolEffect(.pulse, options: .repeating, isActive: appState.isAuditingSecurity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isAuditingSecurity)
            }
        }
    }

    private func postureSummaryCard(width: CGFloat) -> some View {
        let audit = appState.securityAudit
        let score = audit?.postureScore ?? 50
        let scoreColor: Color = score >= 85 ? .green : (score >= 65 ? .orange : .red)
        let blockedQueriesCount = appState.dnsBundle?.queries.filter { $0.disposition == .blocked }.count ?? 0
        let blockedRulesCount = (appState.dnsBundle?.blockedDomains.filter(\.active).count ?? 0)
            + (appState.dnsBundle?.services.filter(\.active).count ?? 0)
        let gaugeSize: CGFloat = width >= 1240 ? 88 : (width < 580 ? 68 : 80)

        let ring = RingGaugeView(
            progress: Double(score) / 100.0,
            valueText: "\(score)%",
            unitText: "Score",
            caption: score >= 85 ? "Strong" : (score >= 65 ? "Needs Review" : "At Risk"),
            color: scoreColor,
            size: gaugeSize
        )

        let tiles = LazyVGrid(columns: [GridItem(.adaptive(minimum: 145), spacing: 12)], spacing: 12) {
            MetricTile(
                title: "Unrecognized Active",
                value: "\(appState.unrecognizedActiveCount)",
                unit: appState.unrecognizedActiveCount == 0 ? "all trusted" : "devices",
                color: appState.unrecognizedActiveCount == 0 ? .green : .orange
            )
            MetricTile(
                title: "DNS Site Monitor",
                value: appState.dnsCredentials?.provider.rawValue ?? "Off",
                unit: appState.dnsBundle == nil ? "not linked" : "\(blockedQueriesCount) blocked",
                color: appState.dnsBundle != nil ? .blue : .secondary
            )
            MetricTile(
                title: "Active Block Rules",
                value: "\(blockedRulesCount)",
                unit: "sites & apps",
                color: blockedRulesCount > 0 ? .purple : .secondary
            )
        }

        return ModernCard {
            HStack {
                Label("Security Posture Overview", systemImage: "lock.shield.fill")
                    .font(.headline)
                Spacer()
                if let audit {
                    Text("Audited \(audit.generatedAt.formatted(date: .omitted, time: .shortened))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        } content: {
            if width < 580 {
                VStack(alignment: .leading, spacing: 14) {
                    ring
                        .frame(maxWidth: .infinity)
                    tiles
                }
            } else {
                HStack(spacing: 24) {
                    ring
                    tiles
                }
            }
        }
    }

    // MARK: - Tab 1: Audit & Router Shield

    private func auditSection(width: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            if let audit = appState.securityAudit {
                ModernCard {
                    AdaptiveHeader(isCompact: width < 660, spacing: 8) {
                        Label("Router & Wi-Fi Security Findings (\(audit.findings.count))", systemImage: "checklist")
                            .font(.headline)
                    } trailing: {
                        HStack(spacing: 6) {
                            if audit.criticalCount > 0 {
                                StatusPill(text: "\(audit.criticalCount) Critical", color: .red)
                            }
                            if audit.warningCount > 0 {
                                StatusPill(text: "\(audit.warningCount) Warnings", color: .orange)
                            }
                            StatusPill(text: "\(audit.goodCount) Passed", color: .green)
                        }
                    }
                } content: {
                    VStack(spacing: 6) {
                        ForEach(audit.findings) { finding in
                            HoverHighlightRow {
                                HStack(alignment: .top, spacing: 12) {
                                    Image(systemName: severityIcon(finding.severity))
                                        .font(.title3)
                                        .foregroundStyle(severityColor(finding.severity))
                                        .frame(width: 24)

                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack(spacing: 8) {
                                            Text(finding.title)
                                                .font(.callout.weight(.semibold))
                                            StatusPill(text: finding.category, color: .secondary)
                                        }
                                        Text(finding.detail)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .fixedSize(horizontal: false, vertical: true)
                                        Text("Action: \(finding.recommendation)")
                                            .font(.caption)
                                            .foregroundStyle(severityColor(finding.severity) == .green ? Color.secondary : severityColor(finding.severity))
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                    Spacer(minLength: 8)
                                    StatusPill(text: finding.severity.rawValue, color: severityColor(finding.severity))
                                }
                            }
                        }
                    }
                }

                ModernCard {
                    AdaptiveHeader(isCompact: width < 560, spacing: 8) {
                        Label("Nokia Router Security Modules", systemImage: "wifi.router.fill")
                            .font(.headline)
                    } trailing: {
                        Button {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(audit.redactedSchemaReportText(), forType: .string)
                            local.copiedSchema = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
                                local.copiedSchema = false
                            }
                        } label: {
                            Label(local.copiedSchema ? "Copied Schema" : "Copy Redacted Schema", systemImage: local.copiedSchema ? "checkmark" : "doc.on.doc")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                } content: {
                    VStack(alignment: .leading, spacing: 8) {
                        LabeledContent("Firewall (firewall.cgi)") { Text(audit.firewallSummary).font(.callout) }
                        LabeledContent("WAN Admin Access (access_control.cgi)") { Text(audit.remoteAccessSummary).font(.callout) }
                        LabeledContent("MAC Filter (macfilter.cgi)") {
                            Text("\(audit.macFilterMode) · \(audit.macFilterRules.count) rules").font(.callout)
                        }
                        LabeledContent("URL Filter (urlfilter.cgi)") {
                            Text("\(audit.urlFilterMode) · \(audit.urlFilterRules.count) rules (HTTP only)").font(.callout)
                        }
                        LabeledContent("Router DNS (dns.cgi / WAN)") { Text(audit.routerDNSSummary).font(.callout) }

                        if !audit.macFilterRules.isEmpty {
                            Divider().padding(.vertical, 4)
                            Text("Active Router MAC Rules")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            ForEach(audit.macFilterRules) { rule in
                                HStack {
                                    Text(rule.macAddress)
                                        .font(.caption.monospaced())
                                    Text(rule.target)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    StatusPill(text: rule.enabled ? "Active" : "Paused", color: rule.enabled ? .orange : .secondary)
                                }
                            }
                        }

                        if !appState.isLoggedIn {
                            Text("Log in to your Nokia router to run live inspections on firewall.cgi, access_control.cgi, macfilter.cgi, urlfilter.cgi, and dns.cgi.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Tab 2: Site Activity (Per-Device DNS Logs)

    private func activitySection(width: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            if appState.dnsCredentials == nil {
                dnsSetupCard
            } else {
                dnsConnectedBar(width: width)

                if let bundle = appState.dnsBundle {
                    let topDomains = computeTopDomains(from: bundle.queries)
                    if !topDomains.isEmpty {
                        ModernCard {
                            Label("Top Queried Domains", systemImage: "chart.bar.xaxis")
                                .font(.headline)
                        } content: {
                            let maxQueries = max(1, topDomains.map(\.count).max() ?? 1)
                            VStack(spacing: 8) {
                                ForEach(topDomains) { item in
                                    HStack(spacing: 12) {
                                        Text(item.domain)
                                            .font(.caption.monospaced())
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                            .frame(width: min(170, max(110, width * 0.24)), alignment: .leading)
                                        VisualGaugeBar(
                                            value: Double(item.count) / Double(maxQueries),
                                            color: item.blockedCount > 0 ? .orange : .blue
                                        )
                                        Text("\(item.count)")
                                            .font(.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                            .frame(width: 28, alignment: .trailing)
                                    }
                                }
                            }
                        }
                    }

                    let clientNames = ["All Devices"] + Array(Set(bundle.queries.map(\.clientName))).sorted()
                    let filtered = filteredQueries(from: bundle.queries)
                    let isCompactFilters = width < 580

                    ModernCard {
                        AdaptiveHeader(isCompact: width < 640, spacing: 8) {
                            Label("Live Domain Activity (\(filtered.count))", systemImage: "list.bullet.rectangle")
                                .font(.headline)
                        } trailing: {
                            AnimatedSegmentedBar(
                                options: DNSLogStatusFilter.allCases,
                                title: { $0.rawValue },
                                selection: statusFilterBinding
                            )
                        }
                    } content: {
                        AdaptiveHeader(isCompact: isCompactFilters, spacing: 10) {
                            Picker("Device", selection: $local.selectedDeviceFilter) {
                                ForEach(clientNames, id: \.self) { name in
                                    Text(name).tag(name)
                                }
                            }
                            .frame(maxWidth: isCompactFilters ? .infinity : 220, alignment: .leading)
                        } trailing: {
                            TextField("Search domain or IP", text: $local.querySearch)
                                .textFieldStyle(.roundedBorder)
                        }
                        .padding(.bottom, 6)

                        if filtered.isEmpty {
                            Text("No domain queries match your current filter.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .padding(.vertical, 10)
                        } else {
                            VStack(spacing: 4) {
                                ForEach(filtered.prefix(60)) { q in
                                    HoverHighlightRow {
                                        let isCompactRow = width < 560
                                        let meta = HStack(spacing: 8) {
                                            Text(q.clientName)
                                            if !q.reason.isEmpty {
                                                Text("· \(q.reason)")
                                            }
                                        }
                                        .font(.caption)
                                        .foregroundStyle(.secondary)

                                        let actions = HStack(spacing: 8) {
                                            Text(q.timestamp.formatted(date: .omitted, time: .standard))
                                                .font(.caption.monospacedDigit())
                                                .foregroundStyle(.secondary)
                                            if q.disposition != .blocked {
                                                Button("Block") {
                                                    Task { await appState.blockDomain(q.rootDomain.isEmpty ? q.domain : q.rootDomain) }
                                                }
                                                .buttonStyle(.bordered)
                                                .controlSize(.small)
                                            }
                                        }

                                        if isCompactRow {
                                            VStack(alignment: .leading, spacing: 6) {
                                                HStack(spacing: 8) {
                                                    StatusPill(
                                                        text: q.disposition.rawValue,
                                                        color: q.disposition == .blocked ? .orange : (q.disposition == .relayed ? .purple : .green)
                                                    )
                                                    Text(q.domain)
                                                        .font(.callout.weight(.medium))
                                                        .lineLimit(1)
                                                }
                                                HStack {
                                                    meta
                                                    Spacer()
                                                    actions
                                                }
                                            }
                                        } else {
                                            HStack(spacing: 12) {
                                                StatusPill(
                                                    text: q.disposition.rawValue,
                                                    color: q.disposition == .blocked ? .orange : (q.disposition == .relayed ? .purple : .green)
                                                )
                                                VStack(alignment: .leading, spacing: 2) {
                                                    Text(q.domain)
                                                        .font(.callout.weight(.medium))
                                                        .lineLimit(1)
                                                    meta
                                                }
                                                Spacer()
                                                actions
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if appState.isLoadingDNS {
                    ProgressView("Loading DNS site activity...")
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(32)
                }
            }
        }
    }

    // MARK: - Tab 3: Site & App Blocker

    private func blockerSection(width: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            if appState.dnsCredentials == nil {
                dnsSetupCard
            } else {
                dnsConnectedBar(width: width)

                if let bundle = appState.dnsBundle {
                    ModernCard {
                        Label("One-Click App & Service Blocker (HTTPS + App Traffic)", systemImage: "app.badge.checkmark")
                            .font(.headline)
                    } content: {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 185), spacing: 10)], spacing: 10) {
                            ForEach(bundle.services) { svc in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(svc.name)
                                            .font(.callout.weight(.medium))
                                        Text(svc.category)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Toggle("", isOn: Binding(
                                        get: { svc.active },
                                        set: { next in
                                            Task { await appState.toggleServiceBlock(serviceID: svc.id, blocked: next) }
                                        }
                                    ))
                                    .labelsHidden()
                                    .toggleStyle(.switch)
                                }
                                .padding(10)
                                .background(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .fill(svc.active ? Color.orange.opacity(0.12) : Color.secondary.opacity(0.08))
                                )
                            }
                        }
                    }

                    ModernCard {
                        Label("Blocked Websites (Denylist)", systemImage: "hand.raised.fill")
                            .font(.headline)
                    } content: {
                        AdaptiveHeader(isCompact: width < 520, spacing: 10) {
                            TextField("Enter domain to block (e.g. youtube.com or tiktok.com)", text: $local.newDomainToBlock)
                                .textFieldStyle(.roundedBorder)
                        } trailing: {
                            Button("Block Domain") {
                                let target = local.newDomainToBlock
                                local.newDomainToBlock = ""
                                Task { await appState.blockDomain(target) }
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(local.newDomainToBlock.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                        .padding(.bottom, 6)

                        if bundle.blockedDomains.isEmpty {
                            Text("No custom domains blocked yet. Add a domain above or click Block next to any domain in Site Activity.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .padding(.vertical, 8)
                        } else {
                            VStack(spacing: 4) {
                                ForEach(bundle.blockedDomains) { item in
                                    HoverHighlightRow {
                                        HStack {
                                            Text(item.domain)
                                                .font(.callout.weight(.medium))
                                                .lineLimit(1)
                                            Spacer()
                                            StatusPill(text: item.active ? "Blocked" : "Paused", color: item.active ? .orange : .secondary)
                                            Button(item.active ? "Pause" : "Resume") {
                                                Task { await appState.toggleBlockedDomain(item.domain, active: !item.active) }
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)

                                            Button("Remove", role: .destructive) {
                                                Task { await appState.removeBlockedDomain(item.domain) }
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - DNS Setup & Controls

    private func dnsConnectedBar(width: CGFloat) -> some View {
        ModernCard {
            AdaptiveHeader(isCompact: width < 620, spacing: 8) {
                Label("Connected Monitor: \(appState.dnsCredentials?.provider.rawValue ?? "")", systemImage: "checkmark.shield.fill")
                    .font(.headline)
            } trailing: {
                HStack(spacing: 10) {
                    Button {
                        Task { await appState.refreshDNSProtection() }
                    } label: {
                        Label(appState.isLoadingDNS ? "Syncing..." : "Refresh DNS", systemImage: "arrow.clockwise")
                            .symbolEffect(.pulse, options: .repeating, isActive: appState.isLoadingDNS)
                    }
                    .disabled(appState.isLoadingDNS)

                    Button("Disconnect", role: .destructive) {
                        Task { await appState.disconnectDNSProtection(forgetKeychain: true) }
                    }
                    .buttonStyle(.bordered)
                }
            }
        } content: {
            Text("Endpoint / Profile: \(appState.dnsCredentials?.endpointOrProfile ?? "—") · Credentials encrypted in macOS Keychain.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private var dnsSetupCard: some View {
        ModernCard {
            Label("Enable Real HTTPS Blocking & Per-Device Site History", systemImage: "shield.lefthalf.filled")
                .font(.headline)
        } content: {
            Text("Stock Nokia G-140W-F firmware does not support syslog and cannot filter HTTPS domains. Connecting NextDNS or a local AdGuard Home server gives every device on your Wi-Fi true domain visibility and instant HTTPS site/app blocking.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Picker("Provider", selection: $local.draftProvider) {
                ForEach(DNSProviderType.allCases) { p in
                    Text(p.rawValue).tag(p)
                }
            }
            .pickerStyle(.segmented)
            .padding(.vertical, 4)

            Form {
                if local.draftProvider == .nextdns {
                    TextField("NextDNS Profile ID", text: $local.draftEndpoint, prompt: Text("e.g. a1b2c3 (from my.nextdns.io)"))
                    SecureField("NextDNS API Key", text: $local.draftSecret, prompt: Text("From my.nextdns.io/account"))
                } else {
                    TextField("AdGuard Home URL", text: $local.draftEndpoint, prompt: Text("e.g. http://127.0.0.1:3000 or http://192.168.1.50:3000"))
                    TextField("Username", text: $local.draftUsername, prompt: Text("AdGuard admin username"))
                    SecureField("Password", text: $local.draftSecret, prompt: Text("AdGuard admin password"))
                }
                Toggle("Save credentials securely in macOS Keychain", isOn: $local.saveDNSInKeychain)
            }
            .formStyle(.grouped)

            HStack {
                Button {
                    let creds = DNSProviderCredentials(
                        provider: local.draftProvider,
                        endpointOrProfile: local.draftEndpoint.trimmingCharacters(in: .whitespacesAndNewlines),
                        username: local.draftProvider == .nextdns ? "" : local.draftUsername.trimmingCharacters(in: .whitespacesAndNewlines),
                        secret: local.draftSecret
                    )
                    Task {
                        await appState.connectDNSProtection(creds: creds, saveInKeychain: local.saveDNSInKeychain)
                    }
                } label: {
                    Label(appState.isLoadingDNS ? "Connecting..." : "Connect DNS Protection", systemImage: "link.badge.plus")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isLoadingDNS || local.draftEndpoint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || local.draftSecret.isEmpty)

                Spacer()
            }
        }
    }

    // MARK: - Tab 4: DNS Latency Benchmark & Encrypted Profile Export

    private func benchmarkAndProfilesSection(width: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            ModernCard {
                AdaptiveHeader(isCompact: width < 640, spacing: 8) {
                    Label("Live DNS Resolver Speed Benchmark", systemImage: "timer")
                        .font(.headline)
                } trailing: {
                    Button {
                        Task { await appState.runDNSBenchmark() }
                    } label: {
                        Label(appState.isBenchmarkingDNS ? "Benchmarking..." : "Run DNS Benchmark", systemImage: "bolt.horizontal.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(appState.isBenchmarkingDNS)
                }
            } content: {
                if appState.dnsBenchmarks.isEmpty {
                    Text("Measures real UDP DNS resolution time from this Mac to your current network DNS vs Cloudflare, Quad9, AdGuard, and Google.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 6)
                } else {
                    let reachableBenchmarks = appState.dnsBenchmarks.filter(\.reachable)
                    let maxLatency = max(10.0, reachableBenchmarks.map(\.latencyMs).max() ?? 25.0)
                    VStack(spacing: 10) {
                        ForEach(reachableBenchmarks) { item in
                            HStack(spacing: 12) {
                                Text(item.name)
                                    .font(.caption.weight(.medium))
                                    .lineLimit(1)
                                    .frame(width: min(160, max(105, width * 0.23)), alignment: .leading)
                                VisualGaugeBar(
                                    value: item.latencyMs / maxLatency,
                                    color: item.isCurrentSystem ? .orange : .blue
                                )
                                Text(String(format: "%.1f ms", item.latencyMs))
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                    .frame(width: 58, alignment: .trailing)
                            }
                        }
                    }
                    .padding(.vertical, 4)

                    VStack(spacing: 4) {
                        ForEach(appState.dnsBenchmarks) { item in
                            HoverHighlightRow {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(item.name)
                                                .font(.callout.weight(.semibold))
                                            Text(item.ip)
                                                .font(.caption.monospaced())
                                                .foregroundStyle(.secondary)
                                            if item.isCurrentSystem {
                                                StatusPill(text: "Current", color: .orange)
                                            }
                                        }
                                        Text(item.note)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    StatusPill(
                                        text: item.reachable ? String(format: "%.1f ms", item.latencyMs) : "Timed Out",
                                        color: item.reachable ? (item.latencyMs < 25 ? .green : .blue) : .red
                                    )
                                }
                            }
                        }
                    }
                }
            }

            ModernCard {
                Label("1-Click macOS Encrypted DNS (DoH) Profile", systemImage: "lock.doc.fill")
                    .font(.headline)
            } content: {
                Text("Generate a standard Apple .mobileconfig profile to encrypt all macOS DNS lookups using DNS-over-HTTPS (prevents ISP DNS snooping). Double-click the saved file to install in System Settings → Privacy & Security → Profiles.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Picker("Encrypted DNS Provider", selection: $local.selectedProfilePreset) {
                    ForEach(EncryptedDNSProfilePreset.allCases) { preset in
                        Text(preset.rawValue).tag(preset)
                    }
                }
                .pickerStyle(.menu)

                if local.selectedProfilePreset == .nextdns {
                    TextField("NextDNS Profile ID (optional)", text: $local.customNextDNSID, prompt: Text("e.g. abc123"))
                        .textFieldStyle(.roundedBorder)
                }

                HStack {
                    Button {
                        exportEncryptedDNSProfile()
                    } label: {
                        Label("Save Encrypted DNS Profile (.mobileconfig)...", systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.borderedProminent)

                    if let notice = local.exportedProfileNotice {
                        Text(notice)
                            .font(.caption)
                            .foregroundStyle(.green)
                    }
                }
            }
        }
    }

    private func exportEncryptedDNSProfile() {
        let profileID = local.customNextDNSID.isEmpty ? (appState.dnsCredentials?.endpointOrProfile ?? "") : local.customNextDNSID
        let xml = DNSBenchmarkRunner.buildEncryptedDNSProfileXML(
            preset: local.selectedProfilePreset,
            nextDNSProfileID: profileID
        )
        let panel = NSSavePanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "mobileconfig") ?? .propertyList]
        panel.nameFieldStringValue = "AirPulse-Encrypted-DNS.mobileconfig"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try xml.write(to: url, atomically: true, encoding: .utf8)
                local.exportedProfileNotice = "Saved! Double-click \(url.lastPathComponent) to install."
            } catch {
                appState.dnsError = error.localizedDescription
            }
        }
    }

    // MARK: - Helpers

    private func syncSubTab(_ value: String?) {
        guard let value else { return }
        switch value {
        case "activity": local.subTab = .activity
        case "blocker": local.subTab = .blocker
        case "benchmark": local.subTab = .benchmark
        default: local.subTab = .audit
        }
    }

    private func computeTopDomains(from queries: [DNSQueryEntry]) -> [DomainFrequencyItem] {
        var counts: [String: (total: Int, blocked: Int)] = [:]
        for q in queries {
            let key = q.rootDomain.isEmpty ? q.domain : q.rootDomain
            guard !key.isEmpty else { continue }
            var cur = counts[key] ?? (0, 0)
            cur.total += 1
            if q.disposition == .blocked { cur.blocked += 1 }
            counts[key] = cur
        }
        return counts.map { DomainFrequencyItem(domain: $0.key, count: $0.value.total, blockedCount: $0.value.blocked) }
            .sorted { $0.count > $1.count }
            .prefix(8)
            .map { $0 }
    }

    private func filteredQueries(from queries: [DNSQueryEntry]) -> [DNSQueryEntry] {
        let q = local.querySearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return queries.filter { entry in
            if local.selectedDeviceFilter != "All Devices" && entry.clientName != local.selectedDeviceFilter {
                return false
            }
            switch local.statusFilter {
            case .all: break
            case .blocked: if entry.disposition != .blocked { return false }
            case .allowed: if entry.disposition == .blocked { return false }
            }
            if q.isEmpty { return true }
            return entry.domain.lowercased().contains(q)
                || entry.clientName.lowercased().contains(q)
                || entry.clientIP.lowercased().contains(q)
        }
    }

    private func severityColor(_ severity: SecuritySeverity) -> Color {
        switch severity {
        case .critical: return .red
        case .warning: return .orange
        case .info: return .blue
        case .good: return .green
        }
    }

    private func severityIcon(_ severity: SecuritySeverity) -> String {
        switch severity {
        case .critical: return "xmark.shield.fill"
        case .warning: return "exclamationmark.shield.fill"
        case .info: return "info.circle.fill"
        case .good: return "checkmark.shield.fill"
        }
    }
}
