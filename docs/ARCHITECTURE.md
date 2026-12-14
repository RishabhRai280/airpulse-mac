# AirPulse (HomeWiFi) — Technical Architecture & Build Guide

This document describes the internal architecture, security design, network protocols, diagnostic engines, fallback state machines, and Universal macOS build pipeline of **AirPulse (HomeWiFi)**.

---

## 1. High-Level System Architecture

AirPulse is a standalone, zero-dependency native Swift 5 / SwiftUI macOS application (`.app` bundle) compiled directly against Apple system frameworks (`AppKit`, `SwiftUI`, `Charts`, `CoreLocation`, `CoreWLAN`, `Network`, `Security`, `CommonCrypto`, `UserNotifications`).

```mermaid
flowchart TB
    subgraph UI["Presentation Layer (SwiftUI + Swift Charts)"]
        APP["HomeWiFiApp & Live MenuBarExtra (Rx/Tx Bandwidth)"]
        DS["DesignSystem (ResponsiveScrollView, ModernCard, RingGaugeView)"]
        VIEWS["6 Views: Overview · Devices · Security & DNS · Wi-Fi Controls · Neighbors · History"]
    end

    subgraph STATE["Application State & Showcase Engine"]
        AS["AppState (@MainActor ObservableObject + 2s/4s Telemetry Loop)"]
        DEMO["DemoDataFactory (100% Synthetic --demo Showcase State)"]
    end

    subgraph MACNET["macOS Native Network Engines (Universal Wi-Fi)"]
        WIFI["WiFiInspector (CoreWLAN RSSI, TxRate, Neighbor Scan)"]
        LOC["LocationPermissionManager (Opt-in CoreLocation SSID Unlock)"]
        TEL["NetworkTelemetryReader (getifaddrs if_data Byte Deltas)"]
        BONJ["BonjourDiscovery (NWBrowser mDNS Friendly Names)"]
        DOC["WiFiDoctor (Deterministic Health Score & Root-Cause Advice)"]
        LAN["LocalLANScanner (Subnet Probe, ARP, PTR + Bonjour Merge)"]
        SPEED["SpeedTestRunner (/usr/bin/networkQuality -c)"]
        GW["GatewayProbe (route, ICMP Ping + Single-Ping Heartbeat, VPN Check)"]
    end

    subgraph ROUTER["Extensible Router Integration (RouterProvider + Nokia G-140W-F)"]
        RP["RouterProvider Protocol & RouterDetector (HTTP Header/Body Fingerprint)"]
        RC["RouterClient (Actor, Cookie Jar, Circuit Breaker)"]
        NC["NokiaCrypto (RSA PKCS#1 + AES-128-CBC)"]
        NP["NokiaParser (JS Object Literal & Redirect Stub Parser)"]
        RSA["RouterSecurityAudit (firewall/access/mac/url/dns CGI)"]
    end

    subgraph SEC["DNS Security, Benchmarking & Profiles (Universal)"]
        DNS["DNSProtectionClient (NextDNS API / AdGuard Home API)"]
        BENCH["DNSBenchmarkRunner (UDP Wire Query Probe & .mobileconfig DoH Exporter)"]
    end

    subgraph PERSIST["Local Storage, Secrets & Telemetry"]
        KC["KeychainStore (macOS Keychain: Router & DNS Secrets)"]
        DB["LocalDatabase (Application Support JSON + Undo Snapshots)"]
        LOG["DiagnosticsLogger (os.Logger + diagnostics.json)"]
    end

    APP --> VIEWS
    VIEWS --> DS
    VIEWS --> AS
    AS --> DEMO
    AS --> WIFI
    AS --> LOC
    AS --> TEL
    AS --> LAN
    LAN --> BONJ
    AS --> DOC
    AS --> SPEED
    AS --> GW
    AS --> RP
    RP --> RC
    RC --> NC
    RC --> NP
    RC --> RSA
    AS --> DNS
    AS --> BENCH
    AS --> KC
    AS --> DB
    AS --> LOG
    RC --> LOG
```

---

## 2. Universal Mac Mode vs. Nokia Router Mode vs. Demo Mode

AirPulse operates seamlessly across **all Wi-Fi networks** on any Intel or Apple Silicon Mac, automatically adapting its UI and background engines:

```mermaid
flowchart LR
    START["App Launch (AppState.bootstrap)"] --> ARG{"--demo Flag Passed?"}
    ARG -- "Yes" --> DMODE["Demo Showcase Mode (RFC 5737 Synthetic State)"]
    ARG -- "No" --> MAC["Read Mac Wi-Fi (CoreWLAN) + Ping Gateway/1.1.1.1 + Start 2s/4s Heartbeat"]
    MAC --> LSCAN["LocalLANScanner: Probe /24 + ARP + Bonjour mDNS + Optional Join Alerts"]
    MAC --> DETECT["RouterDetector: Fingerprint Gateway HTTP Server & Headers"]
    LSCAN --> CHECK{"Saved Router Login in Keychain?"}
    CHECK -- "No" --> UMODE["Universal Mac Mode"]
    CHECK -- "Yes" --> LOGIN["Authenticate via RouterProvider"]
    LOGIN -- "Success (HTTP 299)" --> NMODE["Nokia Router Mode (GPON, 6-CGI Telemetry, Radio Controls)"]
    LOGIN -- "Unreachable / Different Wi-Fi" --> UMODE
    UMODE --> DOCRUN["WiFiDoctor: Compute A+..D Grade & Root-Cause Recommendations"]
    NMODE --> DOCRUN
    DOCRUN --> DNSCHK{"NextDNS or AdGuard Linked?"}
    DNSCHK -- "Yes" --> DNSACTIVE["Live Site Activity + HTTPS Site/App Blocking"]
    DNSCHK -- "No" --> READY["Dashboard Ready (Benchmark + .mobileconfig DoH Export Available)"]
    DNSACTIVE --> READY
```

| Capability                                                            | Universal Mac Mode (Any Wi-Fi)           | Nokia Router Mode (G-140W-F)                           |
| --------------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------ |
| Live Mac Signal, Noise, Link Rate, Band, Channel & Width              | Yes (`CoreWLAN`)                         | Yes (`CoreWLAN`)                                       |
| Live Menu Bar `↓/↑` Bandwidth & 2s/4s Ping Heartbeat Sparkline        | Yes (`if_data` + ICMP)                   | Yes (`if_data` + ICMP)                                 |
| **Wi-Fi Doctor** Root-Cause Score (`A+`..`D`) & Fix Hints             | Yes                                      | Yes (plus GPON & router checks)                        |
| Built-in Throughput & Bufferbloat RPM Test                            | Yes (`networkQuality`)                   | Yes (`networkQuality`)                                 |
| Neighbor Channel Congestion & Best-Channel Pick                       | Yes (`CoreWLAN` + opt-in Location SSIDs) | Yes                                                    |
| Connected Devices, Maker OUI, Bonjour mDNS Names, Trust & Join Alerts | Yes (`LocalLANScanner` + `NWBrowser`)    | Yes (`lan_status.cgi` + `sta_info.cgi` RSSI + Bonjour) |
| Live UDP DNS Latency Benchmark & 1-Click `.mobileconfig` DoH Export   | Yes (`DNSBenchmarkRunner`)               | Yes (`DNSBenchmarkRunner`)                             |
| Router Hardware CPU Temp, RAM %, Fiber GPON Rx dBm, WAN IP            | Gateway hardware fingerprint only        | Yes (`device_status.cgi`, `show_wan_status.cgi`)       |
| Safe Wi-Fi Channel/Width/Power Tuning + Auto Undo Snapshots           | —                                        | Yes (`wlan_config.cgi`)                                |
| Firewall / WAN Access / MAC & URL Filter Security Audit               | Mac + DNS checks                         | Full 5-CGI inspection + Redacted Schema                |
| Per-Device Site Activity & HTTPS Site/App Blocking                    | Yes (NextDNS / AdGuard Home)             | Yes (NextDNS / AdGuard Home)                           |

---

## 3. Nokia Router Encrypted Auth & Safe Write Protocol

The Nokia G-140W-F uses client-side hybrid encryption (`RSA PKCS#1 v1.5` + `AES-128-CBC`) and returns `HTTP 299` with an `sid` session cookie on successful login. `RouterClient` (conforming to the extensible [`RouterProvider`](../Sources/Router/RouterProvider.swift) actor protocol) implements this natively without spawning a browser or hardcoding credentials.

```mermaid
sequenceDiagram
    participant App as AirPulse (RouterClient)
    participant KC as macOS Keychain
    participant R as Nokia Router (Gateway IP)

    App->>KC: Read saved router credentials (never on disk)
    App->>R: GET / (fetch RSA pubkey, nonce, csrf token)
    Note over App: Generate random 16-byte AES key & IV
    Note over App: Wrap AES key/IV with RSA pubkey (ck), encrypt credentials with AES (ct)
    App->>R: POST /login.cgi (encrypted=1&ct=...&ck=...)
    R-->>App: HTTP 299 + Set-Cookie: sid=...
    App->>R: Parallel GET: device_status, wan_status, wlan_config (2.4G/5G), lan_status, sta_info
    alt Session expired (short JS cookie redirect stub)
        R-->>App: Errorinfo = "Bad request for invalid parameter in the coookie."
        App->>R: Transparent re-authentication via stored Keychain session
        App->>R: Retry failed CGI request cleanly
    end
    alt Safe Wi-Fi Update (WiFiControlsView)
        Note over App: Save current config snapshot (without PSK) to snapshots/*.json
        App->>R: GET wlan_config.cgi + AES-decrypt existing PreSharedKey & csrf_token
        App->>R: POST wlan_config.cgi?do_config_glb... (encrypted + intact PSK preserved)
        App->>R: Wait & re-verify radio applied expected channel/width
    end
```

---

## 4. Resilience, Fallback & Circuit-Breaker Architecture

Nokia's single-threaded HTTP daemon can stall on `sta_info.cgi` or time out if background polling collides with a heavy speed test. AirPulse isolates these failure modes structurally:

```mermaid
flowchart TD
    SYNC["30s Background Poll Loop"] --> BUSY{"SpeedTest or Wi-Fi Write Running?"}
    BUSY -- "Yes" --> SKIP["Pause / Cancel Poll Immediately (Prevent Contention)"]
    BUSY -- "No" --> PROBE["Fetch 5 Core CGIs + sta_info.cgi"]
    PROBE --> STA{"sta_info.cgi Response?"}
    STA -- "200 OK" --> FULL["Synced (6/6) — Full per-device Wi-Fi dBm shown"]
    STA -- "Timeout / Stall" --> TRIP["Arm Session Circuit Breaker + Log FALLBACK"]
    TRIP --> FALLBACK["Fallback to lan_status.cgi?wlan (Devices stay online; skip sta_info on auto-refresh)"]
    FALLBACK --> REPROBE["User clicks Re-Probe All in History & Logs -> Reset Breaker & Retry"]
```

---

## 5. Responsive UI Scaling Architecture

AirPulse supports smooth resizing from **`580 × 480` compact split-screen windows** up through **full-screen multi-column wide displays**:

- [`ResponsiveScrollView`](../Sources/Views/DesignSystem.swift#L18-L44) tracks live detail-pane width via a `PreferenceKey` bound to an `ObservableObject` tracker (`DispatchQueue.main.async` debounced with a `2pt` hysteresis threshold so view updates never loop).
- [`OverviewView`](../Sources/Views/OverviewView.swift) renders equal-height 2-column Bento `GridRow`s at `>= 740pt`, collapses to a clean single column below `740pt`, stacks ring gauges above stat rows below `385pt`, and places the **Wi-Fi Doctor** diagnostic card cleanly below the core telemetry Bento grid.
- [`DevicesView`](../Sources/Views/DevicesView.swift) merges router/ARP devices with **Bonjour mDNS** friendly names, provides a toggle for macOS `UNUserNotificationCenter` unrecognized-device join alerts, and places summary donut, filters, and rows inside `ResponsiveScrollView`.
- [`SecurityView`](../Sources/Views/SecurityView.swift), [`WiFiControlsView`](../Sources/Views/WiFiControlsView.swift), [`NeighborsView`](../Sources/Views/NeighborsView.swift), and [`HistoryView`](../Sources/Views/HistoryView.swift) adapt chart heights, header stacks (`AdaptiveHeader`), and multi-column Bento layouts dynamically using `GridItem(.adaptive(minimum: ...))` and width breakpoints.

---

## 6. Security, Privacy & Local Data Boundaries

| Data Category                               | Storage Mechanism      | Location                                              | Encryption / Redaction                                             |
| ------------------------------------------- | ---------------------- | ----------------------------------------------------- | ------------------------------------------------------------------ |
| Router Admin IP, Username, Password         | macOS Keychain         | Service `local.homewifi.router`                       | Encrypted by macOS Keychain                                        |
| NextDNS Profile/API Key or AdGuard Auth     | macOS Keychain         | Service `local.homewifi.dns`                          | Encrypted by macOS Keychain                                        |
| Device Nicknames & Trust Baseline           | Local JSON             | `~/Library/Application Support/HomeWiFi/devices.json` | Non-secret MAC/IP/labels                                           |
| Wi-Fi Change Undo Snapshots                 | Local JSON             | `~/Library/Application Support/HomeWiFi/snapshots/`   | Passphrases explicitly omitted                                     |
| Speed Test History & Audit Log              | Local JSON             | `~/Library/Application Support/HomeWiFi/*.json`       | Non-secret metrics                                                 |
| Structured Logs & Schema Exports            | OSLog + JSON           | `diagnostics.json` + `local.homewifi.dashboard`       | `csrf_token`, PSKs, passwords redacted                             |
| Network Transport (ATS)                     | `Resources/Info.plist` | App Bundle                                            | `NSAllowsArbitraryLoads = false`, `NSAllowsLocalNetworking = true` |
| Opt-in Location Permission (Neighbor SSIDs) | macOS TCC Privacy      | `LocationPermissionManager`                           | Only requested when user clicks **Unlock**                         |

---

## 7. Universal Binary Build, Packaging & Test Pipeline

AirPulse compiles without needing a heavyweight Xcode `.xcodeproj` using Apple's CommandLineTools Swift toolchain (`/usr/bin/swiftc`) and `lipo`:

```mermaid
flowchart LR
    SRC["32 Swift Source Files"] --> ARM["swiftc -O -target arm64-apple-macosx14.0"]
    SRC --> X86["swiftc -O -target x86_64-apple-macosx14.0"]
    ARM --> LIPO["/usr/bin/lipo -create -> Fat Binary (arm64 + x86_64)"]
    X86 --> LIPO
    PLIST["Resources/Info.plist + AppIcon.icns"] --> BUNDLE["build/HomeWiFi.app"]
    LIPO --> BUNDLE
    BUNDLE --> SIGN["codesign --force --deep --sign -"]
    SIGN --> DMG["scripts/package_dmg.sh -> build/AirPulse-HomeWiFi-Universal.dmg"]
```

### Automated Test Harness (`./test.sh`)

`Tests/HomeWiFiTests.swift` runs **16 isolated tests** under an ephemeral `HOMEWIFI_DATA_DIR` temporary directory without touching user data or modifying any live router:

- **Unit Tests:** `NokiaParser` JS/redirect-stub parsing, `NokiaCrypto` RSA + AES-128-CBC round-trips, `MacVendorLookup` OUI/private-MAC/category disambiguation, `LocalDatabase` snapshot PSK scrubbing, `NokiaSecurityParser` redaction, `LocalLANScanner` MAC zero-padding & ARP multicast filtering, `NetworkTelemetryReader` rate calculations/formatting, `WiFiDoctor` root-cause scoring, `DNSBenchmarkRunner` wire query packet builder & `.mobileconfig` XML generation, `RouterDetector` HTTP classification, and `DemoDataFactory` synthetic showcase state validation.
- **Local Socket Integration Tests:** Two built-in POSIX-socket mock servers on `127.0.0.1` (`MockNokiaRouter` and `MockDNSServer`) verify full `HTTP 299` login, `sta_info.cgi` circuit-breaker + manual override, automatic session-expiry re-auth, PSK-preserving Wi-Fi updates, wrong-password handling, and NextDNS / AdGuard Home query & blocking APIs.
