<p align="center">
  <img src="Resources/logo.png" alt="AirPulse Logo" width="128" height="128" />
</p>

<h1 align="center">AirPulse (HomeWiFi)</h1>

<p align="center">
  <strong>Universal macOS Wi-Fi Health, Live Telemetry, Wi-Fi Doctor, Channel Analyzer &amp; DNS Security</strong><br />
  <sub>Native SwiftUI &amp; Swift Charts · Universal Binary (Apple Silicon + Intel) · Optional Nokia G-140W-F Router Telemetry</sub>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-14.0%2B%20Sonoma-111111?style=flat-square&logo=apple" alt="macOS 14+" />
  <img src="https://img.shields.io/badge/Swift-5-F05138?style=flat-square&logo=swift&logoColor=white" alt="Swift 5" />
  <img src="https://img.shields.io/badge/Arch-Universal%20arm64%20%2B%20x86__64-0A84FF?style=flat-square" alt="Universal Binary" />
  <img src="https://img.shields.io/badge/Tests-16%20Passing-34C759?style=flat-square" alt="16 Passing Tests" />
  <img src="https://img.shields.io/badge/Secrets-Keychain%20Only-5856D6?style=flat-square" alt="Keychain Only" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <img src="docs/assets/demo.gif" alt="AirPulse Showcase Walkthrough" width="900" />
</p>

---

**AirPulse (HomeWiFi)** is a native **macOS (`arm64` + `x86_64`)** desktop utility and Menu Bar monitor that works on **any Wi-Fi network** out of the box (home routers, office networks, or personal hotspots), with zero external dependencies, zero hardcoded credentials, and macOS Keychain-only secret storage.

> **Full Technical Architecture & Diagrams:** See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for system diagrams, Nokia RSA/AES auth sequences, circuit-breaker flowcharts, responsive layout thresholds, and data privacy boundaries.

## Key Capabilities

- **Live Menu Bar Bandwidth & 2s/4s Heartbeat:** Displays real-time `↓ / ↑` traffic rates right in the macOS Menu Bar using `getifaddrs` `if_data` byte deltas alongside a live Gateway vs. Internet ping sparkline.
- **Actionable Wi-Fi Doctor (`A+`..`D`):** Deterministic root-cause diagnostic engine that scores signal SNR, router vs. ISP latency/jitter, bufferbloat RPM, neighbor channel crowding, DNS speed, and unrecognized LAN devices with clear fix recommendations.
- **Bonjour mDNS Discovery & Join Alerts:** Scans local subnets (`LocalLANScanner` + Apple `NWBrowser`) to pair MAC vendors and private-MAC flags with friendly device names (e.g., _AirPlay_, _4K HDR_, _AirPrint_) and fires optional macOS `UNUserNotificationCenter` notifications when an unrecognized device joins.
- **DNS Speed Benchmark & 1-Click DoH Profile Exporter:** Measures real UDP DNS wire latency from your Mac to your current network DNS vs. Cloudflare, Quad9, AdGuard, and Google, and exports standard Apple `.mobileconfig` encrypted DNS profiles.
- **HTTPS Site Activity & Blocking (Any Wi-Fi):** Connects to **NextDNS** or **AdGuard Home** (credentials encrypted in macOS Keychain) for per-device domain analytics and 1-click website/app blocking.
- **Neighbor Channel Congestion & Best-Channel Pick:** Plots nearby 2.4 GHz and 5 GHz SSID density with opt-in CoreLocation SSID unlocking and recommends the quietest channel.
- **Extensible `RouterProvider` + Nokia G-140W-F Deep Telemetry:** Auto-detects gateway hardware (`RouterDetector`) and optionally connects to Nokia G-140W-F via native RSA PKCS#1 + AES-128-CBC (`HTTP 299`) for fiber GPON optical Rx power, RAM/CPU temp, safe PSK-preserving channel tuning with automatic undo snapshots, and a 5-CGI firewall/MAC/URL security audit.
- **Demo Showcase Mode (`--demo`):** Launch with synthetic RFC 5737 data so anyone can explore the full UI safely without exposing personal network identifiers.

## Screenshots

<table>
  <tr>
    <td width="50%">
      <strong>Live Bento Overview</strong><br />
      <img src="docs/assets/overview.png" alt="Live Bento Overview" />
    </td>
    <td width="50%">
      <strong>Wi-Fi Doctor &amp; Radio Bands</strong><br />
      <img src="docs/assets/wifi_doctor.png" alt="Wi-Fi Doctor & Bands" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Devices &amp; Bonjour Discovery</strong><br />
      <img src="docs/assets/devices.png" alt="Connected Devices" />
    </td>
    <td width="50%">
      <strong>DNS Benchmark &amp; DoH Profiles</strong><br />
      <img src="docs/assets/dns_benchmark.png" alt="DNS Speed Benchmark" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Per-Device Site Activity</strong><br />
      <img src="docs/assets/security_activity.png" alt="Site Activity" />
    </td>
    <td width="50%">
      <strong>Neighbor Channel Analyzer</strong><br />
      <img src="docs/assets/neighbors.png" alt="Neighbor Channels" />
    </td>
  </tr>
</table>

## Architecture At a Glance

```mermaid
flowchart LR
    UI["SwiftUI Bento Dashboard & Live MenuBarExtra"] --> STATE["AppState (@MainActor + DemoDataFactory)"]
    STATE --> MAC["MacNetwork (CoreWLAN, if_data Telemetry, Bonjour, WiFiDoctor, Ping, SpeedTest)"]
    STATE --> NOKIA["RouterProvider (RouterDetector + Nokia RSA/AES Client & Security Audit)"]
    STATE --> DNS["DNSProtectionClient & DNSBenchmarkRunner (.mobileconfig DoH)"]
    STATE --> STORE["KeychainStore + LocalDatabase + DiagnosticsLogger"]
```

## Quick Start (Build, Test, Package & Demo)

```bash
# 1. Validate Info.plist & run all 15 automated unit + Mock Router/DNS tests
./test.sh

# 2. Compile Universal binary (arm64 + x86_64) & ad-hoc sign build/HomeWiFi.app
./build.sh

# 3. Try the safe synthetic Demo Showcase Mode
./build/HomeWiFi.app/Contents/MacOS/HomeWiFi --demo

# 4. Install into /Applications and launch normally
ditto build/HomeWiFi.app /Applications/HomeWiFi.app
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f /Applications/HomeWiFi.app
open /Applications/HomeWiFi.app
```

### Packaging & Homebrew Cask

- **Build Universal `.dmg`:** Run `./scripts/package_dmg.sh` to create `build/AirPulse-HomeWiFi-Universal.dmg`.
- **Homebrew Cask Template:** Ready-to-customize formula included at [`Homebrew/Casks/airpulse.rb`](Homebrew/Casks/airpulse.rb).
- **CI Workflow:** GitHub Actions macOS runner workflow included at [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Project Structure

- `Resources/` — `Info.plist` (Keychain, Location, Local Network privacy descriptions, local-only ATS), `AppIcon.icns`, and `logo.png`.
- `Sources/Core/` — `KeychainStore.swift`, `LocalDatabase.swift`, `DiagnosticsLogger.swift`, `MacVendorLookup.swift`.
- `Sources/MacNetwork/` — `WiFiInspector.swift`, `LocationPermissionManager.swift`, `NetworkChangeMonitor.swift`, `NetworkTelemetryEngine.swift`, `BonjourDiscovery.swift`, `WiFiDoctor.swift`, `SpeedTestRunner.swift`, `GatewayProbe.swift`, `LocalLANScanner.swift`.
- `Sources/Router/` — `RouterProvider.swift`, `RouterClient.swift`, `NokiaCrypto.swift`, `NokiaParser.swift`, `RouterModels.swift`, `RouterSecurityAudit.swift`.
- `Sources/Security/` — `DNSProtectionClient.swift`, `DNSBenchmark.swift`.
- `Sources/App/` & `Sources/Views/` — `HomeWiFiApp.swift`, `AppState.swift`, `DemoDataFactory.swift`, `DesignSystem.swift`, and 6 responsive SwiftUI views (`OverviewView`, `DevicesView`, `SecurityView`, `WiFiControlsView`, `NeighborsView`, `HistoryView`, `LoginSheet`).
- `Tests/` — `HomeWiFiTests.swift` (16 isolated unit & POSIX-socket Mock Router / Mock DNS tests).
- `scripts/` — `package_dmg.sh` Universal DMG builder.
- `docs/` — [`ARCHITECTURE.md`](docs/ARCHITECTURE.md) and Showcase screenshots / `demo.gif`.

## Contributing, Privacy & Diagnostics

- Want to add another router brand (OpenWrt, UniFi, ASUS, TP-Link)? See [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [`RouterProvider`](Sources/Router/RouterProvider.swift) protocol.
- **Strict Security:** Zero hardcoded credentials, passwords stored exclusively in macOS Keychain, passphrases omitted from snapshots and logs, and read-only router firewall/MAC/URL inspection.
- **Inspect Live Logs (`os.Logger`):**
  ```bash
  /usr/bin/log show --last 5m --predicate 'process == "HomeWiFi" OR subsystem == "local.homewifi.dashboard"'
  ```
