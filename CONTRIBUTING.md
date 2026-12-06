# Contributing to AirPulse (HomeWiFi)

Contributions are very welcome—especially new router adapters, Bonjour service identifiers, OUI vendor mappings, and UI polish!

## Development Setup

1. Ensure Xcode Command Line Tools (`swiftc`) on macOS 14+ (Sonoma or newer).
2. Run the full test suite (all 15 unit & POSIX-socket integration tests):
   ```bash
   ./test.sh
   ```
3. Build the Universal (`arm64` + `x86_64`) app bundle:
   ```bash
   ./build.sh
   ```
4. Launch **Demo Showcase Mode** without exposing real network data:
   ```bash
   ./build/HomeWiFi.app/Contents/MacOS/HomeWiFi --demo
   ```

## How to Add Support for a New Router Brand

AirPulse works on **any Wi-Fi router** in Universal Mac Mode out of the box. To add deep hardware telemetry and radio controls for another router (e.g., OpenWrt, ASUS, TP-Link, UniFi):

1. Create a new actor in `Sources/Router/<Brand>RouterProvider.swift` conforming to [`RouterProvider`](Sources/Router/RouterProvider.swift):
   - `login(credentials:)`
   - `fetchDashboard(nicknames:forceProbeStaInfo:)`
   - `applyWiFiSettings(draft:reason:)`
   - `fetchSecurityAudit(bundle:dnsConnected:)`
2. Add your router's login page/header signature to `RouterDetector.classifyLoginPage(html:serverHeader:)` in `Sources/Router/RouterProvider.swift`.
3. Add a lightweight POSIX-socket mock server test in `Tests/HomeWiFiTests.swift` verifying login, telemetry parsing, and wrong-password rejection.
4. Register the new source file in `build.sh` and `test.sh`.

## Security & Privacy Rules (Strict)

- **Zero hardcoded credentials, passwords, API keys, or personal LAN IPs/MACs.**
- Store secrets exclusively in macOS Keychain via `KeychainStore`.
- Never log decrypted Wi-Fi passphrases, CSRF tokens, or API secrets.
- Always save a pre-change `WiFiConfigSnapshot` before modifying router wireless settings.
