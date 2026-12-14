#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
SDK_PATH="$(xcrun --show-sdk-path)"
ARCH="$(uname -m)"
OUT_BIN="$PROJECT_DIR/build/HomeWiFiTests"

mkdir -p "$PROJECT_DIR/build"

echo "Validating Resources/Info.plist..."
/usr/bin/plutil -lint "$PROJECT_DIR/Resources/Info.plist"

SWIFT_SOURCES=(
  "$PROJECT_DIR/Sources/Core/KeychainStore.swift"
  "$PROJECT_DIR/Sources/Core/LocalDatabase.swift"
  "$PROJECT_DIR/Sources/Core/DiagnosticsLogger.swift"
  "$PROJECT_DIR/Sources/Core/MacVendorLookup.swift"
  "$PROJECT_DIR/Sources/MacNetwork/WiFiInspector.swift"
  "$PROJECT_DIR/Sources/MacNetwork/LocationPermissionManager.swift"
  "$PROJECT_DIR/Sources/MacNetwork/NetworkChangeMonitor.swift"
  "$PROJECT_DIR/Sources/MacNetwork/NetworkTelemetryEngine.swift"
  "$PROJECT_DIR/Sources/MacNetwork/BonjourDiscovery.swift"
  "$PROJECT_DIR/Sources/MacNetwork/WiFiDoctor.swift"
  "$PROJECT_DIR/Sources/MacNetwork/SpeedTestRunner.swift"
  "$PROJECT_DIR/Sources/MacNetwork/GatewayProbe.swift"
  "$PROJECT_DIR/Sources/MacNetwork/LocalLANScanner.swift"
  "$PROJECT_DIR/Sources/Router/NokiaCrypto.swift"
  "$PROJECT_DIR/Sources/Router/NokiaParser.swift"
  "$PROJECT_DIR/Sources/Router/RouterModels.swift"
  "$PROJECT_DIR/Sources/Router/RouterSecurityAudit.swift"
  "$PROJECT_DIR/Sources/Router/RouterClient.swift"
  "$PROJECT_DIR/Sources/Router/RouterProvider.swift"
  "$PROJECT_DIR/Sources/Security/DNSProtectionClient.swift"
  "$PROJECT_DIR/Sources/Security/DNSBenchmark.swift"
  "$PROJECT_DIR/Sources/App/DemoDataFactory.swift"
  "$PROJECT_DIR/Sources/App/AppState.swift"
  "$PROJECT_DIR/Tests/HomeWiFiTests.swift"
)

echo "Compiling HomeWiFiTests ($ARCH)..."
/usr/bin/swiftc \
  -swift-version 5 \
  -target "${ARCH}-apple-macosx14.0" \
  -sdk "$SDK_PATH" \
  -parse-as-library \
  -framework AppKit \
  -framework CoreLocation \
  -framework CoreWLAN \
  -framework Network \
  -framework Security \
  -framework UserNotifications \
  "${SWIFT_SOURCES[@]}" \
  -o "$OUT_BIN"

echo "Running automated unit & Mock Nokia Router integration tests..."
"$OUT_BIN"
