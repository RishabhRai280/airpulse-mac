#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="HomeWiFi"
BUILD_DIR="$PROJECT_DIR/build"
APP_BUNDLE="$BUILD_DIR/$APP_NAME.app"
CONTENTS_DIR="$APP_BUNDLE/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"

SDK_PATH="$(xcrun --show-sdk-path)"

rm -rf "$APP_BUNDLE"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$PROJECT_DIR/Resources/Info.plist" "$CONTENTS_DIR/Info.plist"
if [ -f "$PROJECT_DIR/Resources/AppIcon.icns" ]; then
  cp "$PROJECT_DIR/Resources/AppIcon.icns" "$RESOURCES_DIR/AppIcon.icns"
fi
printf "APPL????" > "$CONTENTS_DIR/PkgInfo"

SWIFT_FILES=(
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
  "$PROJECT_DIR/Sources/Views/DesignSystem.swift"
  "$PROJECT_DIR/Sources/Views/LoginSheet.swift"
  "$PROJECT_DIR/Sources/Views/OverviewView.swift"
  "$PROJECT_DIR/Sources/Views/DevicesView.swift"
  "$PROJECT_DIR/Sources/Views/SecurityView.swift"
  "$PROJECT_DIR/Sources/Views/WiFiControlsView.swift"
  "$PROJECT_DIR/Sources/Views/NeighborsView.swift"
  "$PROJECT_DIR/Sources/Views/HistoryView.swift"
  "$PROJECT_DIR/Sources/App/HomeWiFiApp.swift"
)

ARM_BIN="$BUILD_DIR/${APP_NAME}_arm64"
X86_BIN="$BUILD_DIR/${APP_NAME}_x86_64"

echo "Compiling $APP_NAME (arm64) against $SDK_PATH..."
/usr/bin/swiftc \
  -O \
  -swift-version 5 \
  -target "arm64-apple-macosx14.0" \
  -sdk "$SDK_PATH" \
  -parse-as-library \
  -framework AppKit \
  -framework SwiftUI \
  -framework CoreLocation \
  -framework CoreWLAN \
  -framework Security \
  -framework Charts \
  -framework Network \
  -framework UserNotifications \
  "${SWIFT_FILES[@]}" \
  -o "$ARM_BIN"

echo "Compiling $APP_NAME (x86_64) against $SDK_PATH..."
/usr/bin/swiftc \
  -O \
  -swift-version 5 \
  -target "x86_64-apple-macosx14.0" \
  -sdk "$SDK_PATH" \
  -parse-as-library \
  -framework AppKit \
  -framework SwiftUI \
  -framework CoreLocation \
  -framework CoreWLAN \
  -framework Security \
  -framework Charts \
  -framework Network \
  -framework UserNotifications \
  "${SWIFT_FILES[@]}" \
  -o "$X86_BIN"

echo "Combining arm64 + x86_64 into Universal macOS binary..."
/usr/bin/lipo -create "$ARM_BIN" "$X86_BIN" -output "$MACOS_DIR/$APP_NAME"
rm -f "$ARM_BIN" "$X86_BIN"
/usr/bin/lipo -info "$MACOS_DIR/$APP_NAME"

echo "Signing $APP_BUNDLE (ad-hoc local signature for Keychain & Local Network permissions)..."
/usr/bin/codesign --force --deep --sign - "$APP_BUNDLE"

echo "Built Universal App: $APP_BUNDLE"
