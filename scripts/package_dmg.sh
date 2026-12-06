#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_BUNDLE="$PROJECT_DIR/build/HomeWiFi.app"
STAGE_DIR="$PROJECT_DIR/build/dmg_stage"
DMG_OUT="$PROJECT_DIR/build/AirPulse-HomeWiFi-Universal.dmg"

if [ ! -d "$APP_BUNDLE" ]; then
  "$PROJECT_DIR/build.sh"
fi

rm -rf "$STAGE_DIR" "$DMG_OUT"
mkdir -p "$STAGE_DIR"
cp -R "$APP_BUNDLE" "$STAGE_DIR/HomeWiFi.app"
ln -s /Applications "$STAGE_DIR/Applications"

/usr/bin/hdiutil create \
  -volname "AirPulse (HomeWiFi)" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDZO \
  "$DMG_OUT"

rm -rf "$STAGE_DIR"
echo "Created DMG: $DMG_OUT"
