#!/bin/bash
# Build build/<APP_NAME>.app (universal: arm64 + x86_64)
# Requires Xcode Command Line Tools:  xcode-select --install
#
# Optional environment variables:
#   APP_NAME      (default: DriveKey, no spaces)
#   BUNDLE_ID     (default: io.github.issei-madogiwa.DriveKey)
#   DEVELOPER_ID  "Developer ID Application: Your Name (TEAMID)" -> hardened-runtime signing for notarization
set -euo pipefail
cd "$(dirname "$0")/.."

APP_NAME="${APP_NAME:-DriveKey}"
BUNDLE_ID="${BUNDLE_ID:-io.github.issei-madogiwa.${APP_NAME}}"
VERSION="${VERSION:-$(tr -d '[:space:]' < VERSION)}"
OUT=build
APP="$OUT/$APP_NAME.app"

rm -rf "$APP" "$OUT/AppIcon.iconset"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$OUT/AppIcon.iconset"

# Icon (.icns) from assets/AppIcon.png
for s in 16 32 128 256 512; do
  sips -z $s $s assets/AppIcon.png --out "$OUT/AppIcon.iconset/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) assets/AppIcon.png --out "$OUT/AppIcon.iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$OUT/AppIcon.iconset" -o "$APP/Contents/Resources/AppIcon.icns"

clang -fobjc-arc -O2 -Wall \
  -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 \
  -DAPP_NAME="$APP_NAME" \
  -framework Cocoa -framework IOKit \
  -o "$APP/Contents/MacOS/$APP_NAME" src/main.m

sed -e "s/__APP_NAME__/$APP_NAME/g" -e "s/__BUNDLE_ID__/$BUNDLE_ID/g" -e "s/__VERSION__/$VERSION/g" \
  Info.plist.in > "$APP/Contents/Info.plist"

if [ -n "${DEVELOPER_ID:-}" ]; then
  codesign --force --options runtime --timestamp --sign "$DEVELOPER_ID" "$APP"
else
  codesign --force --sign - "$APP"     # ad-hoc (fine for local use)
fi

echo "Built: $APP  (v$VERSION)"
