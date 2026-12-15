#!/bin/bash
# Create build/<APP_NAME>-<VERSION>.dmg and .zip from build/<APP_NAME>.app
# Optional: NOTARY_PROFILE=<keychain profile from `xcrun notarytool store-credentials`> to notarize + staple
set -euo pipefail
cd "$(dirname "$0")/.."

APP_NAME="${APP_NAME:-DriveKey}"
VERSION="${VERSION:-$(tr -d '[:space:]' < VERSION)}"
APP="build/$APP_NAME.app"
DMG="build/$APP_NAME-$VERSION.dmg"
ZIP="build/$APP_NAME-$VERSION.zip"
[ -d "$APP" ] || { echo "Run scripts/build.sh first"; exit 1; }

STAGE=$(mktemp -d)
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
rm -f "$DMG" "$ZIP"
hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null
rm -rf "$STAGE"

if [ -n "${NOTARY_PROFILE:-}" ]; then
  xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$DMG"
fi

ditto -c -k --keepParent "$APP" "$ZIP"
echo "Packaged: $DMG"
echo "          $ZIP"
