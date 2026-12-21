#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Building release binaries (UniVPNApp & univpn-core)..."
swift build -c release

APP_DIR="$ROOT_DIR/build/UniVPNClient.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RESOURCES_DIR="$APP_DIR/Contents/Resources"
ICONSET_DIR="$ROOT_DIR/build/AppIcon.iconset"

echo "==> Generating native macOS AppIcon.icns..."
swift "$ROOT_DIR/scripts/generate_icon.swift" "$ICONSET_DIR"
mkdir -p "$RESOURCES_DIR"
iconutil -c icns "$ICONSET_DIR" -o "$RESOURCES_DIR/AppIcon.icns"
rm -rf "$ICONSET_DIR"

echo "==> Assembling app bundle at $APP_DIR..."
rm -rf "$MACOS_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp ".build/release/UniVPNApp" "$MACOS_DIR/UniVPNApp"
cp ".build/release/univpn-core" "$MACOS_DIR/univpn-core"
chmod +x "$MACOS_DIR/UniVPNApp" "$MACOS_DIR/univpn-core"

cat > "$APP_DIR/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleExecutable</key>
    <string>UniVPNApp</string>
    <key>CFBundleIdentifier</key>
    <string>com.local.univpnclient</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>UniVPNClient</string>
    <key>CFBundleDisplayName</key>
    <string>UniVPN 客户端</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.1.0</string>
    <key>CFBundleVersion</key>
    <string>2</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

echo "==> Ad-hoc signing $APP_DIR..."
codesign --force --deep --sign - "$APP_DIR"
touch "$APP_DIR"

echo "==> Done! App bundle ready at:"
echo "    $APP_DIR"
