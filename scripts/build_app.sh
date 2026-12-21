#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

ARCH="${1:-$(uname -m)}"
APP_DIR="${2:-$ROOT_DIR/build/VeloVPN.app}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
if [[ "$APP_DIR" != /* ]]; then
  APP_DIR="$ROOT_DIR/$APP_DIR"
fi

case "$ARCH" in
  arm64|x86_64)
    echo "==> Building release binaries (VeloVPN & velovpn-core) for $ARCH..."
    swift build -c release --arch "$ARCH"
    BIN_DIR="$(swift build -c release --arch "$ARCH" --show-bin-path)"
    ;;
  universal)
    echo "==> Building universal release binaries (arm64 + x86_64)..."
    swift build -c release --arch arm64 --arch x86_64
    BIN_DIR="$ROOT_DIR/.build/apple/Products/Release"
    ;;
  *)
    echo "错误: 不支持的架构 '$ARCH'，可选: arm64 | x86_64 | universal"
    exit 2
    ;;
esac

OLD_APP_DIR="$ROOT_DIR/build/UniVPNClient.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RESOURCES_DIR="$APP_DIR/Contents/Resources"
ICONSET_DIR="$ROOT_DIR/build/AppIcon.iconset"

echo "==> Generating native macOS AppIcon.icns..."
swift "$ROOT_DIR/scripts/generate_icon.swift" "$ICONSET_DIR"
mkdir -p "$RESOURCES_DIR"
iconutil -c icns "$ICONSET_DIR" -o "$RESOURCES_DIR/AppIcon.icns"
rm -rf "$ICONSET_DIR"

echo "==> Assembling app bundle at $APP_DIR..."
if [[ "$APP_DIR" == "$ROOT_DIR/build/VeloVPN.app" ]]; then
  rm -rf "$OLD_APP_DIR"
fi
rm -rf "$MACOS_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$BIN_DIR/VeloVPN" "$MACOS_DIR/VeloVPN"
cp "$BIN_DIR/velovpn-core" "$MACOS_DIR/velovpn-core"
chmod +x "$MACOS_DIR/VeloVPN" "$MACOS_DIR/velovpn-core"

cat > "$APP_DIR/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleExecutable</key>
    <string>VeloVPN</string>
    <key>CFBundleIdentifier</key>
    <string>com.zwp2019.velovpn</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>VeloVPN</string>
    <key>CFBundleDisplayName</key>
    <string>VeloVPN</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.2.1</string>
    <key>CFBundleVersion</key>
    <string>4</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

if [[ "$SIGN_IDENTITY" == "-" ]]; then
  echo "==> Ad-hoc signing $APP_DIR..."
  codesign --force --deep --sign - "$APP_DIR"
else
  echo "==> Developer ID signing $APP_DIR with '$SIGN_IDENTITY' (Hardened Runtime + timestamp)..."
  codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$MACOS_DIR/velovpn-core"
  codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$MACOS_DIR/VeloVPN"
  codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$APP_DIR"
  codesign --verify --deep --strict --verbose=2 "$APP_DIR"
fi
touch "$APP_DIR"

echo "==> Done! App bundle ready at:"
echo "    $APP_DIR"
