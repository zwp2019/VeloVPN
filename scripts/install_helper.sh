#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_SRC="$ROOT_DIR/build/UniVPNClient.app/Contents/MacOS/univpn-core"
if [[ ! -x "$CORE_SRC" ]]; then
  CORE_SRC="$ROOT_DIR/.build/release/univpn-core"
fi
if [[ ! -x "$CORE_SRC" ]]; then
  echo "错误: 未找到 univpn-core，请先运行 ./scripts/build_app.sh"
  exit 1
fi

HELPER_DST="/Library/PrivilegedHelperTools/com.local.univpn.helper"
PLIST_DST="/Library/LaunchDaemons/com.local.univpn.helper.plist"

TMP_PLIST="$(mktemp /tmp/univpn-helper-XXXXXX.plist)"
trap 'rm -f "$TMP_PLIST"' EXIT

cat > "$TMP_PLIST" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.local.univpn.helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/PrivilegedHelperTools/com.local.univpn.helper</string>
        <string>--daemon</string>
        <string>/var/run/univpn-helper.sock</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
EOF

echo "==> 安装免密后台服务 (需要输入一次管理员密码)..."
sudo mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons
sudo cp "$CORE_SRC" "$HELPER_DST"
sudo chown root:wheel "$HELPER_DST"
sudo chmod 755 "$HELPER_DST"

sudo cp "$TMP_PLIST" "$PLIST_DST"
sudo chown root:wheel "$PLIST_DST"
sudo chmod 644 "$PLIST_DST"

sudo launchctl bootout system/com.local.univpn.helper 2>/dev/null || true
sudo launchctl bootstrap system "$PLIST_DST"
echo "==> 安装完成！以后连接 UniVPN 不再弹出管理员密码框。"
