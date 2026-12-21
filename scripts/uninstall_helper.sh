#!/usr/bin/env bash
set -euo pipefail

echo "==> 卸载 VeloVPN 免密后台服务..."
sudo launchctl bootout system/com.local.velovpn.helper 2>/dev/null || true
sudo launchctl bootout system/com.local.univpn.helper 2>/dev/null || true
sudo rm -f /Library/LaunchDaemons/com.local.velovpn.helper.plist /Library/LaunchDaemons/com.local.univpn.helper.plist
sudo rm -f /Library/PrivilegedHelperTools/com.local.velovpn.helper /Library/PrivilegedHelperTools/com.local.univpn.helper
sudo rm -f /var/run/velovpn-helper.sock /var/run/univpn-helper.sock
echo "==> 卸载完成。"
