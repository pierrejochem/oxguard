#!/bin/sh
set -e
install -d -m 0700 /var/lib/oxguard
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
echo "oxguard installed. Enable it with: systemctl enable --now oxguard"
echo "Configuration: /etc/oxguard   Dashboard: http://127.0.0.1:8710   Token: /var/lib/oxguard/token"
exit 0
