#!/bin/sh
set -e
# stop on removal or purge, but not on upgrade (deb passes "upgrade", rpm passes 1)
case "$1" in
    remove|purge|0)
        if [ -d /run/systemd/system ]; then
            systemctl disable --now oxguard >/dev/null 2>&1 || true
        fi
        ;;
esac
exit 0
