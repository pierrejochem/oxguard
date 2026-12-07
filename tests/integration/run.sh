#!/usr/bin/env bash
# End-to-end test of the oxguard .deb on a real Ubuntu host (24.04, 26.04).
#
# Installs the package, loads a jail that watches a log file, starts the systemd
# service, feeds it failed ssh logins and checks that the offender is banned and
# can be unbanned through the API. Needs root, systemd, curl and jq.
#
# Usage: sudo tests/integration/run.sh path/to/oxguard_<version>_amd64.deb
set -Eeuo pipefail

DEB="$(realpath "${1:?usage: $0 path/to/oxguard.deb}")" # apt needs a path with a slash
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }

API="http://127.0.0.1:8710/api/v1"
LOG=/var/log/oxguard-it.log
DUMMY=/run/oxguard-it.dummy
BAD_IP=203.0.113.7    # TEST-NET-3, never routable
QUIET_IP=203.0.113.8  # fails once, stays below maxretry

step() { printf '\n==> %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
assert() { local msg=$1; shift; "$@" || fail "$msg"; }

on_error() {
  local line=$1
  printf '\nFAILED at line %s\n' "$line" >&2
  systemctl status oxguard --no-pager -l 2>&1 | tail -n 30 >&2 || true
  journalctl -u oxguard --no-pager -n 100 >&2 || true
}
trap 'on_error $LINENO' ERR

api() { curl -fsS -H "Authorization: Bearer $TOKEN" "$@"; }

# Poll until a command succeeds, up to $1 seconds.
wait_for() {
  local secs=$1 what=$2; shift 2
  for _ in $(seq "$secs"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "timed out after ${secs}s waiting for: $what"
}

step "Host"
. /etc/os-release
echo "$PRETTY_NAME ($(uname -m)), systemd $(systemctl --version | head -n1)"
[ -d /run/systemd/system ] || fail "systemd is not running on this host"

step "Install $DEB"
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$DEB"
assert "binary missing" test -x /usr/bin/oxguard
assert "unit file missing" test -f /usr/lib/systemd/system/oxguard.service
assert "jail.conf missing" test -f /etc/oxguard/jail.conf
assert "state dir must be 0700" test "$(stat -c %a /var/lib/oxguard)" = 700
oxguard --version
PKG_VERSION=$(dpkg-deb -f "$DEB" Version)
PKG_VERSION=${PKG_VERSION%-*} # drop the package release suffix (0.1.0-1 -> 0.1.0)
oxguard --version | grep -qF "$PKG_VERSION" || fail "oxguard --version is not $PKG_VERSION"

step "Shipped configuration loads"
oxguard -c /etc/oxguard check

step "Add an integration jail"
install -m 0640 /dev/null "$LOG"
cat > /etc/oxguard/jail.d/integration.local <<EOF
[integration]
enabled  = true
filter   = sshd
backend  = polling
logpath  = $LOG
maxretry = 3
findtime = 10m
bantime  = 10m
action   = dummy[target=$DUMMY]
EOF
oxguard -c /etc/oxguard check | tee /tmp/oxguard-check.txt
assert "jail 'integration' not loaded" grep -q '^ok *integration' /tmp/oxguard-check.txt

step "Filter matches ssh failures (oxguard regex)"
fail_line() { # <ip> <port>
  printf '%s %s sshd[%s]: Failed password for invalid user admin from %s port %s ssh2\n' \
    "$(date '+%b %e %H:%M:%S')" "$(hostname -s)" "$RANDOM" "$1" "$2"
}
SAMPLE=$(mktemp)
fail_line "$BAD_IP" 4001 > "$SAMPLE"
echo "$(date '+%b %e %H:%M:%S') $(hostname -s) sshd[1]: Accepted publickey for ci from 198.51.100.1 port 22 ssh2" >> "$SAMPLE"
oxguard -c /etc/oxguard regex sshd "$SAMPLE" | tee /tmp/oxguard-regex.txt
assert "expected exactly 1 matched line" grep -q ' 1 matched' /tmp/oxguard-regex.txt
assert "expected $BAD_IP in the result" grep -q "$BAD_IP" /tmp/oxguard-regex.txt

step "Start the service"
systemctl enable --now oxguard
wait_for 30 "oxguard.service active" systemctl is-active --quiet oxguard
wait_for 30 "API token file" test -s /var/lib/oxguard/token
assert "token file must be 0600" test "$(stat -c %a /var/lib/oxguard/token)" = 600
TOKEN=$(cat /var/lib/oxguard/token)
wait_for 30 "API answering" api "$API/status"

step "API is protected, dashboard is served"
code=$(curl -s -o /dev/null -w '%{http_code}' "$API/status")
assert "unauthenticated /status must be 401, got $code" test "$code" = 401
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8710/)
assert "dashboard must answer 200, got $code" test "$code" = 200
api "$API/status" | jq -e '.jails_active >= 1' >/dev/null || fail "no active jail"
api "$API/jails" | jq -e 'map(.name) | index("integration")' >/dev/null || fail "jail not listed"

step "Brute force gets banned"
fail_line "$QUIET_IP" 5001 >> "$LOG"
for p in 4001 4002 4003; do fail_line "$BAD_IP" "$p" >> "$LOG"; done
banned() { api "$API/bans" | jq -e --arg ip "$BAD_IP" 'map(.ip) | index($ip) != null'; }
wait_for 45 "$BAD_IP to be banned" banned
api "$API/bans" | jq -e --arg ip "$QUIET_IP" 'map(.ip) | index($ip) == null' >/dev/null \
  || fail "$QUIET_IP was banned after a single failure"
wait_for 10 "ban action to run" grep -qxF "+$BAD_IP" "$DUMMY"
api "$API/status" | jq -e '.bans_total >= 1' >/dev/null || fail "bans_total not updated"

step "Unban via API"
api -X POST -H 'Content-Type: application/json' -d "{\"ip\":\"$BAD_IP\"}" \
  "$API/jails/integration/unban" >/dev/null
wait_for 10 "unban action to run" grep -qxF -- "-$BAD_IP" "$DUMMY"
api "$API/bans" | jq -e --arg ip "$BAD_IP" 'map(.ip) | index($ip) == null' >/dev/null \
  || fail "$BAD_IP still listed after unban"

step "Restart keeps working"
systemctl restart oxguard
wait_for 30 "API after restart" api "$API/status"

step "Stop and remove"
systemctl stop oxguard
assert "service still active after stop" bash -c '! systemctl is-active --quiet oxguard'
apt-get remove -y -qq oxguard
assert "binary still present after remove" test ! -e /usr/bin/oxguard
assert "config must survive remove" test -f /etc/oxguard/jail.conf

printf '\nOK: oxguard integration test passed on %s\n' "$PRETTY_NAME"
