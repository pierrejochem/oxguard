#!/usr/bin/env bash
# Starts a throw-away oxguard daemon for the e2e tests: copy of the shipped config,
# one jail ("e2e") that watches a log file and runs the dummy action, dry-run off.
# Env: OXGUARD_BIN, E2E_DIR, E2E_PORT, OXGUARD_TOKEN
set -euo pipefail
BIN="${OXGUARD_BIN:-$(dirname "$0")/../../target/release/oxguard}"
DIR="${E2E_DIR:-/tmp/oxguard-e2e}"
PORT="${E2E_PORT:-8711}"
: "${OXGUARD_TOKEN:?set OXGUARD_TOKEN (at least 16 characters)}"

rm -rf "$DIR"
mkdir -p "$DIR"
cp -r "$(dirname "$0")/../../config" "$DIR/etc"
mkdir -p "$DIR/etc/jail.d" "$DIR/etc/fail2ban.d"
# Country lookup against MaxMind's test database: no network, known addresses.
GEOIP_DB="$(cd "$(dirname "$0")/../.." && pwd)/crates/oxguard/tests/data/GeoIP2-Country-Test.mmdb"
cat > "$DIR/etc/fail2ban.d/e2e.local" <<CONF
[Definition]
geoip    = maxmind
geoip_db = $GEOIP_DB
CONF
: > "$DIR/auth.log"
cat > "$DIR/etc/jail.d/e2e.local" <<CONF
[e2e]
enabled  = true
filter   = sshd
backend  = polling
logpath  = $DIR/auth.log
maxretry = 3
findtime = 10m
bantime  = 1h
action   = dummy[target=$DIR/actions.log]
CONF

exec "$BIN" -c "$DIR/etc" run --listen "127.0.0.1:$PORT" --db "$DIR/oxguard.db" --token-file "$DIR/token"
