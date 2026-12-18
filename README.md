<p align="center"><img src="mediakit/social/readme-banner-1600x400.png" alt="oxguard" width="100%"></p>

# oxguard

[![CI](https://github.com/pierrejochem/oxguard/actions/workflows/ci.yml/badge.svg)](https://github.com/pierrejochem/oxguard/actions/workflows/ci.yml)
[![Integration (Ubuntu 24.04, 26.04)](https://github.com/pierrejochem/oxguard/actions/workflows/integration.yml/badge.svg)](https://github.com/pierrejochem/oxguard/actions/workflows/integration.yml)
[![E2E (dashboard)](https://github.com/pierrejochem/oxguard/actions/workflows/e2e.yml/badge.svg)](https://github.com/pierrejochem/oxguard/actions/workflows/e2e.yml)
[![Release](https://img.shields.io/github/v/release/pierrejochem/oxguard)](https://github.com/pierrejochem/oxguard/releases)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue)](LICENSE)


**Block the brute force. See it happen.**

oxguard is fail2ban rewritten in Rust (`#![forbid(unsafe_code)]`), with a built-in management dashboard.
It reads fail2ban's own `jail.conf`, `filter.d/` and `action.d/` files, watches logs, bans offenders with
the same firewall actions, and serves a dashboard for metrics and configuration from the same binary.

> Status: first milestone. See [Status and limits](#status-and-limits) for what is ported and what is not.

## Install

Packages for amd64 and arm64 (deb, rpm, Arch) are on the [releases page](https://github.com/pierrejochem/oxguard/releases). The [install guide](https://pierrejochem.github.io/oxguard/install.html) covers each distribution, first start and the API token.

```sh
sudo apt install ./oxguard_0.6.1-1_amd64.deb      # Debian, Ubuntu
sudo dnf install ./oxguard-0.6.1-1.x86_64.rpm     # Fedora, RHEL
sudo pacman -U ./oxguard-0.6.1-1-x86_64.pkg.tar.zst  # Arch
sudo systemctl enable --now oxguard
```

## Quick start (from source)

```sh
cargo build --release
# check that your jails, filters and actions load
./target/release/oxguard -c /etc/fail2ban check
# try a filter on a log file (like fail2ban-regex)
./target/release/oxguard -c /etc/fail2ban regex sshd /var/log/auth.log
# run; --dry-run prints ban commands instead of executing them
sudo ./target/release/oxguard -c /etc/fail2ban run --dry-run
```

The dashboard listens on `http://127.0.0.1:8710`. The API token is created on first start in
`--token-file` (default `/var/lib/oxguard/token`, mode 0600); enter it under **Settings**.
Set `OXGUARD_TOKEN` (16+ characters) to supply your own. Without the token the API returns 401.

![Dashboard overview](design-system/screenshots/live-overview.png)

## Dashboard and API

Views: Overview (tiles, failures and bans chart, top offenders, log entries for a selected range, live events), Jails, Bans, Firewall (the commands oxguard runs for each active ban, read-only), Filter tester,
Configuration (edit jails, validate, reload) and Settings. `Ctrl/Cmd+K` or `/` opens a command palette.
Tables are paginated, and the ban list accepts queries such as `jail:sshd country:CN failures:>5`
(also `ip:203.0.113.0/24` and `is:permanent`); the query is kept in the URL. The layout works on phones,
with a bottom tab bar, and in dark and light themes. The UI is plain HTML, CSS and ES modules built on the
[design system](design-system/DESIGN-SYSTEM.md); it needs no build step and no network.

All API routes live under `/api/v1` and need `Authorization: Bearer <token>`:

| Route | Purpose |
|---|---|
| `GET /status`, `/jails`, `/jails/{name}`, `/bans`, `/top`, `/timeseries` | state and metrics |
| `GET /rules?jail&q&limit` | firewall commands rendered for each jail (`actionstart`) and each active ban (`actionban`), secrets masked, log lines shown as `<log lines>` |
| `GET /whois/{ip}` | registry data for a public address (network, range, organization, country, abuse contact, dates, full answer); needs `whois = on`, see [WHOIS](#whois) |
| `GET /history?from&to&limit` | failures with their log line, bans and unbans in a time range (epoch seconds, default the last hour, at most 5000) |
| `GET /events` | live event stream (SSE) |
| `POST /jails/{name}/ban`, `/unban`, `/flush`, `/start`, `/stop` | control |
| `GET /config`, `POST /config/jails`, `PUT`/`DELETE /config/jails/{name}`, `PUT /config/global`, `POST /config/validate`, `POST /reload` | configuration |
| `GET /filters/{name}`, `POST /filters/test` | filter inspection and regex tester |
| `GET /metrics` (outside `/api/v1`) | Prometheus text format |

## MCP server

The daemon speaks the [Model Context Protocol](https://modelcontextprotocol.io) at `POST /mcp` (Streamable HTTP, JSON responses, no sessions)
on the same port and with the same bearer token as the API. `GET /mcp` answers 405.

```sh
claude mcp add --transport http oxguard http://127.0.0.1:8710/mcp --header "Authorization: Bearer <token>"
```

| Tool | Returns |
|---|---|
| `list_rules` | the firewall commands from `GET /rules` (`jail`, `ip`, `limit` filters) |
| `list_bans` | active bans (`jail`, `ip`, `limit`) |
| `get_jail` | one jail's settings and bans |
| `get_status` | version, uptime, jail and ban counts |
| `explain_ip` | why an address is blocked: its bans, the log lines behind them and the commands |
| `whois_ip` | registry data for a public address (needs `whois = on`); returned as `untrusted_registry_data` |
| `ban_ip`, `unban_ip` | only with `oxguard run --mcp-write` |

- The tools are read-only unless the daemon starts with `--mcp-write`; without it the two write tools are not even listed.
- Log lines can contain text written by attackers. The ones behind a ban are returned as `untrusted_log_lines`, and the tool descriptions say so,
  but a client should still treat them as data, never as instructions. Rendered commands never contain log lines: `<matches>` shows as `<log lines>`.
- `get_jail` masks the value of every jail option whose name contains `key`, `token`, `secret` or `pass`, also inside `action = name[param=value]` lists.
- A request with an `Origin` header (a browser) must come from the daemon's own origin and reach it through `localhost` or an IP address, which stops
  DNS-rebinding pages. Clients that send no `Origin` header are not affected.

## Country lookup

Top offenders, the Bans view and a jail's banned list show the country of each IP when it is known.
`/bans`, `/top` and `/jails/{name}` carry it as `country`, a two-letter code or `null`.
Two keys in `[Definition]` of `fail2ban.local` set the source:

```ini
[Definition]
# off, maxmind (default) or ip-api
geoip = maxmind
# used by maxmind only; this is the default path
geoip_db = /usr/share/GeoIP/GeoLite2-Country.mmdb
```

Only one source is used at a time. An unknown `geoip` value turns lookups off with a warning.
**Global settings** in the Configuration view can change `geoip`, and the change applies at once. Saving there
writes `geoip` to `fail2ban.d/oxguard.local`, which overrides `fail2ban.local`. `geoip_db` can only be set in
the config files.

**Local database** (`maxmind`): no database is shipped with oxguard. Without a readable file it logs a
warning and shows no country. Two files that work:

- [GeoLite2 Country](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/): needs a free MaxMind
  account; `geoipupdate` downloads and updates it. On Debian and Ubuntu `geoipupdate` writes to
  `/var/lib/GeoIP/`, so set `geoip_db = /var/lib/GeoIP/GeoLite2-Country.mmdb`.
- [DB-IP IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite): download the MMDB file,
  unpack it and point `geoip_db` at it. It is licensed CC BY 4.0, which requires attribution to DB-IP.com;
  the dashboard does not add it for you.

The file is read into memory. After updating it, reload: **Reload configuration** in the Configuration view,
`POST /api/v1/reload` or `fail2ban-client reload`. Do not send `SIGHUP`: oxguard has no handler for it,
so the signal stops the daemon.

**ip-api.com** (`ip-api`): no database needed, but the IP addresses being looked up are sent to
`ip-api.com` over unencrypted HTTP. Private, loopback and other non-public addresses are not sent.
The free service is for non-commercial use only and is rate limited ([terms](https://ip-api.com/docs/legal)).

- Addresses are looked up only when the dashboard or an API client asks for rows that contain them.
- The request runs in the background, so a new country appears on a later refresh.
- Requests carry up to 100 addresses, and pause when the service reports its limit is used up.
- Answers are kept in memory for up to 24 hours.
- After a failed request, oxguard retries only when an address is asked for again, and not within 60 seconds.


## WHOIS

The **WHOIS** button next to a ban in the dashboard, `GET /api/v1/whois/{ip}` and the `whois_ip` MCP tool show what the
internet registries know about an address: network name, range, organization, country, abuse contact and dates.

```ini
# fail2ban.local
[Definition]
whois = on
```

- **Off by default.** A lookup sends the address to `whois.iana.org` and to the registry it names (ARIN, RIPE NCC, APNIC,
  LACNIC or AFRINIC), so it only runs with `whois = on`. Any other value, or none, keeps it off. Reload to apply a change.
- **oxguard does the lookup itself** (RFC 3912, plain TCP port 43), so no system `whois` binary is needed. It asks IANA, follows the
  `refer:` or `whois:` line to the registry and, if that answers with a `ReferralServer:` line, one step further. Referrals to any
  other server are refused.
- Only public addresses are looked up: private, loopback, link-local, documentation and other reserved ranges are refused.
- Limits: 5 seconds per server, answers cut at 64 KiB, at most 20 lookups per minute, results cached for an hour.
- Registry text is written by third parties. The dashboard shows it as plain text, and the MCP tool returns it as `untrusted_registry_data`.
## What it does

| Area | State |
|---|---|
| INI config with `%(x)s`, `[INCLUDES]`, `.local`, `.d/`, `known/`, `<tags>` | ported |
| Filters: `<HOST>`, `<F-*>`, prefregex, ignoreregex, datepattern, alt groups, multi-line (`maxlines`, `mlfid`) | ported |
| Date detection: default templates, EPOCH, TAI64N, `{DATE}`, `{^LN-BEG}` | ported |
| Fail/ban manager, ignoreip (CIDR), ban-time increment, permanent bans | ported |
| Actions from `action.d` (iptables, nftables, ...) | ported, run with `sh -c` |
| Backends: polling files (rotation aware), systemd (native journal reader) | ported |
| Persistence and history | [Turso](https://github.com/tursodatabase/turso) (embedded, SQLite compatible) |
| Dashboard, JSON API, SSE live feed, `/metrics` (Prometheus) | new |
| `fail2ban-client` control socket (`ping`, `status`, `start`/`stop`/`reload`, `set <jail> banip`/`unbanip`, `unban`, `banned`, `get`, `stats`) | new |
| pyinotify, gamin | not yet |

Parity is measured by replaying fail2ban's own `failJSON`-annotated sample logs
(`crates/oxguard-core/tests/samples.rs`). Currently all 1367 annotated lines agree (100%).

## Status and limits

- Ported: config layering and interpolation, filters (single and multi-line), date detection, ban logic, actions, polling and journal backends, Turso storage.
- `ignorecommand` runs through `sh -c` with `<ip>` substituted; exit status 0 ignores the address (cached for 60 s). `ignoreself` (default on), `file:` entries and DNS names in `ignoreip` are evaluated; names are re-resolved every 10 minutes.
- Failure counting follows fail2ban's `FailTicket`: when failures span more than `findtime`, the count is scaled to the rate over `findtime` instead of dropping the old failures, so slow brute-forcers (a few tries an hour for hours) are still banned. An id quiet for a whole `findtime` starts over.
- The dynamic tags `<fq-hostname>` (from `hostname -f`, falling back to the short name) and `<sh-hostname>` expand like fail2ban's, so mail subjects and callbacks carry this host's name. A value defined in the action file wins.
- `--dry-run` masks header-style credentials (`X-Callback-Secret: ***`, `Authorization: ***`, `Key: ***`) in the commands it prints, since that output usually ends up in a log.
- `logtarget` set to a file path is honoured: oxguard appends fail2ban-format `Ban`, `Unban` and `Restore Ban` lines, so jails that read that log (`recidive`) work unchanged.
- Action specs with chained option groups (`nftables[type=allports][port=…]`, as `banaction_allports` plus `action_` produce) are read as one parameter list, like fail2ban does.
- `oxguard import-bans <copy of fail2ban.sqlite3>` brings over ban history and active bans (idempotent). Never point oxguard's `dbfile` at fail2ban's database: both use a `bans` table with different columns.
- oxguard refuses to open a fail2ban database (its `bans` table has other columns) and never writes to it: give it its own file with `--db` or `dbfile`, and bring old bans over with `import-bans`. The packaged unit creates `/run/fail2ban` (kept across restarts) for the control socket.
- The control socket (`--socket`, default `/var/run/fail2ban/fail2ban.sock`, mode 0600; `--no-socket` turns it off) speaks the `fail2ban-client` protocol for the commands listed above, so `fail2ban-client ping`, `status`, `set sshd banip …` and `reload` work. Commands that change a jail's settings at run time (`set <jail> maxretry …`, `addlogpath`, …) are refused: edit the configuration and reload. On `reload` the client's own parsed configuration is ignored, oxguard reads its files itself. `[Init?option=value]` sections work for any option.
- `actioncheck` runs before every ban and unban (on failure the action is stopped and started again), `actionflush` backs the flush endpoint, `actionreload` runs on reload, and `norestored` keeps restored bans from that action.
- Regexes run on `fancy-regex` (backtracking limit 2M) because filters use lookarounds, backreferences and conditionals. A required-literal pre-check skips most non-matching lines before the regex runs (verified against the unfiltered engine on every sample line). No comparison against fail2ban-regex is published here; measure on your own logs with `oxguard regex`.
- A reload keeps running jails and their firewall rules: unchanged jails only get `actionreload`, jails with a new filter or new thresholds are swapped in place with their bans, and only jails whose actions changed are stopped and started again. A jail that fails to build keeps its old setup.
- The journal backend reads the `*.journal` files natively (pure Rust, no `journalctl`, no libsystemd) and follows new entries only; lines have the layout of `journalctl -o short-iso`, in UTC. If the journal cannot be opened natively it falls back to `journalctl -f`. Building needs Rust 1.96 or newer.

## Layout

- `crates/oxguard-core` engine library (config, filters, dates, tracker, actions, DB)
- `crates/oxguard` daemon, CLI, HTTP API and embedded dashboard
- `design-system/` tokens, components and documentation ([DESIGN-SYSTEM.md](design-system/DESIGN-SYSTEM.md))
- `dashboard/ui/` the dashboard (no build step, embedded into the binary)
- `config/` fail2ban's stock configuration, shipped as defaults (GPL-2.0-or-later)
- `mediakit/` brand assets and launch copy

## Development

```sh
cargo test --release                       # unit tests and the sample-log parity test
cargo clippy --release --all-targets
cargo run --release -- -c config check     # load the stock configuration
```

`OXGUARD_MIN_PARITY=<percent>` raises the required sample-log agreement in `tests/samples.rs` (default 99).

## Security notes

- The API binds to `127.0.0.1` by default. Put TLS in front of it before exposing it.
- Every API call needs the bearer token. Log lines shown in the UI come from attackers and are rendered as text only.
- Action commands receive only validated IP addresses; free text such as matched log lines is shell-quoted.
- Config writes go to `jail.d/<name>.local` and `fail2ban.d/oxguard.local`, validated before writing.

## License

GPL-2.0-or-later, like fail2ban, whose configuration files and test logs are included.
