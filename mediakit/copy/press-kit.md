# Oxguard press kit

> Items in [square brackets] are facts only you can confirm. Fill them in or delete the sentence before publishing.

## At a glance

| | |
|---|---|
| **Name** | Oxguard |
| **What it is** | An intrusion-prevention daemon that bans abusive IP addresses based on log files, with a built-in management dashboard |
| **Inspired by** | [fail2ban](https://github.com/fail2ban/fail2ban) |
| **Written in** | Rust |
| **License** | [license, e.g. MIT / Apache-2.0 / GPL-3.0] |
| **Repository** | https://github.com/pierrejochem/oxguard |
| **Maintainer** | Pierre Jochem, Hamburg, Germany |
| **Status** | [alpha / beta / stable], first release [date] |
| **Platforms** | Linux [x86_64, aarch64] |

## Boilerplate

### 25 words
Oxguard is an open-source intrusion-prevention daemon written in Rust. It does what fail2ban does (watch logs, ban abusers) and adds a management dashboard.

### 50 words
Oxguard is an open-source intrusion-prevention daemon written in Rust. It watches your logs for repeated failed logins and abusive requests and bans the offending IP addresses, just like fail2ban, and adds a built-in management dashboard so you can see attacks, bans and jails in real time instead of grepping logs.

### 100 words
Oxguard is an open-source intrusion-prevention daemon written in Rust. It brings everything fail2ban is known for (jails, filters, actions, ban times, unbanning and recidive handling) to a modern, memory-safe codebase, and adds something fail2ban never had: a management dashboard. From one screen, administrators can see active bans, failed attempts per hour, the state of every jail and the latest offenders, and can unban an address with one click. Oxguard is built for self-hosters, sysadmins and small teams who want proven brute-force protection for SSH, web servers and mail servers without living in the terminal. [Single binary, no Python runtime needed.]

## Key messages

1. **Everything fail2ban does.** Jails, filters, actions, ban times, whitelisting, recidive. [Confirm: reads existing fail2ban jail and filter configs.]
2. **Plus a dashboard.** Active bans, attempts over time, jails, live ban feed, one-click unban.
3. **Rust.** Memory-safe by construction, a native daemon, no interpreter to install or keep patched.
4. **Respectful of its roots.** fail2ban proved the idea for twenty years. Oxguard is a rewrite in that spirit, not a rivalry.

## Who it is for

- **Self-hosters** running SSH, Nextcloud, mail or a web server on a VPS or Raspberry Pi
- **Sysadmins** managing a handful of Linux servers who want visibility without a SIEM
- **Rust developers** interested in systems tooling and log processing
- **Homelab and small-business operators** who need brute-force protection that is easy to audit

## Feature list

| Area | What it does |
|------|--------------|
| Log monitoring | Follows log files and the systemd journal, matches lines against filters |
| Jails | Group a filter, a log source, thresholds and an action. One jail per service |
| Filters | Regex-based failure detection for SSH, web servers, mail servers and more |
| Actions | Ban and unban through the firewall [nftables / iptables / custom commands] |
| Ban policy | Max retries, find time, ban time, whitelists, repeat-offender escalation |
| Dashboard | Overview, bans, jails, filters, logs, settings. Live updates, unban from the UI |
| CLI | Status, ban, unban, reload |
| Footprint | [Single static binary, resident memory of X MB at Y lines/s] |

## Facts to measure before you claim them

Benchmarks sell, but only real ones. Before publishing, measure and record:
- memory use at idle and under a log flood
- CPU use at N log lines per second compared with fail2ban on the same machine
- time from the Nth failed login to the firewall rule being in place

## Founder's quote (draft, edit freely)

"I run fail2ban on my own servers and trust it, but I always wanted to see what it was doing without reading log files. Oxguard is that: the same proven approach, rewritten in Rust, with a dashboard that shows who is knocking and what was blocked."
— Pierre Jochem, creator of Oxguard

## Assets

| Need | File |
|------|------|
| Logo, dark background | `brand/svg/logo-horizontal-dark-bg.svg` |
| Logo, light background | `brand/svg/logo-horizontal-light-bg.svg` |
| Mark only | `brand/svg/logo-mark-*.svg` |
| Profile picture | `brand/png/avatar-400.png` |
| Hero banner | `social/readme-banner-1600x400.png` |
| Dashboard screenshot | `screenshots/dashboard-concept-1600x1000.png` (concept mockup; replace with a real screenshot once the dashboard runs) |

## Contact

Pierre Jochem · [email] · https://github.com/pierrejochem/oxguard
