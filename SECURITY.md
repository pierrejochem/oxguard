# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the [Security tab](https://github.com/pierrejochem/oxguard/security/advisories/new) of this repository and choose "Report a vulnerability". Do not open a public issue for a suspected vulnerability.

Please include the version, how you installed it, a description of the impact and steps to reproduce.

You can expect an acknowledgement within 3 days and a fix or a mitigation plan within 30 days. Reporters are credited in the advisory unless they ask not to be.

## Scope

In scope:

- authentication and authorization of the HTTP API and dashboard (bearer token, security headers, CSRF-like cross-origin access)
- command injection through filters, actions, log lines or configuration values (action commands run with `sh -c`)
- unsafe writes to the configuration directory through the config API
- denial of service through crafted log lines (regex backtracking, unbounded memory)
- leaks of the API token

Out of scope:

- issues that need an attacker who already has root or write access to `/etc/oxguard`
- the dashboard served over plain HTTP on a non-local address without a TLS proxy (documented: bind to localhost or add TLS)
- vulnerabilities in third-party dependencies without a demonstrated impact on oxguard (report these upstream; Dependabot tracks them here)
