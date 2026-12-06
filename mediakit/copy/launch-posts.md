# Launch posts

Ready-to-paste drafts. Edit the [brackets] before posting. Attach `screenshots/dashboard-concept-1600x1000.png` only until you have a real screenshot; then swap it, because people notice.

General rules that keep these communities friendly:
- Lead with what it is and why you built it, not with "I'm excited to announce".
- Say plainly that it is inspired by fail2ban and where it is in its life (alpha, beta).
- Post once per community, be present in the comments for the first few hours.

---

## Hacker News (Show HN)

**Title:** Show HN: Oxguard – fail2ban rewritten in Rust, with a management dashboard

**URL:** https://github.com/pierrejochem/oxguard

**First comment (post it right away):**

> Hi HN, I built Oxguard because I trust fail2ban on my own servers but always wanted to see what it was doing without grepping logs.
>
> It does the fail2ban job (watch logs, match filters, ban IPs through the firewall, unban after a timeout) and adds a web dashboard: active bans, failed attempts per hour, state of every jail, a live feed of bans, and one-click unban.
>
> It is written in Rust [as a single binary]. Status: [alpha]. [Reads existing fail2ban jail/filter configs: yes/no/partly.] What is missing right now: [list honestly].
>
> I'd love feedback on [the config format / the dashboard / the filter compatibility story]. Thanks for looking.

---

## Reddit r/rust

**Title:** Oxguard: a fail2ban-style intrusion prevention daemon in Rust, with a built-in dashboard

> I've been rewriting fail2ban in Rust. Oxguard watches logs, bans abusive IPs via [nftables], and ships a management dashboard.
>
> Rust bits that might interest you: [async runtime, log tailing approach, regex engine choice, how the dashboard is served and embedded, how bans are applied to the firewall]. [Crates used.]
>
> Repo: https://github.com/pierrejochem/oxguard. Early days, so code review and design feedback are very welcome.

## Reddit r/selfhosted

**Title:** Oxguard – fail2ban, but in Rust and with a web dashboard

> If you run SSH, Nextcloud, mail or anything else on a public IP you probably run fail2ban. I wanted the same protection with a UI, so I built Oxguard.
>
> - Jails, filters and actions like you're used to
> - Dashboard: active bans, attempts per hour, jails, live ban feed, unban in one click
> - Rust, [single binary, low memory]
>
> It is [alpha]. Looking for people to try it on a non-critical box and tell me what breaks. https://github.com/pierrejochem/oxguard

## Reddit r/sysadmin / r/homelab (shorter variant)

> Built a Rust rewrite of fail2ban with a management dashboard, because I wanted to see my bans without reading logs. [alpha] Feedback welcome: https://github.com/pierrejochem/oxguard

---

## X / Mastodon / Bluesky

**Launch post (under 280 characters):**

> Meet Oxguard: fail2ban rewritten in Rust, with a built-in management dashboard.
>
> Block the brute force. See it happen.
>
> https://github.com/pierrejochem/oxguard
>
> #rustlang #selfhosted #infosec #opensource

**Thread follow-ups:**

1. Why: "I trust fail2ban, but I always wanted to see what it's doing. Active bans, attempts per hour, jails, live feed, and unban from the browser."
2. How: "Rust, [single binary]. Jails, filters, actions, ban times, whitelists, recidive: the concepts you know."
3. Status: "[alpha]. Not production-ready yet. If you want to help: try it on a test box, open issues, or write a filter for your favourite service."
4. Ask: "What would you want from a fail2ban dashboard? Tell me."

## LinkedIn

> I run fail2ban on my servers and I trust it. What I never had was a way to see what it's blocking without opening log files.
>
> So I built Oxguard: the same proven approach (watch logs, match filters, ban abusive IPs), rewritten in Rust, with a management dashboard on top.
>
> What you get: jails, filters and actions; active bans and attempts over time at a glance; one-click unban; [a single binary with no runtime to patch].
>
> It's open source and at [alpha] stage. If you run Linux servers and have opinions about intrusion prevention, I'd love your feedback: https://github.com/pierrejochem/oxguard
>
> #opensource #rust #cybersecurity #devops

## Lobsters / dev.to / Hashnode article outline

**Title:** Rewriting fail2ban in Rust: what I kept, what I changed, and why it has a dashboard

1. Why fail2ban is great, and what bugged me (visibility)
2. What I kept: jails, filters, actions
3. Architecture: log tailing, matching, ban state, firewall backend
4. The dashboard: how it gets its data, why it is part of the daemon
5. Compatibility with existing fail2ban configs [if any]
6. Benchmarks [only real numbers]
7. What's next and how to contribute

## Short blurbs

- **One line:** fail2ban, rewritten in Rust, with a management dashboard.
- **Directory listings** (awesome-selfhosted, AlternativeTo, awesome-rust): "Intrusion prevention daemon that bans abusive IPs based on log files. Rewrite of fail2ban in Rust with a built-in web dashboard."
- **Email signature:** Oxguard — block the brute force, see it happen. github.com/pierrejochem/oxguard
