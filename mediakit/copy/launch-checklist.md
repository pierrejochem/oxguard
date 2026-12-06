# Launch checklist

## Before you announce anything
- [ ] Check the name `oxguard` is free: crates.io, GitHub topics, a quick web search, a trademark search in your region
- [ ] Reserve `oxguard` on crates.io (publish a 0.0.1 placeholder if the code isn't ready)
- [ ] Register a domain (oxguard.dev / .io / .org) or decide to launch on GitHub Pages only
- [ ] Pick and add a LICENSE file; fill it into the press kit
- [ ] Replace every [bracket] in `copy/` with a real fact or delete the sentence
- [ ] Replace the concept dashboard mockup with a real screenshot as soon as one exists
- [ ] Measure the benchmarks you want to claim (memory, CPU, ban latency) and put the method in the repo

## Repository setup
- [ ] Upload `social/github-social-preview-1280x640.png` (Settings → Social preview)
- [ ] Put `social/readme-banner-1600x400.png` at the top of the README
- [ ] Set the repo avatar/org avatar to `brand/png/avatar-400.png`
- [ ] Description: "fail2ban rewritten in Rust, with a management dashboard"
- [ ] Topics: `rust`, `fail2ban`, `intrusion-prevention`, `security`, `firewall`, `nftables`, `self-hosted`, `sysadmin`, `dashboard`, `brute-force-protection`
- [ ] README: what it is, install in three commands, a 30-second quickstart, the screenshot, a comparison with fail2ban, status, roadmap
- [ ] SECURITY.md (how to report vulnerabilities, important for a security tool), CONTRIBUTING.md, CODE_OF_CONDUCT.md
- [ ] Issue templates, a "good first issue" label with a few real issues (filters for popular services are perfect first issues)
- [ ] CI badge, release binaries (x86_64 and aarch64), checksums, a `.deb` and a Docker image if possible

## Launch day
- [ ] Tag the release and write the changelog
- [ ] Post to r/rust and r/selfhosted on different days; Hacker News on a weekday morning US time
- [ ] Post on X / Mastodon / Bluesky / LinkedIn from `copy/launch-posts.md`
- [ ] Submit to This Week in Rust (PR to the weekly newsletter repo), awesome-selfhosted, awesome-rust, AlternativeTo
- [ ] Stay in the comments for the first hours, answer every question, thank every issue reporter

## Afterwards
- [ ] Turn good feedback into issues, answer within a day if you can
- [ ] Write the article from the outline in `launch-posts.md`
- [ ] Ship a small release a week after launch so people see it's alive
- [ ] Collect real screenshots and a 30-second screen recording of the dashboard for the next round of posts
