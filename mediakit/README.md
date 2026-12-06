# Oxguard mediakit

Everything needed to introduce and promote Oxguard: **fail2ban rewritten in Rust, with a management dashboard.**

```
mediakit/
├── brand/
│   ├── BRAND-GUIDE.md          name, logo rules, colours, type, voice, taglines
│   ├── svg/                    logos (mark, horizontal, stacked, mono), favicon, avatar
│   └── png/                    PNG exports, favicon.ico, avatar
├── social/
│   ├── readme-banner-1600x400.png
│   ├── github-social-preview-1280x640.png
│   ├── og-image-1200x630.png
│   ├── x-header-1500x500.png
│   └── linkedin-banner-1584x396.png
├── screenshots/
│   └── dashboard-concept-1600x1000.png   concept mockup, fictional data
└── copy/
    ├── press-kit.md            facts, boilerplates (25/50/100 words), key messages, quote
    ├── launch-posts.md         Show HN, Reddit, X/Mastodon, LinkedIn, article outline
    └── launch-checklist.md     repo setup, launch day, follow-up
```

## Quick start
1. Put `social/readme-banner-1600x400.png` at the top of the repository README.
2. Upload `social/github-social-preview-1280x640.png` in the GitHub repository settings.
3. Fill in the `[brackets]` in `copy/` (license, status, benchmarks) and delete what isn't true yet.
4. Work through `copy/launch-checklist.md`.

## Notes
- The dashboard image is a **concept mockup** with fictional data (documentation IP ranges). Replace it with a real screenshot once the dashboard runs.
- Claims that depend on the implementation (fail2ban config compatibility, benchmarks, single static binary, supported firewalls) are left in brackets on purpose.
- Logo SVGs have the wordmark outlined, so they need no fonts. Brand fonts: Inter and JetBrains Mono.
