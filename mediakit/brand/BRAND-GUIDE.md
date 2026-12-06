# Oxguard brand guide

## Name
**oxguard**, always lowercase in the wordmark, "Oxguard" at the start of a sentence. Not "OxGuard", not "Ox-Guard".
Pronounced "ox-guard". The ox is the strong, patient animal that guards the gate; the guard is the shield.

## Logo
A shield with ox horns and three signal bars. The tallest bar is ember red: the one thing that needs your attention. The bars are the dashboard, the shield is the ban.

| File | Use |
|------|-----|
| `svg/logo-mark-dark-bg.svg` | Mark on dark backgrounds (default) |
| `svg/logo-mark-light-bg.svg` | Mark on light backgrounds |
| `svg/logo-horizontal-*.svg` | Mark + wordmark, headers, README, slides |
| `svg/logo-stacked-*.svg` | Square placements, posters, stickers |
| `svg/logo-mark-mono-*.svg` | One-colour print, embossing, stamps |
| `svg/favicon.svg`, `svg/avatar.svg` | Favicon and profile pictures |

The wordmark is outlined to paths, so no font is needed to display the SVGs.

**Clear space:** at least the width of one signal bar (about 8% of the mark width) on every side.
**Minimum size:** mark 16 px (use the favicon version), horizontal lockup 96 px wide.
**Don't:** recolour the shield, rotate or skew, add shadows or outlines, put the dark-bg mark on a light background, change the ember bar to another colour.

## Colour

| Name | Hex | Use |
|------|-----|-----|
| Ink | `#0E1726` | Backgrounds, text on light |
| Ink 2 | `#162238` | Cards, panels |
| Steel | `#8FA3BF` | Shield on dark, secondary text |
| Ember | `#FF5A3C` | The accent: alerts, bans, links, the one highlighted bar |
| Mint | `#3DDC97` | Healthy / running / unban actions |
| Amber | `#FFB547` | Warnings |
| Paper | `#F4F6FA` | Text on dark, light backgrounds |

Rule of thumb: 90% ink, steel and paper; ember is used once per view.

## Typography
- **Headlines and UI:** Inter (Bold or ExtraBold for headlines, tight letter-spacing of about -2%).
- **Code, IPs, jail names, CLI:** JetBrains Mono (fallback: DejaVu Sans Mono, any monospace).

## Voice
Calm, precise, a little dry. Security tooling is stressful enough.
- Say what it does: "bans an IP after five failed logins".
- Prefer concrete over superlative. No "blazing fast", "military-grade" or "next-gen".
- Respect the original: oxguard stands on fail2ban's ideas. Never mock it.

## Taglines
- **Block the brute force. See it happen.** (primary)
- fail2ban, rewritten in Rust, with a management dashboard.
- Intrusion prevention you can actually see.
- The fail2ban you know, now with a control room.
- Guard the gate. Watch the gate.
