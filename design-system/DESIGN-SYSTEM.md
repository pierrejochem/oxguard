# oxguard design system

Source of truth for the oxguard dashboard. Files: `tokens.css` (variables), `components.css` (classes), `showcase.html` (every token and component, both themes side by side). Pure CSS, no framework, no build step. Brand rules live in `mediakit/brand/BRAND-GUIDE.md`; this document turns them into UI rules.

## 1. Principles

1. **Calm.** Security tooling is stressful enough. Quiet surfaces, no motion that does not carry meaning.
2. **90% ink, steel and paper.** Colour is information. Ember is used once per view (see 8).
3. **Precise.** IPs, jail names, paths and regexes are monospace. Numbers are tabular. Units are always shown.
4. **Dense but legible.** Tables are compact (13px), hit targets are at least 28px (36px for primary controls).
5. **Everything is untrusted text.** Log lines come from attackers (see 7).
6. **Works offline.** No CDN, no web fonts to download. Inter and JetBrains Mono are used when installed; the stack falls back to system UI and DejaVu Sans Mono.

## 2. Tokens

Layers: **primitive** (`--ox-*`, raw values) -> **semantic** (`--bg`, `--text`, `--danger-text`, theme aware) -> **component** (declared inside `components.css`, read semantic tokens only). Components never use primitives directly, except `.btn-solid` danger (ink on ember).

Themes: dark is the default. `[data-theme="light"]` forces light, `[data-theme="dark"]` forces dark. With no `data-theme` on `<html>`, `prefers-color-scheme` decides. The selectors also work on any container, so a section can be rendered in the other theme (showcase does this).

### 2.1 Colour primitives

| Token | Value | Origin |
|---|---|---|
| `--ox-ink-900` | `#0e1726` | brand Ink |
| `--ox-ink-800` | `#162238` | brand Ink 2 |
| `--ox-ink-700` | `#1c2b45` | raised dark surface |
| `--ox-ink-600` | `#2a3b57` | dark hairline |
| `--ox-steel-400` | `#8fa3bf` | brand Steel |
| `--ox-steel-500` | `#6b7f9c` | control borders (3:1 on both themes) |
| `--ox-paper-100` | `#f4f6fa` | brand Paper |
| `--ox-paper-200` | `#e6ebf3` | light raised surface |
| `--ox-ember-500` | `#ff5a3c` | brand Ember (fills, graphics only on light) |
| `--ox-ember-300` | `#ff8a73` | ember text on dark |
| `--ox-ember-700` | `#b8301a` | ember text on light |
| `--ox-mint-500` / `-700` | `#3ddc97` / `#0b6b42` | brand Mint / text on light |
| `--ox-amber-500` / `-700` | `#ffb547` / `#7a4d00` | brand Amber / text on light |
| `--ox-blue-300` / `-700` | `#7fa6e0` / `#2a5da8` | info and data series 1 |

### 2.2 Semantic tokens

| Token | Dark | Light | Use |
|---|---|---|---|
| `--bg` | ink-900 | paper-100 | page |
| `--surface` | ink-800 | white | cards, panels |
| `--surface-2` | ink-700 | paper-200 | hover, raised, toasts |
| `--surface-inset` | `#0b1220` | `#edf1f7` | inputs, code blocks |
| `--border` | ink-600 | `#d3dbe8` | hairlines (decorative) |
| `--border-strong` | steel-500 | steel-500 | control boundaries |
| `--text` | paper-100 | ink-900 | body |
| `--text-2` | `#a6b7d0` | `#46586f` | secondary text |
| `--accent` | ember-500 | ember-500 | fills and graphics only |
| `--accent-text` | ember-300 | ember-700 | ember as text |
| `--ok` / `--ok-text` | mint-500 | `#1f9d68` / mint-700 | healthy, running, unban |
| `--warn` / `--warn-text` | amber-500 | `#d98a00` / amber-700 | warnings |
| `--danger-text` | ember-300 | ember-700 | bans, destructive |
| `--info-text` | blue-300 | blue-700 | neutral notices |
| `--*-soft` | 14% tints | 10-14% tints | badge and alert backgrounds |
| `--focus-ring` | `#9ec1ff` | `#1f4f9a` | focus outline |

### 2.3 Spacing (4px scale)

`--space-1` 4, `-2` 8, `-3` 12, `-4` 16, `-5` 20, `-6` 24, `-8` 32, `-10` 40, `-12` 48, `-16` 64. Use only these values.

### 2.4 Radius

`--radius-xs` 4 (tags, kbd), `-sm` 6 (controls), `-md` 10 (alerts, code), `-lg` 14, `-xl` 20 (cards), `-2xl` 26 (dialogs, rail), `-pill` 999 (badges, toggles, chips). Buttons and inputs use 12.

### 2.5 Elevation

Flat by default. `--shadow-1` cards, `--shadow-2` toasts and popovers, `--shadow-3` dialogs. Dark theme leans on borders and surface steps more than shadow.

### 2.6 Type scale

| Token | Size | Use |
|---|---|---|
| `--text-xs` | 12 | eyebrow, hints, badges, table head |
| `--text-sm` | 13 | tables, controls, labels |
| `--text-md` | 15 | body |
| `--text-lg` | 18 | card and section titles |
| `--text-xl` | 24 | page titles |
| `--text-2xl` | 32 | marketing and showcase headlines |
| `--text-stat` | 36 | stat tile values |

Inter for UI, 700 for headings, tracking -0.02em on headings. JetBrains Mono for IPs, jail and filter names, paths, regexes, durations in config. Line height 1.5 body, 1.2 headings.

### 2.6a Glass

Glass marks the control layer: rail, top bar, tab bar, toolbars, dialogs, sheets and toasts. Content (cards, tables) sits on `--surface-solid`, which is near opaque, so text contrast does not depend on what is behind it. `--ambient-1..3` paint a static gradient on `<body>` for the glass to pick up.

| Token | Use |
|---|---|
| `--glass`, `--glass-strong` | navigation and toolbars; dialogs, sheets and toasts |
| `--glass-blur` | `backdrop-filter` value |
| `--glass-rise`, `--glass-hi`, `--glass-shadow` | hover on glass, specular edge, depth |
| `--surface-solid` | cards and tables |

Glass turns solid under `prefers-reduced-transparency`, `prefers-contrast: more`, the "Glass effect: Reduced" setting (`html[data-glass="reduced"]`) and in browsers without `backdrop-filter`.

### 2.7 Motion

`--dur-fast` 120ms (hover, press), `--dur-base` 200ms (toggles, toasts, dialogs), `--dur-slow` 320ms (drawers). Easing `--ease-out`. Under `prefers-reduced-motion: reduce` all durations collapse to 0, animations run once at ~0ms, skeleton shimmer and the live-dot pulse stop.

## 3. Component catalogue

| Component | Classes | Use | Do | Don't |
|---|---|---|---|---|
| Button | `.btn` `-primary` `-ghost` `-danger` `-ok` `-sm` `-icon` | Actions | One `-primary` per view region. Verb first: "Ban IP", "Unban". `-ok` for unban, `-danger` for ban/stop | Use ember fill buttons for routine actions |
| Input, textarea | `.input` `.textarea` `.mono` | Text entry | Pair with `<label for>`; hint under; `aria-invalid` + `.field-error` | Placeholder as label |
| Select | `.select` | Closed choices | Native `<select>` | Custom dropdowns |
| Toggle | `.switch` + `<input role="switch">` | Boolean settings | Label states the setting, not the verb | Use for actions |
| Segmented | `.segmented` + radios | 2-4 exclusive modes (1h/6h/24h, theme) | Wrap in `role="radiogroup"` with label | More than 4 options |
| Badge / pill | `.badge-ok/warn/danger/info/neutral`, `.tag` | Status and names | Colour plus a word, never colour alone | Long sentences |
| Card | `.card` `.card-head` `.card-body` `.card-flush` | Group one idea | `<section>` with a heading | Nest cards |
| Stat tile | `.stat` `.stat-emphasis` | One number | Label, value, one-line note | Put charts inside |
| Table | `.datatable` `.table` `.table-cards` `.pager` `.table-wrap` `.num` `.ip` `.actions` | Lists | `<caption>` (can be `.sr-only`), `<th scope>`, sticky header via `--table-max-h`, right-align numbers; sortable columns per 3.1 | Click-only rows without a real link or button |
| Tabs | `.tabs` `.tab` `.tabpanel` | Sibling panels | `role=tablist/tab/tabpanel`, arrow keys | Use for navigation between pages |
| Navigation | `.shell` `.rail` `.nav` `.topbar` `.tabbar` `.palette` | App frame, see 3.3 | `aria-current="page"`; rail on desktop, tab bar up to 860px | Hide nav items by colour only |
| Chips | `.chips` `.chip-group` `.chip` | One-click filters | `<button aria-pressed>`; show the count | Use for navigation |
| Alert | `.alert-info/warn/danger/ok` | Inline, persistent messages | `role="alert"` only for errors | Use for transient feedback |
| Toast | `.toast-region` `.toast-ok/error/warn` | Transient confirmation | Region has `aria-live="polite"`; errors use `role="alert"`; stay 5s, dismissible | Put required actions in a toast |
| Dialog | `.dialog` (+ `-wide`, `.drawer`) on native `<dialog>` | Confirmations, previews | `showModal()` for focus trap and Esc; focus the safe button; name via `aria-labelledby` | Confirm without saying what changes |
| Empty state | `.empty` | No data | Say what is true, then what to do next | Apologise |
| Skeleton | `.skeleton` | Loading | `aria-hidden`, match the final shape | Show for under 200ms of data |
| Code / log | `.code` `.log` `.diff-add/del/ctx` | Regex, logs, diffs | Plain text only; wrap with `overflow-wrap:anywhere` | Render log text as markup |
| Charts | `.chart` `.line-1/2` `.area-1/2` `.peak` `.legend` `.swatch` `.sparkline` `.meter` | Inline SVG | `role="img"` + summary label; keyboard-readable | Colour as the only series separator |
| Tooltip | `[data-tip]` | Short hint on hover and focus | Never hide essential info in it | Put interactive content in it |

### 3.1 Tables

- A sortable header is `<th scope="col" aria-sort="none|ascending|descending"><button class="sort" type="button">Label</button></th>`. The arrow comes from CSS (`button.sort::after`), so the `aria-sort` value is the only state. Exactly one column carries `ascending` or `descending`, the others `none`.
- The `<button>` makes the header work with mouse, Enter and Space. Re-rendering must restore focus to the same control (`keepFocus` in `dashboard/ui/ui.js`, keyed by `data-fk`); polling must not drop it.
- First click on a column sorts ascending, except numeric columns and newest-first time columns, which start descending (largest or newest on top). A second click flips. Columns with no meaningful order (actions, combined values) get a plain `<th>` with `.sr-only` text.
- Comparison is typed: `text` uses a natural, case-insensitive collator ("sshd2" before "sshd10"); `num` and `time` compare numbers; `ip` compares numerically (IPv4 before IPv6, CIDR suffix ignored), so 192.0.2.9 sorts before 192.0.2.100. Empty values sort last in both directions. A permanent ban counts as the furthest expiry. Ties keep server order (stable).
- Right-aligned `.num` headers keep the button inside the `th` so the arrow sits next to the label.
- Long lists use `dataTable()` from `dashboard/ui/table.js`: sorting, pagination (10/25/50/100 rows, remembered per table) and clamping to the last page when rows disappear.
- The ban search accepts free text and `jail:` `country:` `ip:` (prefix or CIDR) `failures:` (`>`, `>=`, `<`, `<=`, `=`) `is:permanent` `is:expiring`. Two `jail:` or two `country:` terms mean either one; all other terms must match. An unknown key is free text. Query, sort and page are kept in the URL.
- Below 640px rows reflow into labelled cards (`.table-cards`, label from `data-label`); explicit roles keep table semantics. On the Bans page the chips and sort order move into a "Filter and sort" sheet.

### 3.3 Navigation

- Desktop: floating rail, collapsible to icons (link names stay), with ban count and daemon status. Top bar with breadcrumbs, search and theme switch.
- Command palette (`Ctrl/Cmd+K` or `/`): combobox with a listbox of jails, pages, banned IPs and actions.
- Up to 860px: bottom tab bar (Overview, Jails, Bans, More). "More" opens a sheet with the other pages.
- After a route change focus moves to the page heading. The heading shows no focus ring because it is not a control.

### 3.2 Create and delete dialogs

- Creating an object uses a wide `.dialog` with a `.form-grid`; the primary action ("Create jail") sits in `.dialog-foot`, the form submits on Enter. Focus goes to the first field. Field errors use `.field-error` plus `aria-invalid` and show on input and blur; on submit the first invalid field takes focus. A server refusal shows in an `.alert-danger` inside the dialog, and the dialog stays open.
- Deleting uses `confirmDialog` with `danger: true`. The text names the object and the real consequence, including the case where the action does something milder than asked ("a jail defined in the stock jail.conf is disabled instead of removed"). Focus starts on Cancel.
- After a change that needs a reload, offer "Reload now" or "Later" in a dialog. A toast is not used because the step is not optional.
- `.dialog` is a flex column: head and foot stay in view on short screens, only `.dialog-body` scrolls.

## 4. Accessibility

Target: WCAG 2.1 AA.

### 4.1 Contrast (computed, WCAG relative luminance)

Text needs 4.5:1; non-text (borders of controls, graphics, focus) needs 3:1.

Dark theme

| Foreground | Background | Ratio | Result |
|---|---|---|---|
| `--text` #f4f6fa | `--bg` #0e1726 | 16.60 | pass |
| `--text` | `--surface` #162238 | 14.70 | pass |
| `--text` | `--surface-2` #1c2b45 | 13.11 | pass |
| `--text-2` #a6b7d0 | `--bg` | 8.81 | pass |
| `--text-2` | `--surface` | 7.81 | pass |
| `--text-2` | `--surface-2` | 6.96 | pass |
| `--ok-text` #3ddc97 | `--surface` / `--bg` | 9.00 / 10.16 | pass |
| `--warn-text` #ffb547 | `--surface` / `--bg` | 9.05 / 10.22 | pass |
| `--danger-text` #ff8a73 | `--surface` / `--bg` | 6.92 / 7.81 | pass |
| `--info-text` #7fa6e0 | `--surface` / `--bg` | 6.39 / 7.21 | pass |
| `--bg` ink on `--accent` #ff5a3c (danger solid button) | | 5.80 | pass |
| `--border-strong` #6b7f9c | `--bg` / `--surface` | 4.40 / 3.89 | pass (3:1) |
| `--focus-ring` #9ec1ff | `--bg` / `--surface` | 9.86 / 8.73 | pass |
| Primary button: `--bg` on `--text` | | 16.60 | pass |

Light theme

| Foreground | Background | Ratio | Result |
|---|---|---|---|
| `--text` #0e1726 | `--bg` #f4f6fa | 16.60 | pass |
| `--text` | `--surface` #fff | 17.96 | pass |
| `--text` | `--surface-2` #e6ebf3 | 15.00 | pass |
| `--text-2` #46586f | `--bg` | 6.73 | pass |
| `--text-2` | `--surface` | 7.28 | pass |
| `--text-2` | `--surface-2` | 6.08 | pass |
| `--ok-text` #0b6b42 | `--surface` / `--surface-2` | 6.57 / 5.49 | pass |
| `--warn-text` #7a4d00 | `--surface` / `--surface-2` | 7.27 / 6.07 | pass |
| `--danger-text` #b8301a | `--surface` / `--bg` / `--surface-2` | 6.04 / 5.58 / 5.05 | pass |
| `--info-text` #2a5da8 | `--surface` / `--surface-2` | 6.50 / 5.43 | pass |
| `--border-strong` #6b7f9c | `--surface` / `--bg` | 4.08 / 3.78 | pass (3:1) |
| `--focus-ring` #1f4f9a | `--bg` / `--surface` | 7.34 / 7.94 | pass |
| Primary button: `--bg` on `--text` | | 16.60 | pass |
| Series blue #2a5da8, amber #a35f00 on `--surface` | | 6.50 / 5.01 | pass (3:1 graphics) |

Text on glass cannot be computed from two tokens. It was measured on rendered screenshots (both themes, 1440 and 390 wide): navigation, toolbar, heading, stat and table header text all reach 4.5:1 (3:1 for large text).

Known limit: `--ox-ember-500` on white is 3.10, so it is never used as light-theme text, only as a graphic (3:1). Badge text sits on a tinted `*-soft` background; those tints are at most 14% alpha so the ratios against `--surface` above hold within rounding.

### 4.2 Rules

- **Focus:** every interactive element shows `:focus-visible` as a 2px `--focus-ring` outline, 2px offset. Never `outline: none` without a replacement. Native radio/checkbox inputs inside `.switch` and `.segmented` forward focus to the visible track.
- **Keyboard:** all actions are native `<button>`/`<a>`/form controls. Dialogs use `<dialog>.showModal()` (focus trap, Esc, focus return). Charts take focus and respond to Left/Right. Skip link goes to `<main>`.
- **Reduced motion:** see 2.7. No information is conveyed by motion alone.
- **Colour independence:** status is colour plus text (badge word, caption). Chart series differ by hue and lightness, and the legend names them.
- **Targets:** at least 28px tall (`.btn-sm`), 36px default, 40px nav items; 44px on coarse pointers.
- **Live regions:** toasts `aria-live="polite"` (errors `role="alert"`), filter-tester results `aria-live="polite"`, ban count under the search field `aria-live="polite"`. The live event feed is not announced (it would flood a screen reader); it carries `aria-live="off"`.
- **Tables:** `<caption>`, `<th scope>`. Sticky headers do not change the DOM order. Sortable headers expose `aria-sort` on the `th` and are real buttons (3.1).
- **Forms:** every control has a visible `<label>`; hints are linked with `aria-describedby`; invalid fields set `aria-invalid="true"` and show text, not only a red border.
- **Responsive:** layouts hold down to 360px. The rail becomes a bottom tab bar up to 860px; tables reflow into cards up to 640px; dialogs become bottom sheets there and scroll their body; safe-area insets are respected.

## 5. Data visualisation

- Charts are hand-written inline SVG styled by `.chart` classes. No libraries, no canvas.
- **Palette** (`--viz-1..6`): blue, amber, mint, violet, cyan, pink. Dark values `#7fa6e0 #ffb547 #3ddc97 #b9a2ff #5fd0e0 #e8a0c8`; light values `#2a5da8 #a35f00 #0b6b42 #6a4bc4 #0b7285 #b03a7c`. Blue plus amber is the primary pair (failures, bans) and stays distinguishable under deuteranopia, protanopia and tritanopia because they differ in both hue axis and lightness. Do not pair mint with amber or pink with violet as the only cue.
- **Ember is reserved.** It is never a series colour. It marks the single peak or the single outlier in a view (`--viz-highlight`, `.peak`).
- Gridlines: `--viz-grid`, 1px. Axis text 11px, `--viz-axis`.
- Area fills at 20% opacity over a 2px line. Max 2 overlaid areas; use small multiples beyond that.
- Y axis starts at zero. Ticks are rounded ("nice") numbers.
- Every chart has `role="img"` with an aria-label giving totals, a legend, and a hover/keyboard readout.
- Redraw on resize so text keeps its pixel size on small screens.

## 6. Content and voice

Calm, precise, a little dry. Say what it does.

- Empty states state a fact: "No bans right now. The gate is quiet."
- Errors say what happened and what to try: "The daemon is not answering." Not "Oops!".
- Buttons are verbs: Ban IP, Unban, Review changes, Save and reload.
- Confirmations name the object and the consequence: "203.0.113.9 will be allowed through again in sshd."
- No hype: never "blazing", "military-grade", "next-gen", "seamless". No exclamation marks. No emoji.
- Sentence case everywhere. "oxguard" lowercase in the wordmark, "Oxguard" at a sentence start.
- Respect fail2ban: use its terms (jail, filter, action, bantime, findtime, maxretry).
- Sample data uses documentation ranges only: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24.

## 7. Safe rendering rule

**All dynamic text is escaped.** Log lines, IPs, usernames, jail names, regexes, error messages and anything from the API are attacker-influenced. In JavaScript:

- Build DOM with `createElement` and `textContent` (the `h()` helper in `dashboard/ui/ui.js` does this; string children become text nodes).
- Never use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `eval`-like APIs with data.
- Never put data into `href`/`src` attributes unvalidated; internal links are built with `encodeURIComponent`.
- Log text sits in `<pre>`/mono elements with `white-space: pre-wrap` and `overflow-wrap: anywhere`.
- Only same-origin `/api` requests; no third-party fonts, scripts or images.

## 8. Ember budget

Ember is the one thing that needs attention. Per view:

- **Large or filled ember: once.** Overview uses the failures peak marker. A view without a chart may use `.stat-emphasis` on one tile instead.
- **Small ember allowed:** ban status dots and pills, the Ban/destructive button text, and the logo bar. These are semantic "danger", not decoration.
- Links are paper/ink with an underline, not ember (deviation from the brand guide, which lists links as ember; done to keep the ember budget).
- Never ember for success, hover states, headings, or backgrounds of large regions.
