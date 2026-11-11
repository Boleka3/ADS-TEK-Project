# Design — The Lab Record

<!-- impeccable:design-schema 1 -->

The ADS-TEK operator console, rendered as a scientific instrument's *record*. Derived
from the shipped build (`api/static/app.css`, `index.html`, `app.js`). Mode: **Operate**
(code-led). It refuses two category defaults: the neon-terminal/matrix look and the
grey-screen-plus-one-accent admin dashboard.

## Core idea

A finding is a *measured observation* that stays a draft until a human reproduces it.
The observed → verified distinction is load-bearing and is expressed physically:
observed renders as a dashed pencil-draft; verified as a rotated inked stamp.

## Color

Committed instrument palette (not restrained grey + accent). Defined as CSS custom
properties on `:root`, re-declared under `:root[data-theme="dark"]`. Secondary text is
tinted from the ground hue, never flat gray.

### Light (calibrated lab paper) — leads
| Role | Token | Value |
|------|-------|-------|
| Ground | `--paper` | `#f1f3ee` |
| Panel | `--paper-2` | `#fbfbf7` |
| Well / input / log | `--paper-sunk` | `#e9ebe3` |
| Instrument rail | `--rail` | `#e7e9e1` |
| Ink (primary) | `--ink` | `#181b17` |
| Ink secondary (tinted) | `--ink-2` | `#545f57` |
| Ink tertiary (AA on panel) | `--ink-3` | `#677069` |
| Hairline / strong rule | `--rule` / `--rule-2` | `#d6dace` / `#c4c9ba` |

### Reserved "active-leg" accent — ONLY for what the agent is doing now
`--accent #2a54cf` · `--accent-ink #1c3c95` · `--accent-wash #e4eafb`. Used for the
primary action, current selection, focus ring, the running phase, and live state —
never for severity or decoration.

### Severity — a calibrated magnitude scale (matte, never neon)
critical `#b03529` · high `#bb6016` · medium `#8c7114` · low `#3f6080` · info `#6a726b`.
Rendered with a magnitude bar whose fill length encodes rank (100/80/60/40/22%).

### State inks
run states: queued `#6a726b` · running = accent · completed `#1f6b50` · failed `#b03529`.
verification: verified `#1e6b54` (inked stamp) · observed = `--ink-3` dashed pencil.

### Dark (instrument at night) — mirrors identity
Deep graphite ground `#15181b` (never pure black, no glow), ink `#e8eae3`, brighter
accent `#5f8bf4`, severities lifted for the dark ground. `color-scheme` set per theme.

## Typography

Two faces, one rule. **Archivo** carries all UI (headings, buttons, labels, body).
**Martian Mono** is the *machine voice*: finding IDs, CVSS vectors, timestamps, numeric
readouts, targets, and the live log — never decorative "technical" flavor.

- Fixed rem scale (not fluid), ~1.2 ratio: `--fs-micro .6875` · `small .8125` ·
  `base .9375` · `md 1.0625` · `lg 1.3125` · `xl 1.625` rem.
- `font-variant-numeric: tabular-nums` globally; data columns align.
- Headings: weight 600, `letter-spacing -.01em`, line-height 1.2.
- `.mlabel` = mono micro-label for field/column labels (uppercase, tracked). Never used
  as an eyebrow above a heading.

## Space & shape

4px base scale `--s1…--s8` (4/8/12/16/24/32/48/64). Radius `--radius 7px`, `--radius-sm 4px`.
Rail `232px` (collapses to `60px` ≤920px). Ledger `52px`. More space above a heading than
below it. Depth via real offset+blur shadows (`--shadow-1/2/pop`); no flat halos.

## Layout

CSS grid shell: instrument **rail** (left) · status **ledger** (top) · **work** area.
Hash-routed SPA views: Scans (list + detail), Findings, Reports, Health. Responsive is
structural (rail collapses to icons at 920px; gauges and a severity column drop at 680px),
not fluid type.

## Signature move — the run-trace

A running or completed scan is drawn as an instrument readout: six phase segments
(Recon · Crawl · Discover · Vuln · Deep · Exploit) that fill and pulse at the active
phase, a severity **tick strip** where findings land along the run by the step that
produced them (height encodes severity), and a capacity-accounted budget bar
(steps / budget — never a hidden spinner). A live monospace **log** streams beneath.

## Components & states

- **Buttons:** `.btn` (default/hover/active/disabled), `.btn--primary` (accent fill),
  `.btn--ghost`, `.btn--danger`, `.btn--sm`; `.iconbtn`.
- **Chips:** `.chip--status` (mono, per run state); severity `.sev` (magnitude bar).
- **Verification:** `.vstate--observed` (dashed) / `.vstate--verified` (rotated stamp).
- **Status lamp:** `.lamp` with `--ok/--off/--warn/--live` (live = accent pulse).
- **Tables:** `.ledger-table` (mono uppercase headers, hairline rows, selectable).
- **Findings:** expandable cards; evidence always shown with the finding (claim+proof).
- **Reports:** `.doc` long-form Markdown renderer (safe, HTML-escaped).
- **Dialogs:** native `<dialog>` for New scan / Verify / CVSS (not ad-hoc modals).
- Every interactive control has hover, focus-visible, active, disabled. Loading uses
  pulsing skeletons, not mid-content spinners. Empty states teach; error states name
  the problem.

## Browser surfaces (themed, not default)

`::selection`, caret (`caret-color`), `accent-color`, scrollbars (thin, `--rule-2`
thumb), and `:focus-visible` rings all drawn from the palette. Tabular figures on data.

## Motion

One pulsing idiom (`pulse`, exponential ease-out) shared by the live lamp, the active
phase, and loading skeletons — the instrument "breathing." `rise` for entrance reveals,
`rot` for the inline spinner. Transitions 120–250ms. Full `prefers-reduced-motion`
collapse. No marquee/sweep, no scattered hover effects.

## Icons

Single inline SVG sprite (`#i-*`), one stroke weight (~1.8), no emoji/unicode glyphs.

## Accessibility

WCAG AA contrast (verified: `--ink-3` passes on panels). Full keyboard operability,
visible focus rings, `aria-current` on nav, `aria-expanded` on finding cards,
`aria-live` on notices and gauges.
