---
version: 1
slug: "api-static-index-html"
primary_target: "api/static/index.html"
related_targets: []
---

## Scope & mode

ADS-TEK operator dashboard — the single-page cockpit for the pentest agent. Visitor mode: **Operate** (code-led). Audience: internal Sheen security engineer running authorized scans, then triaging/verifying findings and reading reports. Covers four flows: run & monitor scans, review & verify findings, reports, tool/service health.

## Direction contract

THESIS: The cockpit is a scientific instrument's *record*, not a hacker console or a SaaS admin grid. It refuses two defaults: the neon-terminal/matrix look, and the grey-screen-with-one-accent dashboard. A finding is a *measured observation* that stays a draft until a human stamps it verified.

OWN-WORLD: Calibrated lab-paper ground (pale cool off-white; a dark instrument variant mirrors it), ink text, faint ruling. Committed instrument palette: a reserved "active-leg" calibration blue used ONLY for what the agent is doing right now, never for severity or chrome; severities as a matte magnitude scale — critical oxide-red, high amber, medium brass, low slate, info graphite. Archivo is the UI face; Martian Mono is the machine voice (finding IDs, CVSS vectors, timestamps, numeric readouts, live log). Observed findings render as pencil-draft (dashed, half-tone); verified as an inked stamp/seal. Physical state vocabulary, hairline rules, tabular figures throughout.

STORY: The engineer launches an authorized scan and trusts the long run because the run-trace keeps it legible phase by phase; then triages severity-ranked findings, reproduces the promising ones, and stamps them verified — the score and its evidence always shown together, never a claim alone.

FIRST VIEWPORT: A slim instrument rail at left (nav: Scans · Findings · Reports · Health; the active target and its authorization status pinned at the bottom). A thin status-ledger line across the top (model, ZAP, Ollama reachability, active target). The work area centers on the signature move — the **run-trace**: the active or most-recent scan drawn as a horizontal phase readout (the 6 full-scan phases, or agent steps) with a capacity-accounted progress bar and severity tick-marks accumulating along it, and a live monospace log strip beneath; when idle, the scans ledger table takes the work area. Primary action "New scan" sits at the top-right of the work area.

FORM: The Lab Record (scientific instrument / lab notebook). My grounded candidate ranked #3 — the roll's assigned direction. Raises folded in: reserved active-leg accent (orienteering), committed sectional color + physical state vocabulary (acetate manual), claim-always-paired-with-proof (monochrome canon), visible capacity accounting (cassette j-card), one live control reflows the grid with a mono readout (variable specimen). seed:79a9a2aaa038c608

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## Unresolved

- Dark instrument variant ships alongside light (identity must read in both); light leads.
- No websocket/SSE — live run-trace and log update by polling.
