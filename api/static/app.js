/* ADS-TEK — The Lab Record. Operator console for the pentest agent. */

/* ----------------------------- tiny helpers ------------------------------ */
const $ = (s, r = document) => r.querySelector(s);
const SEV_ORDER = ["critical", "high", "medium", "low", "info", "unclassified"];

function h(tag, props = {}, kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k === "html") e.innerHTML = v;
    else if (k === "dataset") Object.assign(e.dataset, v);
    else if (k.startsWith("on") && typeof v === "function") e.addEventListener(k.slice(2).toLowerCase(), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  if (kids != null) (Array.isArray(kids) ? kids : [kids]).forEach((c) => {
    if (c == null || c === false) return;
    e.append(c.nodeType ? c : document.createTextNode(String(c)));
  });
  return e;
}
function icon(name, cls = "ic") {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", cls);
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", "#i-" + name);
  svg.append(use);
  return svg;
}
function esc(s) { const d = document.createElement("div"); d.textContent = s == null ? "" : String(s); return d.innerHTML; }
function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d)) return String(iso);
  return d.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}
function ago(iso) {
  if (!iso) return "";
  const s = Math.max(0, (Date.now() - new Date(iso)) / 1000);
  if (s < 60) return Math.floor(s) + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  return Math.floor(s / 86400) + "d ago";
}
function normSev(v) {
  const t = String(v || "").toLowerCase().trim();
  const map = { moderate: "medium", informational: "info", information: "info", none: "info", unknown: "unclassified", "": "unclassified" };
  return map[t] || (SEV_ORDER.includes(t) ? t : "unclassified");
}

/* ------------------------------- API ------------------------------------- */
async function api(path, opts = {}) {
  const res = await fetch(path, { headers: { "content-type": "application/json" }, ...opts });
  const ct = res.headers.get("content-type") || "";
  const body = ct.includes("application/json") ? await res.json().catch(() => null) : await res.text();
  if (!res.ok) {
    const detail = body && body.detail ? body.detail : (typeof body === "string" ? body : res.statusText);
    throw new Error(detail || ("HTTP " + res.status));
  }
  return body;
}

/* ------------------------------ notices ---------------------------------- */
function notify(title, msg, kind = "") {
  const n = h("div", { class: "notice " + (kind ? "notice--" + kind : "") }, [
    h("div", { class: "notice__bar" }),
    h("div", {}, [h("b", { text: title }), msg ? h("p", { text: msg }) : null]),
  ]);
  $("#notices").append(n);
  setTimeout(() => { n.style.transition = "opacity .3s, transform .3s"; n.style.opacity = "0"; n.style.transform = "translateY(6px)"; setTimeout(() => n.remove(), 320); }, kind === "err" ? 7000 : 4200);
}

/* ------------------------------- state ----------------------------------- */
const state = { health: null, scans: [], selectedId: null, results: {}, logText: {}, sevFilter: "all", view: "scans" };
let poller = null;
function stopPoll() { if (poller) { clearInterval(poller); poller = null; } }
function startPoll(fn, ms) { stopPoll(); fn(); poller = setInterval(fn, ms); }

/* ---------------------------- components ---------------------------------- */
function statusChip(st) {
  const label = st || "unknown";
  const inner = [];
  if (st === "running") inner.push(h("span", { class: "spin" }));
  else inner.push(icon(st === "completed" ? "check" : st === "failed" ? "close" : "dot"));
  inner.push(h("span", { text: label }));
  return h("span", { class: "chip chip--status", dataset: { st: label } }, inner);
}
function sevTag(sev) {
  const s = normSev(sev);
  return h("span", { class: "sev", dataset: { sev: s } }, [
    h("span", { class: "sev__mag" }),
    h("span", { class: "sev__txt", text: s }),
  ]);
}
function verification(f) {
  const verified = f.verified === true || f.verification_status === "human_reproduced";
  if (verified) return h("span", { class: "vstate vstate--verified", title: "Human-reproduced & verified" }, [icon("stamp"), "Verified"]);
  return h("span", { class: "vstate vstate--observed", title: "Scanner-detected; not yet human-verified" }, [h("span", { class: "dash" }), "observed"]);
}
function lamp(ok, warn) { return h("span", { class: "lamp " + (ok ? "lamp--ok" : warn ? "lamp--warn" : "lamp--off") }); }

/* --------------------------- findings model ------------------------------ */
const CAT_PHASE = {
  recon: 0, port_scan: 0, crawl: 1, param_discovery: 2, directory_discovery: 2,
  vuln_scan: 3, deep_scan: 4, exploit_confirm_sqli: 5, exploit_confirm_xss: 5, exploit_confirm_cmdi: 5,
};
const PHASES = ["Recon", "Crawl", "Discover", "Vuln", "Deep", "Exploit"];

function flattenFindings(results) {
  const out = [];
  const steps = (results && results.steps) || [];
  steps.forEach((step, si) => {
    const items = Array.isArray(step.result) ? step.result : (step.result ? [step.result] : []);
    items.forEach((it) => {
      if (it && it.kind === "finding") out.push({ ...it, _step: si, _category: step.category });
    });
  });
  // dedupe by finding id, counting occurrences
  const byId = new Map();
  for (const f of out) {
    const id = f.finding_id || f.observed_memory_id || (f.name + "|" + (f.url || "") + "|" + (f.parameter || ""));
    if (byId.has(id)) { byId.get(id)._occ += 1; }
    else byId.set(id, { ...f, _id: id, _occ: 1 });
  }
  return [...byId.values()].sort((a, b) => SEV_ORDER.indexOf(normSev(a.severity)) - SEV_ORDER.indexOf(normSev(b.severity)));
}
function sevCounts(findings) {
  const c = {}; SEV_ORDER.forEach((s) => (c[s] = 0));
  findings.forEach((f) => (c[normSev(f.severity)] += 1));
  return c;
}

/* ------------------------------ run-trace -------------------------------- */
function runTrace(scan, results) {
  const steps = (results && results.steps) || [];
  const running = scan.status === "running";
  const cats = steps.map((s) => s.category);
  const lastCat = cats[cats.length - 1];
  const reached = new Set(cats.map((c) => CAT_PHASE[c]).filter((x) => x != null));
  const activePhase = running && lastCat != null ? CAT_PHASE[lastCat] : null;
  const maxReached = reached.size ? Math.max(...reached) : -1;

  const phaseEls = PHASES.map((_, i) => {
    let st = "idle";
    if (scan.status === "failed" && i === maxReached) st = "failed";
    else if (i === activePhase) st = "active";
    else if (reached.has(i) && (i < maxReached || scan.status === "completed")) st = "done";
    else if (reached.has(i) && scan.status !== "running") st = "done";
    return h("div", { class: "phase", dataset: { state: st }, title: PHASES[i] }, h("span", { class: "phase__fill" }));
  });
  const labelEls = PHASES.map((p, i) => h("span", { dataset: { on: i === activePhase ? "1" : "0" }, text: p }));

  // severity ticks positioned by the step that produced them
  const findings = flattenFindings(results);
  const total = Math.max(steps.length, 1);
  const ticks = [];
  steps.forEach((step, si) => {
    const items = Array.isArray(step.result) ? step.result : (step.result ? [step.result] : []);
    items.forEach((it) => {
      if (it && it.kind === "finding") {
        const left = ((si + 0.5) / total) * 100;
        ticks.push(h("span", { class: "tick", dataset: { sev: normSev(it.severity) }, style: `left:${left}%`, title: `${normSev(it.severity)} · ${it.name || ""}` }));
      }
    });
  });

  const budget = scan.mode === "full" ? (scan.max_actions || 500) : (scan.max_steps || 10);
  const pct = Math.min(100, (steps.length / budget) * 100);

  return h("div", { class: "panel" }, [
    h("div", { class: "trace" }, [
      h("div", { class: "trace__head" }, [
        h("div", {}, [
          h("div", { class: "panel__title" }, [running ? h("span", { class: "lamp lamp--live" }) : statusChip(scan.status), h("span", { text: scan.mode === "full" ? "Deterministic full scan" : "Agent scan" })]),
          h("div", { class: "trace__target", text: scan.target }),
        ]),
        h("div", { class: "trace__count mono" }, [
          h("b", { text: String(findings.length) }), " findings · ",
          h("b", { text: String(steps.length) }), " actions",
        ]),
      ]),
      h("div", { class: "phases" }, phaseEls),
      h("div", { class: "phaselabels" }, labelEls),
      h("div", { class: "tickstrip" }, [h("div", { class: "tickstrip__base" }), ...ticks]),
      h("div", { class: "capacity" }, [
        h("span", { text: scan.mode === "full" ? "action budget" : "step budget" }),
        h("div", { class: "capbar" }, h("div", { class: "capbar__fill", style: `width:${pct}%` })),
        h("span", { text: `${steps.length} / ${budget}` }),
      ]),
    ]),
  ]);
}

function logView(text) {
  const box = h("div", { class: "log mono" });
  const lines = (text || "").split("\n");
  for (const ln of lines) {
    let cls = "log__line";
    if (/error|failed|traceback|refus/i.test(ln)) cls += " log__line--err";
    else if (/\[(step|action)\s+\d+|phase\s+\d|===/i.test(ln)) cls += " log__line--step";
    else if (/finished|\bok\b|completed|->\s*returned/i.test(ln)) cls += " log__line--ok";
    box.append(h("span", { class: cls, text: ln }));
  }
  requestAnimationFrame(() => (box.scrollTop = box.scrollHeight));
  return box;
}

/* ------------------------------- views ----------------------------------- */
const work = $("#work");
function setView(name) {
  state.view = name;
  $("#ledger-view").textContent = name;
  document.querySelectorAll(".navitem").forEach((a) => {
    a.toggleAttribute("aria-current", a.dataset.view === name);
    if (a.dataset.view === name) a.setAttribute("aria-current", "page");
  });
  work.scrollTop = 0;
}
function mount(node) { work.replaceChildren(node); }
function skeletonList(n = 5) {
  const w = h("div", { class: "wrap" });
  for (let i = 0; i < n; i++) w.append(h("div", { class: "skeleton sk-row" }));
  return w;
}

/* ---- Scans (list) ---- */
async function viewScans() {
  setView("scans");
  mount(skeletonList());
  const head = h("div", { class: "viewhead" }, [
    h("div", {}, [h("h1", { text: "Scans" }), h("div", { class: "sub", text: "Launch and monitor authorized agent runs. One scan runs at a time." })]),
    h("div", { class: "rowtools" }, [
      h("button", { class: "iconbtn", title: "Refresh", onClick: () => viewScans() }, icon("refresh")),
      h("button", { class: "btn btn--primary", onClick: openNewScan }, [icon("plus"), "New scan"]),
    ]),
  ]);
  let scans;
  try { scans = await api("/scans"); } catch (e) { return mount(errorBox("Could not load scans", e.message)); }
  state.scans = scans;
  updateGauges();

  const wrap = h("div", { class: "wrap" }, [head]);
  if (!scans.length) {
    wrap.append(emptyBox("scans", "No scans yet", "Launch an authorized scan against a target to begin. The run-trace will chart its progress phase by phase.", [h("button", { class: "btn btn--primary", onClick: openNewScan }, [icon("plus"), "New scan"])]));
    return mount(wrap);
  }
  const rows = scans.map((s) => {
    const sev = s.severity_counts || {};
    const top = SEV_ORDER.find((k) => sev[k]);
    return h("tr", { class: "clickable", dataset: { id: s.job_id }, "aria-selected": s.job_id === state.selectedId, onClick: () => location.hash = "#/scan/" + s.job_id }, [
      h("td", {}, statusChip(s.status)),
      h("td", { class: "cell-strong mono", text: s.target }),
      h("td", { class: "mono", text: s.mode }),
      h("td", { class: "num" }, s.findings == null ? h("span", { class: "mono", text: "—" }) : h("span", { class: "mono", text: String(s.findings) })),
      h("td", {}, top ? sevTag(top) : h("span", { class: "mlabel", text: "—" })),
      h("td", { class: "mono", style: "color:var(--ink-3)", text: ago(s.created_at) }),
      h("td", {}, icon("chevron", "ic finding__chev")),
    ]);
  });
  const table = h("table", { class: "ledger-table" }, [
    h("thead", {}, h("tr", {}, ["Status", "Target", "Mode", "Findings", "Top severity", "Started", ""].map((t) => h("th", { text: t })))),
    h("tbody", {}, rows),
  ]);
  wrap.append(h("div", { class: "panel" }, table));
  mount(wrap);

  if (scans.some((s) => s.status === "running" || s.status === "queued")) startPoll(async () => {
    try { const fresh = await api("/scans"); state.scans = fresh; updateGauges();
      fresh.forEach((s) => {
        const tr = work.querySelector(`tr[data-id="${s.job_id}"]`);
        if (tr) { tr.children[0].replaceChildren(statusChip(s.status)); tr.children[3].replaceChildren(h("span", { class: "mono", text: s.findings == null ? "—" : String(s.findings) })); }
      });
      if (!fresh.some((s) => s.status === "running" || s.status === "queued")) stopPoll();
    } catch {}
  }, 4000);
}

/* ---- Scan detail (run-trace + log) ---- */
async function viewScanDetail(id) {
  setView("scans");
  state.selectedId = id;
  mount(skeletonList(3));
  async function load(initial) {
    let scan, results, log;
    try {
      scan = await api("/scans/" + id);
      results = await api("/scans/" + id + "/results").catch(() => ({ steps: [] }));
      log = await api("/scans/" + id + "/log").catch(() => "");
    } catch (e) { stopPoll(); return mount(errorBox("Could not load scan", e.message)); }
    state.results[id] = results;
    state.logText[id] = log;
    setPin(scan);
    updateGauges();

    const findings = flattenFindings(results);
    const head = h("div", { class: "viewhead" }, [
      h("div", {}, [
        h("div", { class: "rowtools", style: "margin-bottom:6px" }, [h("a", { class: "btn btn--ghost btn--sm", href: "#/scans" }, "← All scans")]),
        h("h1", { text: scan.mode === "full" ? "Full scan" : "Agent scan" }),
        h("div", { class: "sub mono", text: scan.job_id }),
      ]),
      h("div", { class: "rowtools" }, [
        findings.length ? h("a", { class: "btn btn--sm", href: "#/findings" }, [icon("findings"), `Findings (${findings.length})`]) : null,
        h("a", { class: "btn btn--sm", href: "#/reports" }, [icon("reports"), "Reports"]),
        (scan.status === "running" || scan.status === "queued") ? h("button", { class: "btn btn--sm btn--danger", onClick: (ev) => cancelScan(id, ev.currentTarget) }, [icon("close"), "Stop scan"]) : null,
        scan.status !== "running" && scan.status !== "queued" ? h("button", { class: "btn btn--sm btn--danger", onClick: () => delScan(id) }, [icon("trash"), "Delete"]) : null,
      ]),
    ]);
    const wrap = h("div", { class: "wrap" }, [head, runTrace(scan, results)]);
    if (scan.error) wrap.append(h("div", { class: "panel", style: "margin-top:16px;border-color:color-mix(in srgb,var(--st-failed) 40%,var(--rule))" }, h("div", { class: "trace" }, [h("div", { class: "panel__title", style: "color:var(--st-failed);margin-bottom:8px" }, [icon("close"), "Run failed"]), h("div", { class: "evidence", text: scan.error })])));
    wrap.append(h("div", { class: "panel", style: "margin-top:16px" }, [
      h("div", { class: "panel__head" }, [h("div", { class: "panel__title" }, [icon("health"), "Live log"]), h("span", { class: "mlabel", text: scan.status === "running" ? "streaming" : "complete" })]),
      h("div", { style: "padding:12px" }, logView(log)),
    ]));
    mount(wrap);
    if (scan.status !== "running" && scan.status !== "queued") stopPoll();
  }
  startPoll(load, 2500);
}

/* ---- Findings ---- */
async function viewFindings() {
  setView("findings");
  const id = state.selectedId || (state.scans[0] && state.scans[0].job_id);
  if (!id) { try { state.scans = await api("/scans"); } catch {} }
  const sid = state.selectedId || (state.scans[0] && state.scans[0].job_id);
  if (!sid) return mount(h("div", { class: "wrap" }, [h("div", { class: "viewhead" }, h("h1", { text: "Findings" })), emptyBox("findings", "No scan selected", "Run a scan first; its findings will appear here for triage and verification.", [h("a", { class: "btn btn--primary", href: "#/scans" }, "Go to scans")])]));
  state.selectedId = sid;
  mount(skeletonList());
  let results;
  try { results = await api("/scans/" + sid + "/results"); } catch (e) { return mount(errorBox("No results for this scan yet", e.message)); }
  state.results[sid] = results;
  const findings = flattenFindings(results);
  const counts = sevCounts(findings);

  const head = h("div", { class: "viewhead" }, [
    h("div", {}, [h("h1", { text: "Findings" }), h("div", { class: "sub mono", text: results.target || sid })]),
    h("div", { class: "rowtools" }, [h("a", { class: "btn btn--sm", href: "#/scan/" + sid }, "← Run detail")]),
  ]);
  const wrap = h("div", { class: "wrap" }, [head]);
  if (!findings.length) { wrap.append(emptyBox("findings", "No findings recorded", "This run produced no structured findings. That is not proof the target is secure — check tool coverage and the run log.", [h("a", { class: "btn btn--sm", href: "#/scan/" + sid }, "View run log")])); return mount(wrap); }

  // one live control reflows the whole grid, with a mono count readout
  const segBtn = (key, label, cnt) => h("button", { "aria-pressed": state.sevFilter === key, dataset: { k: key }, onClick: () => { state.sevFilter = key; renderGrid(); } }, [label, cnt != null ? h("span", { class: "cnt", text: " " + cnt }) : null]);
  const seg = h("div", { class: "segmented" }, [
    segBtn("all", "All", findings.length),
    ...SEV_ORDER.filter((s) => counts[s]).map((s) => segBtn(s, s[0].toUpperCase() + s.slice(1), counts[s])),
  ]);
  const readout = h("div", { class: "readout" });
  wrap.append(h("div", { class: "filterbar" }, [seg, readout]));
  const grid = h("div", {});
  wrap.append(grid);
  mount(wrap);

  function renderGrid() {
    wrap.querySelectorAll(".segmented button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.k === state.sevFilter));
    const shown = findings.filter((f) => state.sevFilter === "all" || normSev(f.severity) === state.sevFilter);
    const verified = shown.filter((f) => f.verified || f.verification_status === "human_reproduced").length;
    readout.innerHTML = "";
    readout.append(h("b", { text: String(shown.length) }), document.createTextNode(` shown · `), h("b", { text: String(verified) }), document.createTextNode(` verified · `), h("b", { text: String(shown.length - verified) }), document.createTextNode(` observed`));
    grid.replaceChildren(...shown.map((f) => findingCard(f, sid)));
    if (state.expandFid) {
      const hit = grid.querySelector('.finding[data-fid="' + CSS.escape(state.expandFid) + '"]');
      if (hit) { hit.scrollIntoView({ behavior: "smooth", block: "center" }); hit.classList.add("finding--flash"); }
      else notify("Finding is in this scan", "It may be filtered out; showing all severities.", "");
      state.expandFid = null;
    }
  }
  renderGrid();
}

function findingCard(f, sid) {
  const verified = f.verified === true || f.verification_status === "human_reproduced";
  const card = h("div", { class: "finding " + (verified ? "verified" : "observed"), dataset: { fid: f._id || "" }, "aria-expanded": (state.expandFid && f._id === state.expandFid) ? "true" : "false" });
  const row = h("button", { class: "finding__row", onClick: () => { const open = card.getAttribute("aria-expanded") === "true"; card.setAttribute("aria-expanded", open ? "false" : "true"); } }, [
    sevTag(f.severity),
    h("div", { class: "finding__name" }, [
      h("b", { text: f.name || "Unnamed finding" }),
      h("div", { class: "finding__meta", text: [f.tool, f.parameter ? "param=" + f.parameter : "", f._occ > 1 ? f._occ + "×" : ""].filter(Boolean).join("  ·  ") + (f.url ? "  ·  " + f.url : "") }),
    ]),
    h("div", { class: "finding__right" }, [verification(f), h("span", { class: "finding__chev" }, icon("chevron"))]),
  ]);
  const cvss = f.cvss_score != null ? f.cvss_score + (f.cvss_source ? ` (${f.cvss_source.replace(/_/g, " ")})` : "") : (["critical", "high"].includes(normSev(f.severity)) ? "⚠ not assessed" : "not supplied");
  const body = h("div", { class: "finding__body" }, [
    h("dl", { class: "kv" }, [
      row2("URL", h("span", { class: "mono", text: f.url || "—" })),
      row2("Method / param", `${f.method || "—"} / ${f.parameter || "—"}`),
      row2("CVSS v3.1", h("span", {}, [h("span", { class: "mono", text: String(cvss) }), f.cvss_vector ? h("span", { class: "mono", style: "color:var(--ink-3);display:block;font-size:11px", text: f.cvss_vector }) : null])),
      row2("DREAD", f.dread_score != null ? String(f.dread_score) : "not assessed"),
      row2("Confidence", f.confidence || "—"),
      row2("Finding ID", h("span", { class: "mono", text: f._id || "—" })),
      f.root_cause ? row2("Root cause", f.root_cause) : null,
      f.remediation ? row2("Remediation", f.remediation) : null,
    ]),
    h("div", { class: "proof-label" }, [h("span", { class: "mlabel", text: "Evidence" }), h("span", { class: "mlabel", style: "color:var(--ink-3)", text: "— proof, shown with the finding" })]),
    h("div", { class: "evidence", text: f.evidence || f.raw_output || "No evidence captured." }),
    h("div", { class: "actions-row" }, [
      verified
        ? h("span", { class: "vstate vstate--verified" }, [icon("stamp"), "Verified in memory"])
        : h("button", { class: "btn btn--sm btn--primary", onClick: (ev) => openVerify(f, sid, ev.currentTarget) }, [icon("stamp"), "Promote"]),
      h("button", { class: "btn btn--sm", onClick: () => openCvss(f, sid) }, [icon("gauge"), "Assess CVSS"]),
    ]),
  ]);
  card.append(row, body);
  return card;
}
function row2(k, v) { return h("div", { style: "display:contents" }, [h("dt", { text: k }), typeof v === "string" ? h("dd", { text: v }) : h("dd", {}, v)]); }

/* ---- Reports ---- */
async function viewReports() {
  setView("reports");
  const sid = state.selectedId || (state.scans[0] && state.scans[0].job_id);
  if (!sid) { if (!state.scans.length) { try { state.scans = await api("/scans"); } catch {} } }
  const id = state.selectedId || (state.scans[0] && state.scans[0].job_id);
  if (!id) return mount(h("div", { class: "wrap" }, [h("div", { class: "viewhead" }, h("h1", { text: "Reports" })), emptyBox("reports", "No scan selected", "Reports are generated per scan. Run one first.", [h("a", { class: "btn btn--primary", href: "#/scans" }, "Go to scans")])]));
  state.selectedId = id;
  const kinds = [["summary", "Executive summary"], ["engineer", "Engineering detail"], ["remediation", "Remediation plan"]];
  let current = "summary";
  const head = h("div", { class: "viewhead" }, [
    h("div", {}, [h("h1", { text: "Reports" }), h("div", { class: "sub mono", text: id })]),
    h("button", { class: "btn btn--sm", onClick: async () => { try { await api("/scans/" + id + "/reports:regenerate", { method: "POST" }); notify("Reports regenerated", "", "ok"); load(current); } catch (e) { notify("Could not regenerate", e.message, "err"); } } }, [icon("refresh"), "Regenerate"]),
  ]);
  const pick = h("div", { class: "report-pick" }, kinds.map(([k, label]) => h("button", { class: "btn btn--sm", dataset: { k }, onClick: () => load(k) }, label)));
  const docWrap = h("div", {});
  const wrap = h("div", { class: "wrap" }, [head, pick, docWrap]);
  mount(wrap);
  async function load(kind) {
    current = kind;
    pick.querySelectorAll("button").forEach((b) => b.classList.toggle("btn--primary", b.dataset.k === kind));
    docWrap.replaceChildren(h("div", { class: "skeleton", style: "height:420px" }));
    try { const md = await api("/scans/" + id + "/reports/" + kind); docWrap.replaceChildren(h("article", { class: "doc reveal", html: renderMarkdown(md) })); }
    catch (e) { docWrap.replaceChildren(errorBox("Report unavailable", e.message)); }
  }
  load("summary");
}

/* ---- Health ---- */
async function viewHealth() {
  setView("health");
  mount(skeletonList(4));
  let health, tools;
  try { [health, tools] = await Promise.all([api("/health"), api("/tools")]); } catch (e) { return mount(errorBox("Could not load health", e.message)); }
  state.health = health;
  updateGauges();
  const wrap = h("div", { class: "wrap" }, [h("div", { class: "viewhead" }, [h("div", {}, [h("h1", { text: "Health & readiness" }), h("div", { class: "sub", text: "Backing services and the scanning toolchain. A tool that is down is simply skipped during a scan." })]), h("button", { class: "iconbtn", title: "Refresh", onClick: () => viewHealth() }, icon("refresh"))])]);

  const ol = health.ollama || {};
  const services = [
    { name: "Model (Ollama)", ok: ol.reachable, detail: ol.reachable ? `${health.model}${ol.model_present === false ? " · model not pulled" : ""}` : (ol.detail || "unreachable"), warn: ol.reachable && ol.model_present === false },
    { name: "OWASP ZAP", ok: (tools.categories.deep_scan && tools.categories.deep_scan.tools[0] || {}).available, detail: (tools.categories.deep_scan && tools.categories.deep_scan.tools[0] || {}).detail || health.zap_api },
  ];
  wrap.append(h("div", { class: "grid-tools", style: "margin-bottom:32px" }, services.map((s) => h("div", { class: "svc" }, [lamp(s.ok, s.warn), h("div", { class: "svc__body" }, [h("div", { class: "svc__name", text: s.name }), h("div", { class: "svc__detail", text: s.detail })])]))));

  if (health.registry_issues && health.registry_issues.length) wrap.append(h("div", { class: "panel", style: "margin-bottom:24px;border-color:color-mix(in srgb,var(--sev-high) 40%,var(--rule))" }, h("div", { style: "padding:12px 16px" }, [h("div", { class: "panel__title", style: "color:var(--sev-high)" }, [icon("close"), "Registry issues"]), ...health.registry_issues.map((i) => h("div", { class: "svc__detail", text: i }))])));

  Object.entries(tools.categories).forEach(([name, cat]) => {
    const block = h("div", { class: "toolcat panel" }, [
      h("div", { class: "toolcat__head", style: "padding:12px 16px 0" }, [h("h3", { text: name.replace(/_/g, " ") }), h("p", { text: cat.description })]),
      h("div", { style: "padding:4px 16px 8px" }, cat.tools.map((t) => h("div", { class: "toolrow" }, [lamp(t.available, false), h("span", { class: "toolrow__name", text: t.name }), h("span", { class: "toolrow__desc", text: t.description }), h("span", { class: "toolrow__detail", text: t.available ? "ready" : "missing" })]))),
    ]);
    wrap.append(block);
  });
  mount(wrap);
}

/* --------------------------- shared UI bits ------------------------------ */
function emptyBox(ic, title, body, actions) {
  return h("div", { class: "empty" }, [h("div", { class: "empty__mark" }, icon(ic)), h("h3", { text: title }), h("p", { text: body }), ...(actions || [])]);
}
function errorBox(title, msg) {
  return h("div", { class: "wrap" }, h("div", { class: "empty" }, [h("div", { class: "empty__mark", style: "border-color:color-mix(in srgb,var(--st-failed) 50%,var(--rule));color:var(--st-failed)" }, icon("close")), h("h3", { text: title }), h("p", { class: "mono", text: msg })]));
}

/* ------------------------------ dialogs ---------------------------------- */
const dlg = $("#scan-dialog");
function openDialog(title, bodyNode, footNodes) {
  dlg.replaceChildren(
    h("form", { method: "dialog" }, [
      h("div", { class: "sheet__head" }, [h("h2", { text: title }), h("button", { class: "iconbtn", value: "cancel", "aria-label": "Close" }, icon("close"))]),
      h("div", { class: "sheet__body" }, bodyNode),
      h("div", { class: "sheet__foot" }, footNodes),
    ])
  );
  dlg.showModal();
}
function closeDialog() { dlg.close(); }

function openNewScan() {
  const f = {};
  const target = h("input", { class: "input", value: "http://127.0.0.1:3000", required: true });
  const modeAgent = h("input", { type: "radio", name: "mode", value: "agent", checked: true });
  const modeFull = h("input", { type: "radio", name: "mode", value: "full" });
  const steps = h("input", { class: "input", type: "number", min: "1", max: "30", value: "10" });
  const actions = h("input", { class: "input", type: "number", min: "1", max: "5000", value: "500" });
  const authHdr = h("input", { class: "input", placeholder: "Authorization: Bearer …" });
  const username = h("input", { class: "input", placeholder: "user@example.com", autocomplete: "off" });
  const password = h("input", { class: "input", type: "password", placeholder: "••••••••", autocomplete: "new-password" });
  const loginUrl = h("input", { class: "input", placeholder: "(optional) https://host/rest/user/login" });
  const userField = h("input", { class: "input", placeholder: "(optional) field name, e.g. email" });
  const passField = h("input", { class: "input", placeholder: "(optional) field name, e.g. password" });
  const role = h("select", { class: "input" }, [
    h("option", { value: "", text: "Role — label only (optional)" }),
    h("option", { value: "user", text: "User" }),
    h("option", { value: "admin", text: "Admin" }),
  ]);
  const juice = h("input", { type: "checkbox", checked: true });
  const authorized = h("input", { type: "checkbox" });
  const grid2 = (kids) => h("div", { style: "display:grid;grid-template-columns:1fr 1fr;gap:8px" }, kids);
  const budgetField = h("div", { class: "field" }, [h("label", { text: "Max steps (agent)" }), steps, h("div", { class: "hint", text: "Upper bound on LLM-chosen actions." })]);
  const actionsField = h("div", { class: "field", style: "display:none" }, [h("label", { text: "Max actions (full)" }), actions, h("div", { class: "hint", text: "Safety ceiling for the deterministic sweep." })]);
  modeAgent.addEventListener("change", () => { budgetField.style.display = ""; actionsField.style.display = "none"; });
  modeFull.addEventListener("change", () => { budgetField.style.display = "none"; actionsField.style.display = ""; });

  const body = h("div", {}, [
    h("div", { class: "field" }, [h("label", { text: "Target URL" }), target, h("div", { class: "hint", text: "Loopback (127.0.0.1 / localhost) runs freely. Any other host requires explicit authorization below." })]),
    h("div", { class: "field" }, [h("label", { text: "Mode" }), h("div", { class: "seg2" }, [
      h("label", { class: "radio-card" }, [modeAgent, h("span", { class: "radio-card__face" }, [h("span", { class: "radio-card__t", text: "Agent" }), h("span", { class: "radio-card__d", text: "LLM chooses each step" })])]),
      h("label", { class: "radio-card" }, [modeFull, h("span", { class: "radio-card__face" }, [h("span", { class: "radio-card__t", text: "Full" }), h("span", { class: "radio-card__d", text: "Deterministic sweep" })])]),
    ])]),
    budgetField, actionsField,
    h("div", { class: "field" }, [h("label", { class: "check" }, [juice, h("span", {}, "Juice Shop auto-login (register a throwaway account)")])]),
    h("div", { class: "field" }, [
      h("label", { text: "Login credentials (optional)" }),
      h("div", { class: "hint", text: "Log in with a username/password to test the authenticated surface (user or admin). Works for standard form & JSON-API logins; sent only to the target, never stored or logged." }),
      grid2([username, password]),
      grid2([role, loginUrl]),
      grid2([userField, passField]),
    ]),
    h("div", { class: "field" }, [h("label", { text: "Auth token / header (optional — SSO/MFA fallback)" }), authHdr, h("div", { class: "hint", text: "For SSO/MFA or any flow auto-login can’t handle: paste a live session token from your browser’s devtools, e.g. Authorization: Bearer eyJ…" })]),
    h("div", { class: "field" }, [h("label", { class: "check" }, [authorized, h("span", {}, [h("b", { text: "I am authorized to actively test this host." }), " Required for any non-loopback target."])])]),
  ]);
  const submit = h("button", { class: "btn btn--primary", value: "default" }, [icon("plus"), "Launch scan"]);
  submit.addEventListener("click", async (ev) => {
    ev.preventDefault();
    const mode = modeFull.checked ? "full" : "agent";
    const payload = { target: target.value.trim(), mode, max_steps: +steps.value, max_actions: +actions.value, authorized: authorized.checked, juiceshop_auto_login: juice.checked, auth_header: authHdr.value.trim() || null, username: username.value.trim() || null, password: password.value || null, login_url: loginUrl.value.trim() || null, username_field: userField.value.trim() || null, password_field: passField.value.trim() || null, credential_role: role.value || null };
    submit.disabled = true; submit.replaceChildren(h("span", { class: "spin" }), document.createTextNode(" Launching…"));
    try { const job = await api("/scans", { method: "POST", body: JSON.stringify(payload) }); closeDialog(); notify("Scan launched", "Run " + job.job_id.slice(0, 8) + " is queued.", "ok"); location.hash = "#/scan/" + job.job_id; }
    catch (e) { submit.disabled = false; submit.replaceChildren(icon("plus"), document.createTextNode(" Launch scan")); notify("Could not start scan", e.message, "err"); }
  });
  openDialog("New scan", body, [h("button", { class: "btn btn--ghost", value: "cancel" }, "Cancel"), submit]);
}

function openVerify(f, sid, trigger) {
  const confirm = h("input", { type: "checkbox" });
  const dreadKeys = [["damage", "Damage"], ["reproducibility", "Reproducibility"], ["exploitability", "Exploitability"], ["affected_users", "Affected users"], ["discoverability", "Discoverability"]];
  const inputs = {};
  const grid = h("div", { class: "rating-grid" });
  dreadKeys.forEach(([k, label]) => { const inp = h("input", { class: "input", type: "number", min: "0", max: "10", step: "0.5", placeholder: "0–10" }); inputs[k] = inp; grid.append(h("label", { text: label }), inp); });
  const cvss = f.cvss_score != null ? f.cvss_score + (f.cvss_source ? ` (${f.cvss_source.replace(/_/g, " ")})` : "") : (["critical", "high"].includes(normSev(f.severity)) ? "⚠ not assessed" : "not supplied");
  // Review panel: the finding's own details + its evidence/code block, shown
  // right here so the operator reads the proof before attesting reproduction.
  const review = h("div", { class: "promote-review" }, [
    h("div", { class: "promote-review__head" }, [
      sevTag(f.severity),
      h("div", {}, [
        h("b", { text: f.name || "Unnamed finding" }),
        h("div", { class: "finding__meta", text: [f.tool, f.parameter ? "param=" + f.parameter : "", f.method || ""].filter(Boolean).join("  ·  ") }),
      ]),
    ]),
    h("dl", { class: "kv" }, [
      row2("URL", h("span", { class: "mono", text: f.url || "—" })),
      row2("CVSS v3.1", h("span", { class: "mono", text: String(cvss) })),
      row2("Finding ID", h("span", { class: "mono", text: f._id || "—" })),
    ]),
    h("div", { class: "proof-label" }, [h("span", { class: "mlabel", text: "Evidence" }), h("span", { class: "mlabel", style: "color:var(--ink-3)", text: "— proof to reproduce before promoting" })]),
    h("div", { class: "evidence", text: f.evidence || f.raw_output || "No evidence captured." }),
  ]);
  const body = h("div", {}, [
    h("p", { style: "margin-top:0;color:var(--ink-2);font-size:var(--fs-small)" }, ["Promoting ", h("b", { text: f.name }), " moves it from observed to verified memory. Review the evidence below, reproduce it against the target, then attest and promote."]),
    review,
    h("div", { class: "field" }, h("label", { class: "check" }, [confirm, h("span", {}, "I independently reproduced this finding.")])),
    h("div", { class: "field" }, [h("label", { text: "DREAD ratings (optional)" }), grid, h("div", { class: "hint", text: "Leave blank to skip DREAD scoring." })]),
  ]);
  const submit = h("button", { class: "btn btn--primary" }, [icon("check"), "Promote to verified"]);
  submit.addEventListener("click", async (ev) => {
    ev.preventDefault();
    if (!confirm.checked) { notify("Confirmation required", "Tick the reproduction box to promote this finding.", "err"); return; }
    let dread = null;
    const vals = Object.fromEntries(dreadKeys.map(([k]) => [k, inputs[k].value]));
    if (Object.values(vals).some((v) => v !== "")) {
      if (Object.values(vals).some((v) => v === "")) { notify("Incomplete DREAD", "Fill all five ratings or leave all blank.", "err"); return; }
      dread = Object.fromEntries(Object.entries(vals).map(([k, v]) => [k, +v]));
    }
    submit.disabled = true;
    try { const r = await api(`/scans/${sid}/findings/${f._id}/verify`, { method: "POST", body: JSON.stringify({ confirm: true, dread }) }); closeDialog(); notify("Finding verified", r.detail || "", "ok"); if (state.view === "findings") viewFindings(); }
    catch (e) { submit.disabled = false; notify("Could not verify", e.message, "err"); }
  });
  openDialog("Verify finding", body, [h("button", { class: "btn btn--ghost", value: "cancel" }, "Cancel"), submit]);
}

function openCvss(f, sid) {
  const metrics = [["AV", "Attack vector", { N: "Network", A: "Adjacent", L: "Local", P: "Physical" }], ["AC", "Attack complexity", { L: "Low", H: "High" }], ["PR", "Privileges required", { N: "None", L: "Low", H: "High" }], ["UI", "User interaction", { N: "None", R: "Required" }], ["S", "Scope", { U: "Unchanged", C: "Changed" }], ["C", "Confidentiality", { N: "None", L: "Low", H: "High" }], ["I", "Integrity", { N: "None", L: "Low", H: "High" }], ["A", "Availability", { N: "None", L: "Low", H: "High" }]];
  const sels = {};
  const grid = h("div", {});
  metrics.forEach(([k, label, opts]) => { const sel = h("select", { class: "select" }, Object.entries(opts).map(([v, t]) => h("option", { value: v, text: `${v} — ${t}` }))); sels[k] = sel; grid.append(h("div", { class: "field" }, [h("label", { text: `${k} · ${label}` }), sel])); });
  const body = h("div", {}, [
    h("p", { style: "margin-top:0;color:var(--ink-2);font-size:var(--fs-small)" }, ["A type-level CVSS v3.1 vector for ", h("b", { text: f.name }), " (tool: ", h("span", { class: "mono", text: f.tool }), "). Applies to every occurrence of this type; regenerate reports to see it."]),
    grid,
  ]);
  const submit = h("button", { class: "btn btn--primary" }, "Save assessment");
  submit.addEventListener("click", async (ev) => {
    ev.preventDefault();
    const vector = "CVSS:3.1/" + metrics.map(([k]) => `${k}:${sels[k].value}`).join("/");
    submit.disabled = true;
    try { const r = await api("/cvss-assessments", { method: "POST", body: JSON.stringify({ tool: f.tool, name: f.name, vector }) }); closeDialog(); notify("CVSS saved", `${vector} → ${r.score}`, "ok"); }
    catch (e) { submit.disabled = false; notify("Could not save", e.message, "err"); }
  });
  openDialog("Assess CVSS v3.1", body, [h("button", { class: "btn btn--ghost", value: "cancel" }, "Cancel"), submit]);
}

async function cancelScan(id, trigger) {
  if (!window.confirm("Stop this scan? It ends after the current action finishes; everything found so far is kept.")) return;
  if (trigger) { trigger.disabled = true; trigger.replaceChildren(h("span", { class: "spin" }), document.createTextNode(" Stopping…")); }
  try { const r = await api("/scans/" + id + "/cancel", { method: "POST" }); notify("Stop requested", r.detail || "", "ok"); }
  catch (e) { if (trigger) { trigger.disabled = false; trigger.replaceChildren(icon("close"), document.createTextNode(" Stop scan")); } notify("Could not stop scan", e.message, "err"); }
}

async function delScan(id) {
  if (!window.confirm("Delete this scan and all its stored results?")) return;
  try { await api("/scans/" + id, { method: "DELETE" }); notify("Scan deleted", "", "ok"); if (state.selectedId === id) state.selectedId = null; location.hash = "#/scans"; }
  catch (e) { notify("Could not delete", e.message, "err"); }
}

/* ------------------------- gauges + rail pin ----------------------------- */
function gauge(k, valueNode) { return h("div", { class: "gauge" }, [h("span", { class: "gauge__k", text: k }), h("div", { class: "gauge__v" }, valueNode)]); }
async function updateGauges() {
  if (!state.health) { try { state.health = await api("/health"); } catch { return; } }
  const hh = state.health, ol = hh.ollama || {};
  const zapOk = /\bZAP\b/i.test((hh.tools && hh.tools.zap && hh.tools.zap.detail) || "") && hh.tools.zap.available;
  const running = state.scans.filter((s) => s.status === "running" || s.status === "queued").length;
  $("#ledger-gauges").replaceChildren(
    gauge("model", [lamp(ol.reachable, ol.reachable && ol.model_present === false), h("span", { class: "mono", text: hh.model })]),
    gauge("zap", [lamp(zapOk, false), h("span", { class: "mono", text: zapOk ? "online" : "offline" })]),
    gauge("queue", [running ? h("span", { class: "lamp lamp--live" }) : lamp(true, false), h("span", { class: "mono", text: running ? running + " active" : "idle" })]),
  );
}
function setPin(scan) {
  const host = scan ? scan.target : null;
  $("#pin-target-value").textContent = host || "—";
  const loopback = host && /\/\/(127\.0\.0\.1|localhost|\[::1\])(:|\/|$)/.test(host);
  $("#pin-auth").replaceChildren(host ? h("span", { class: "chip", dataset: { st: loopback ? "completed" : "running" }, style: loopback ? "color:var(--st-completed);background:color-mix(in srgb,var(--st-completed) 12%,transparent)" : "" }, [icon("target"), loopback ? "loopback" : "authorized host"]) : document.createTextNode(""));
}

/* ------------------------------ markdown --------------------------------- */
function renderMarkdown(md) {
  const lines = String(md).replace(/\r\n/g, "\n").split("\n");
  let out = "", i = 0;
  const inline = (t) => esc(t)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|[^*])\*([^*]+)\*/g, "$1<em>$2</em>")
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noreferrer noopener">$1</a>');
  while (i < lines.length) {
    const ln = lines[i];
    if (/^```/.test(ln)) { let b = ""; i++; while (i < lines.length && !/^```/.test(lines[i])) b += lines[i++] + "\n"; i++; out += `<pre><code>${esc(b)}</code></pre>`; continue; }
    if (/^\s*$/.test(ln)) { i++; continue; }
    const hm = ln.match(/^(#{1,6})\s+(.*)/);
    if (hm) { const lv = hm[1].length; out += `<h${lv}>${inline(hm[2])}</h${lv}>`; i++; continue; }
    if (/^\s*>/.test(ln)) { let b = ""; while (i < lines.length && /^\s*>/.test(lines[i])) b += lines[i++].replace(/^\s*>\s?/, "") + " "; out += `<blockquote>${inline(b.trim())}</blockquote>`; continue; }
    if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(ln)) { out += "<hr/>"; i++; continue; }
    if (/^\s*\|.*\|\s*$/.test(ln) && lines[i + 1] && /^\s*\|[\s:|-]+\|\s*$/.test(lines[i + 1])) {
      const cell = (r) => r.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
      const head = cell(ln); i += 2; let rows = "";
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) { rows += "<tr>" + cell(lines[i++]).map((c) => `<td>${inline(c)}</td>`).join("") + "</tr>"; }
      out += `<table><thead><tr>${head.map((c) => `<th>${inline(c)}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table>`; continue;
    }
    if (/^\s*[-*+]\s+/.test(ln)) { let items = ""; while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) items += `<li>${inline(lines[i++].replace(/^\s*[-*+]\s+/, ""))}</li>`; out += `<ul>${items}</ul>`; continue; }
    if (/^\s*\d+\.\s+/.test(ln)) { let items = ""; while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) items += `<li>${inline(lines[i++].replace(/^\s*\d+\.\s+/, ""))}</li>`; out += `<ol>${items}</ol>`; continue; }
    let p = ln; i++; while (i < lines.length && !/^\s*$/.test(lines[i]) && !/^(#{1,6}\s|```|\s*[-*+]\s|\s*\d+\.\s|\s*\||\s*>)/.test(lines[i])) p += " " + lines[i++];
    out += `<p>${inline(p)}</p>`;
  }
  return out;
}

/* ------------------------------- router ---------------------------------- */
/* ------------------------------- search ---------------------------------- */
function _searchErr(text) {
  return h("div", { class: "search__err" }, [icon("close"), h("span", { text })]);
}
async function viewSearch() {
  setView("search");
  const input = h("input", { class: "input search__input", type: "text", maxlength: "64",
    placeholder: "Paste a finding or scan ID…", autocomplete: "off", spellcheck: "false" });
  const msg = h("div", { class: "search__msg" });
  const run = async () => {
    const id = (input.value || "").trim().toLowerCase();
    msg.replaceChildren();
    if (!/^[a-f0-9]{32}$/.test(id)) { msg.append(_searchErr("Enter a 32-character hex ID — findings and scans both use this format.")); return; }
    try { await api("/scans/" + id); state.selectedId = id; location.hash = "#/scan/" + id; return; } catch (e) {}
    try {
      const r = await api("/findings/" + id);
      state.selectedId = r.job_id; state.sevFilter = "all"; state.expandFid = id;
      if (location.hash.replace(/^#\/?/, "") === "findings") viewFindings(); else location.hash = "#/findings";
      return;
    } catch (e) {}
    msg.append(_searchErr("No scan or finding was found with that ID in any stored run."));
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); run(); } });
  const panel = h("div", { class: "panel search__panel" }, [
    h("div", { class: "search__box" }, [icon("search"), input]),
    h("div", { class: "search__actions" }, [h("button", { class: "btn btn--primary", onClick: run }, [icon("search"), "Search"])]),
    h("p", { class: "search__hint", text: "Looks up a scan by its job ID, or a finding by its finding ID, across every stored scan. A finding's ID is on its detail panel; a scan's ID is in its URL." }),
    msg,
  ]);
  mount(h("div", { class: "wrap" }, [
    h("div", { class: "viewhead" }, h("div", {}, [h("h1", { text: "Search" }), h("div", { class: "sub", text: "Jump straight to any scan or finding by its ID." })])),
    panel,
  ]));
  setTimeout(() => { try { input.focus(); } catch {} }, 30);
}

function route() {
  stopPoll();
  const hash = location.hash.replace(/^#\/?/, "") || "scans";
  const parts = hash.split("/");
  if (parts[0] === "scan" && parts[1]) return viewScanDetail(parts[1]);
  switch (parts[0]) {
    case "findings": return viewFindings();
    case "search": return viewSearch();
    case "reports": return viewReports();
    case "health": return viewHealth();
    default: return viewScans();
  }
}

/* ------------------------------- theme ----------------------------------- */
(function initTheme() {
  let t; try { t = localStorage.getItem("adstek-theme"); } catch {}
  if (!t) t = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  document.documentElement.dataset.theme = t;
  $("#theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("adstek-theme", next); } catch {}
  });
})();

window.addEventListener("hashchange", route);
updateGauges();
route();
