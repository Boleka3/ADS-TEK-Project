/* ADS-TEK Security Agent — SOC console (BUILD-SPEC §16).
 *
 * The ONE self-hosted script. It progressively enhances the review queue into something closer to a
 * real analyst console: an instant text filter, click-to-sort columns, live refresh without losing
 * your place, and keyboard navigation. With JS off, every page is still plain server-rendered HTML
 * and forms — this only adds.
 *
 * Security note: the server escapes every field, and the CSP is `script-src 'self'` (no inline, no
 * CDN). This file NEVER builds HTML from attacker data — it filters/sorts/reorders DOM nodes the
 * server already rendered and escaped, and reads their text with textContent. So nothing here can
 * turn attacker-written log text into script.
 */
(function () {
  "use strict";

  var state = { filter: "", sortCol: null, sortDir: 1 };

  function $(sel, root) { return (root || document).querySelector(sel); }
  function $all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  /* ---- client-side filter + sort over the already-rendered table --------------------------- */

  function rows() {
    var body = $("#queue-rows");
    return body ? $all("tr", body) : [];
  }

  function applyFilter() {
    var term = state.filter.trim().toLowerCase();
    var shown = 0;
    rows().forEach(function (tr) {
      var hit = !term || tr.textContent.toLowerCase().indexOf(term) !== -1;
      tr.style.display = hit ? "" : "none";
      if (hit) shown++;
    });
    var count = $("#q-count");
    if (count) {
      var total = rows().length;
      count.textContent = term ? (shown + " of " + total + " shown") : (total + " cases");
    }
  }

  function sortKey(tr, col) {
    var cell = tr.children[col];
    if (!cell) return "";
    if (cell.dataset && cell.dataset.sortkey !== undefined) return parseFloat(cell.dataset.sortkey) || 0;
    var text = (cell.textContent || "").trim();
    var num = parseFloat(text.replace(/[^0-9.\-]/g, ""));
    return (text !== "" && !isNaN(num) && /^[\s$+\-0-9.,]+$/.test(text)) ? num : text.toLowerCase();
  }

  function sortBy(col) {
    if (state.sortCol === col) { state.sortDir *= -1; } else { state.sortCol = col; state.sortDir = 1; }
    var body = $("#queue-rows");
    if (!body) return;
    var sorted = rows().sort(function (a, b) {
      var ka = sortKey(a, col), kb = sortKey(b, col);
      if (ka < kb) return -1 * state.sortDir;
      if (ka > kb) return 1 * state.sortDir;
      return 0;
    });
    sorted.forEach(function (tr) { body.appendChild(tr); });
    $all("#queue-table th[data-sort]").forEach(function (th, i) {
      th.setAttribute("aria-sort", i === col ? (state.sortDir === 1 ? "ascending" : "descending") : "none");
    });
  }

  function reapply() {
    if (state.sortCol !== null) {
      var col = state.sortCol, dir = state.sortDir;
      state.sortCol = null;            // force sortBy to treat this as a fresh sort in `dir`
      state.sortDir = dir === 1 ? -1 : 1;
      sortBy(col);
    }
    applyFilter();
  }

  /* ---- live refresh: fetch the current URL, swap only #queue-live ------------------------- */

  var timer = null;

  function liveRegion() { return $("#queue-live"); }

  function scheduleRefresh() {
    var region = liveRegion();
    if (!region) return;
    var secs = parseInt(region.getAttribute("data-refresh"), 10);
    if (!secs || secs < 2) return;
    if (timer) clearInterval(timer);
    timer = setInterval(function () {
      if (document.hidden) return;                 // don't poll a backgrounded tab
      refreshNow();
    }, secs * 1000);
  }

  function refreshNow() {
    var region = liveRegion();
    if (!region) return;
    fetch(window.location.href, { headers: { "X-Requested-With": "fetch" }, credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.text() : Promise.reject(r.status); })
      .then(function (html) {
        var doc = new DOMParser().parseFromString(html, "text/html");
        var fresh = doc.querySelector("#queue-live");
        var here = liveRegion();
        if (fresh && here) {
          here.innerHTML = fresh.innerHTML;        // server-escaped HTML; CSP blocks any inline script
          reapply();
          flash();
        }
      })
      .catch(function () { /* a failed poll is harmless; the next one tries again */ });
  }

  function flash() {
    var dot = $("#live-dot");
    if (!dot) return;
    dot.classList.remove("pulse");
    void dot.offsetWidth;                            // restart the CSS animation
    dot.classList.add("pulse");
  }

  /* ---- wiring (event delegation, so it survives a live-refresh swap) ----------------------- */

  document.addEventListener("input", function (e) {
    if (e.target && e.target.id === "q-filter") { state.filter = e.target.value; applyFilter(); }
  });

  document.addEventListener("click", function (e) {
    var th = e.target.closest ? e.target.closest("#queue-table th[data-sort]") : null;
    if (th) {
      var cols = $all("#queue-table th");
      sortBy(cols.indexOf(th));
      return;
    }
    // Row click opens the case — but let real links/buttons/inputs inside the row do their thing.
    var tr = e.target.closest ? e.target.closest("#queue-rows tr[data-href]") : null;
    if (tr && !e.target.closest("a,button,input,select,label,form")) {
      window.location.href = tr.getAttribute("data-href");
    }
  });

  var selected = -1;
  function visibleRows() { return rows().filter(function (tr) { return tr.style.display !== "none"; }); }
  function select(idx) {
    var vis = visibleRows();
    if (!vis.length) return;
    if (selected >= 0 && vis[selected]) vis[selected].classList.remove("row-sel");
    selected = Math.max(0, Math.min(idx, vis.length - 1));
    var tr = vis[selected];
    tr.classList.add("row-sel");
    tr.scrollIntoView({ block: "nearest" });
  }

  document.addEventListener("keydown", function (e) {
    var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if (e.key === "/" && !typing) { var f = $("#q-filter"); if (f) { e.preventDefault(); f.focus(); } return; }
    if (typing) return;
    if (e.key === "j") { select(selected + 1); }
    else if (e.key === "k") { select(selected - 1); }
    else if (e.key === "o" || e.key === "Enter") {
      var vis = visibleRows();
      if (selected >= 0 && vis[selected]) window.location.href = vis[selected].getAttribute("data-href");
    } else if (e.key === "r") { refreshNow(); }
  });

  function init() {
    applyFilter();
    scheduleRefresh();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
