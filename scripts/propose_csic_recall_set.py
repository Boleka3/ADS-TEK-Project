#!/usr/bin/env python3
"""Propose the hand-labelled CSIC "clear attacks" recall set, for Boleka to review (§21, §22).

    .venv/bin/python scripts/propose_csic_recall_set.py

§21 assigns this task precisely:

    "a hand-labeled set of clear attacks (SQLi, XSS, path traversal) for the recall gate ...
     Split by attack template so the same attack is never in both the tuning and held-out halves.
     Hand labels: Claude Code proposes candidates and documents the procedure; Boleka reviews them
     (no labeling with the rules being tested)"

So this script **proposes**. It assigns no gate number and it is not a scorer. The output is a
review sheet; the labels count only once Boleka has been through them.

WHY A SEPARATE SET EXISTS AT ALL. §21: "the anomalous set mixes real attacks with harmless odd
requests, so it is NOT a recall yardstick". That is measured, not assumed — of 239 anomalous rows
the agent detected in the 2026-12-04 run, 109 carried no attack-family rule at all and were flagged
only for containing accented Spanish text (PHASE-P1-REPORT §10.2). Recall against the raw anomalous
label would therefore be meaningless in both directions.

"NO LABELING WITH THE RULES BEING TESTED" — how that is honoured
---------------------------------------------------------------
This script reads **only the CSIC CSV**. It never opens `soc.db`, any measurement database, any
Coraza audit log, or `rules/sigma/`; it imports nothing from `security_agent`. The criteria below
were written from the *syntax of the payloads themselves* — SQL, HTML/JavaScript, SSI — not from
which requests CRS or our Sigma rules happened to flag. Grep this file for `crs`, `sigma` or
`alert`: there is nothing to find. A reviewer can therefore check the criteria against the dataset
without the detector being in the loop at all.

WHAT COUNTS AS A "CLEAR" ATTACK
-------------------------------
A candidate must carry a **literal injected construct** in a parameter value — something that has
no innocent reading in a shop's registration or basket form. A mutated parameter *name*
(`modoA=`, `B1A=`), an out-of-range number, or accented text is **not** included, however the
dataset labels it: those are the "harmless odd requests" §21 warns about, and a recall bar built on
them would measure the wrong thing.

Each criterion is deliberately narrow and is listed in the proposal with its own count, so Boleka
can accept or reject them one at a time rather than the set as a whole.

ATTACK TEMPLATE, AND WHY THE SPLIT IS BY TEMPLATE
-------------------------------------------------
CSIC's attacks are **generated**, by Paros proxy: a small number of fixed payload strings are
pasted into many different parameters and endpoints. The same payload also appears twice in a row
in the file — once as a GET query string, once as the POST body of the same request (verified at
idx 36005/36006 and throughout). Splitting rows at random would therefore put the *same attack* in
both halves and a "held-out" score would be measuring memorisation.

So the unit of splitting is the **template**: the offending parameter value, normalised (lowercased,
whitespace collapsed, digits and embedded Spanish words reduced) so that the same payload pasted
into a different field is recognised as the same attack. Templates, not rows, are dealt into the
two halves, by a hash of the template string so the deal is deterministic and reproducible.

LICENCE. CSIC 2010's commercial terms are unresolved (STATUS), so the candidate rows are written
under gitignored `data/`. Only counts, criteria and a few short illustrative fragments go into the
tracked proposal.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path

csv.field_size_limit(10 ** 7)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CSIC_CSV = PROJECT_ROOT / "data" / "datasets" / "CSIC2010_data_set" / "csic_database.csv"
OUT_DIR = PROJECT_ROOT / "data" / "evidence" / "csic-recall-proposal"
DOC_DIR = PROJECT_ROOT / "docs" / "progress" / "evidence" / "csic-recall-proposal"

#: The criteria, grouped by the class §21 names. Each entry: (criterion name, regex, why it is
#: unambiguous). Written from payload syntax only — no detector was consulted.
CRITERIA: dict[str, list[tuple[str, re.Pattern[str], str]]] = {
    "sqli": [
        (
            "stacked statement with DDL/DML",
            re.compile(r"(?i);\s*(drop|delete|insert|update|create|alter)\s+\w"),
            "a semicolon followed by a data-definition or data-modifying statement: a second "
            "statement smuggled into a parameter, which no form field has reason to contain",
        ),
        (
            "UNION SELECT / SELECT ... FROM",
            re.compile(r"(?i)\b(union\s+select|select\b[^&]{0,80}?\bfrom\b)"),
            "a complete query shape inside a parameter value",
        ),
        (
            "time-delay injection",
            re.compile(r"(?i)(waitfor\s+delay|sleep\s*\(|benchmark\s*\()"),
            "a deliberate server-side delay primitive; it exists only to prove injection",
        ),
        (
            "quote-break then SQL comment terminator",
            re.compile(r"(?i)'\s*\)?\s*;?\s*(--|#)\s*$"),
            "closes a string literal and comments out the rest of the statement",
        ),
        (
            "boolean tautology",
            re.compile(r"(?i)'\s*(or|and)\s*'?[^']{0,12}'?\s*=\s*'?[^']{0,12}'?"),
            "an always-true comparison injected to defeat a WHERE clause",
        ),
    ],
    "xss": [
        (
            "script element",
            re.compile(r"(?i)<\s*/?\s*script\b"),
            "a script tag in a parameter value is executable markup, never data",
        ),
        (
            "javascript: URL",
            re.compile(r"(?i)javascript\s*:"),
            "a script-scheme URL injected into an attribute or parameter",
        ),
        (
            "inline event handler",
            re.compile(r"(?i)\bon(error|load|mouseover|click|focus)\s*="),
            "an HTML event handler attribute, which only runs code",
        ),
        (
            "executable markup element",
            re.compile(r"(?i)<\s*(img|iframe|svg|object|embed|body)\b[^>]{0,120}(src|on\w+)\s*="),
            "an element injected with a source or handler attribute",
        ),
    ],
    # Listed BEFORE traversal deliberately: see CLASS_PRECEDENCE. An SSI directive that happens to
    # `cat /etc/passwd` is command execution, and calling it "traversal" because a sensitive path
    # appears inside it would manufacture a traversal class that this dataset does not have.
    # Present in the data, unambiguous, and NOT one of the three classes §21 named. Reported
    # separately so Boleka decides whether the recall gate should cover it.
    "ssi_command_injection": [
        (
            "SSI exec directive",
            re.compile(r"(?i)<!--\s*#\s*exec\b"),
            "a server-side-include exec directive: it runs a shell command on the server",
        ),
    ],
    "traversal": [
        (
            "relative traversal sequence",
            re.compile(r"(\.\./|\.\.\\|%2e%2e|%252e)"),
            "climbing out of the document root",
        ),
        (
            "absolute sensitive file path",
            re.compile(r"(?i)(^|[=&\"'\s])/(etc/passwd|proc/self)|boot\.ini|win\.ini"),
            "naming a system file a shop parameter has no reason to reference",
        ),
    ],
}

#: Which class a row is filed under when its payload matches more than one.
#:
#: Most specific construct wins, and the order is a judgement worth stating rather than leaving to
#: dict ordering. `ssi_command_injection` outranks `traversal` because every CSIC payload that
#: names `/etc/passwd` does so *inside* an SSI `#exec` directive: the attack is command execution
#: and the file path is its argument. Filing those 194 rows as "traversal" would invent a class to
#: match §22's wording, which is the opposite of labelling honestly.
CLASS_PRECEDENCE = ["ssi_command_injection", "sqli", "xss", "traversal"]

#: Normalisation applied to a payload before it becomes a template id.
_WS = re.compile(r"\s+")
_DIGITS = re.compile(r"\d+")
_ACCENTED = re.compile(r"[^\x00-\x7f]+")


def normalise_template(value: str) -> str:
    """Reduce a payload to the attack it is, so the same attack in another field matches.

    Digits, non-ASCII text (the Spanish product and surname values the payload was pasted next to)
    and whitespace runs carry no attack identity, so they are collapsed. What survives is the
    injected construct.
    """
    v = _ACCENTED.sub("~", value.lower())
    v = _DIGITS.sub("N", v)
    v = _WS.sub(" ", v).strip()
    return v


def decode(value: str) -> str:
    """CSIC payloads are URL-encoded once in the file, and some are double-encoded."""
    out = value
    for _ in range(2):
        nxt = urllib.parse.unquote_plus(out)
        if nxt == out:
            break
        out = nxt
    return out


def target_of(url: str) -> str:
    u = (url or "").strip()
    if u.upper().endswith(" HTTP/1.1"):
        u = u[: -len(" HTTP/1.1")].strip()
    for scheme in ("http://", "https://"):
        if u.lower().startswith(scheme):
            u = u[len(scheme):]
            slash = u.find("/")
            u = u[slash:] if slash >= 0 else "/"
            break
    return u or "/"


def fields(url: str, body: str) -> list[tuple[str, str]]:
    """Every (name, value) pair the request carries, from the query string and the body."""
    target = target_of(url)
    query = target.split("?", 1)[1] if "?" in target else ""
    pairs: list[tuple[str, str]] = []
    for blob in (query, body or ""):
        if not blob:
            continue
        pairs.extend(urllib.parse.parse_qsl(blob, keep_blank_values=True))
    return pairs


def rows() -> list[dict]:
    with CSIC_CSV.open(newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        out = []
        for i, row in enumerate(reader):
            if not row or len(row) < len(header):
                continue
            out.append({
                "idx": i,
                "label": row[0],
                "method": (row[1] or "GET").strip().upper(),
                "content_type": row[11],
                "body": row[14] or "",
                "url": row[16],
            })
    return out


def classify(url: str, body: str) -> list[dict]:
    """Every criterion match in this request, with the field and payload that triggered it."""
    found: list[dict] = []
    for name, raw_value in fields(url, body):
        value = decode(raw_value)
        for attack_class, criteria in CRITERIA.items():
            for criterion, pattern, _why in criteria:
                match = pattern.search(value)
                if match:
                    found.append({
                        "class": attack_class,
                        "criterion": criterion,
                        "field": name,
                        "payload": value,
                        "matched": match.group(0)[:60],
                    })
    return found


def half_for(template_id: str) -> str:
    """Deal a TEMPLATE (never a row) into one of the two halves, deterministically."""
    digest = hashlib.sha256(template_id.encode("utf-8")).hexdigest()
    return "tuning" if int(digest[:8], 16) % 2 == 0 else "heldout"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-examples", type=int, default=2,
                    help="illustrative fragments per criterion in the tracked proposal")
    args = ap.parse_args()

    if not CSIC_CSV.is_file():
        print(f"no CSIC dataset at {CSIC_CSV}", file=sys.stderr)
        return 1

    all_rows = rows()
    anomalous = [r for r in all_rows if r["label"] == "Anomalous"]
    normal = [r for r in all_rows if r["label"] == "Normal"]

    candidates: list[dict] = []
    # A sanity check that matters: run the SAME criteria over the labelled-NORMAL rows. Any hit
    # there is either a criterion that is too loose or a mislabelled row, and either way Boleka
    # needs to see it before trusting the set.
    normal_hits: list[dict] = []

    for row in anomalous:
        hits = classify(row["url"], row["body"])
        if not hits:
            continue
        # One row can match several criteria. The class is the one with the most matches, and ties
        # are broken by CLASS_PRECEDENCE (most specific construct first) rather than by dict order.
        # Every match is kept in the record either way, so a reviewer sees the full picture.
        by_class = Counter(h["class"] for h in hits)
        top = max(by_class, key=lambda c: (by_class[c], -CLASS_PRECEDENCE.index(c)))
        primary = next(h for h in hits if h["class"] == top)
        template_id = f"{top}:{normalise_template(primary['payload'])}"
        candidates.append({
            "idx": row["idx"],
            "method": row["method"],
            "target": target_of(row["url"]),
            "class": top,
            "criterion": primary["criterion"],
            "field": primary["field"],
            "matched": primary["matched"],
            "payload": primary["payload"],
            "template": template_id,
            "template_sha256": hashlib.sha256(template_id.encode()).hexdigest()[:16],
            "half": half_for(template_id),
            "all_matches": sorted({f"{h['class']}/{h['criterion']}" for h in hits}),
            "all_criteria": sorted({h["criterion"] for h in hits}),
        })

    for row in normal:
        hits = classify(row["url"], row["body"])
        if hits:
            normal_hits.append({
                "idx": row["idx"],
                "target": target_of(row["url"]),
                "matches": sorted({f"{h['class']}/{h['criterion']}" for h in hits}),
                "payload": hits[0]["payload"][:160],
            })

    # --- write the candidate rows (gitignored: CSIC-derived) ----------------------------------
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with (OUT_DIR / "candidates.jsonl").open("w", encoding="utf-8") as fh:
        for c in candidates:
            fh.write(json.dumps(c) + "\n")
    with (OUT_DIR / "normal_criterion_hits.jsonl").open("w", encoding="utf-8") as fh:
        for h in normal_hits:
            fh.write(json.dumps(h) + "\n")

    # --- the census ----------------------------------------------------------------------------
    by_class: dict[str, list[dict]] = defaultdict(list)
    for c in candidates:
        by_class[c["class"]].append(c)
    templates_by_class: dict[str, set[str]] = {
        k: {c["template"] for c in v} for k, v in by_class.items()
    }

    print("CSIC 2010 — proposed 'clear attacks' recall set (BUILD-SPEC §21, §22)")
    print("=" * 78)
    print(f"  rows in file                 : {len(all_rows)}  "
          f"({len(normal)} normal / {len(anomalous)} anomalous)")
    print(f"  anomalous rows proposed      : {len(candidates)} "
          f"({len(candidates) / len(anomalous) * 100:.1f}% of the anomalous label)")
    print(f"  anomalous rows NOT proposed  : {len(anomalous) - len(candidates)} — no literal "
          "injected construct")
    print()
    print("BY CLASS  (classes §21 names, plus any found that it does not)")
    print(f"  {'class':<24}{'rows':>7}{'templates':>11}{'tuning':>8}{'held-out':>10}")
    for cls in CRITERIA:
        rows_in = by_class.get(cls, [])
        tmpl = templates_by_class.get(cls, set())
        tune = len({t for t in tmpl if half_for(t) == "tuning"})
        held = len(tmpl) - tune
        flag = "" if rows_in else "   <-- NOT PRESENT IN THIS DATASET"
        print(f"  {cls:<24}{len(rows_in):>7}{len(tmpl):>11}{tune:>8}{held:>10}{flag}")
    print()
    print("BY CRITERION  (so each can be accepted or rejected on its own)")
    # Counted over EVERY row the criterion fires on, not only where it won the class assignment --
    # an earlier version counted primaries and so printed 0 for criteria that were firing on
    # hundreds of rows behind a more specific one.
    crit_rows: Counter[str] = Counter()
    for c in candidates:
        crit_rows.update(c["all_criteria"])
    print(f"  {'class':<24}{'criterion':<42}{'fires on':>9}")
    for cls, criteria in CRITERIA.items():
        for criterion, _rx, _why in criteria:
            n = crit_rows.get(criterion, 0)
            note = "   <-- never fires on this dataset" if not n else ""
            print(f"  {cls:<24}{criterion:<42}{n:>9}{note}")
    print("  (a row can satisfy several criteria, so these do not sum to the row total)")
    print()
    print("THE SPLIT IS BY TEMPLATE, NOT BY ROW")
    all_templates = {c["template"] for c in candidates}
    tune_rows = [c for c in candidates if c["half"] == "tuning"]
    held_rows = [c for c in candidates if c["half"] == "heldout"]
    print(f"  distinct attack templates    : {len(all_templates)}")
    print(f"  tuning   : {len(tune_rows):>5} rows from "
          f"{len({c['template'] for c in tune_rows})} templates")
    print(f"  held-out : {len(held_rows):>5} rows from "
          f"{len({c['template'] for c in held_rows})} templates")
    overlap = {c["template"] for c in tune_rows} & {c["template"] for c in held_rows}
    print(f"  templates in BOTH halves     : {len(overlap)}  "
          f"{'<-- MUST be 0' if overlap else '(none, as §21 requires)'}")
    print()
    print("CONTROL: the same criteria run over the labelled-NORMAL rows")
    print(f"  normal rows matching an attack criterion : {len(normal_hits)} of {len(normal)}")
    if normal_hits:
        print("  Every one is listed in normal_criterion_hits.jsonl. A hit here means either a")
        print("  criterion is too loose or the row is mislabelled — Boleka's call, and it must be")
        print("  resolved before the set is used.")
    else:
        print("  None. No criterion fires on a single one of the 36,000 benign rows, which is the")
        print("  strongest evidence available that they select attacks and not merely odd text.")
    print()
    print(f"  candidate rows  -> {OUT_DIR / 'candidates.jsonl'}")
    print(f"  normal controls -> {OUT_DIR / 'normal_criterion_hits.jsonl'}")
    print("  (gitignored: CSIC licence terms are unresolved)")
    print()
    print("NOT DONE HERE, ON PURPOSE")
    print("  - No recall number. These labels are a PROPOSAL; §21 gives the review to Boleka.")
    print("  - Nothing was replayed and no detector was consulted: this reads the CSV only.")

    # --- the tracked proposal ------------------------------------------------------------------
    DOC_DIR.mkdir(parents=True, exist_ok=True)
    write_proposal(DOC_DIR / "PROPOSAL.md", all_rows, normal, anomalous, candidates,
                   by_class, templates_by_class, crit_rows, normal_hits, args.max_examples)
    print(f"\n  review sheet -> {DOC_DIR / 'PROPOSAL.md'}")
    return 0


def write_proposal(path, all_rows, normal, anomalous, candidates, by_class,
                   templates_by_class, crit_rows, normal_hits, max_examples) -> None:
    lines: list[str] = []
    w = lines.append
    w("# Proposed CSIC 2010 “clear attacks” recall set — for Boleka to review")
    w("")
    w("**Status: a proposal.** §21 gives the review to you: *“Claude Code proposes candidates and "
      "documents the procedure; **Boleka reviews them** (no labeling with the rules being "
      "tested)”*. No recall number has been computed from these labels, and none should be until "
      "you have been through them.")
    w("")
    w(f"Produced by [`scripts/propose_csic_recall_set.py`](../../../../scripts/propose_csic_recall_set.py) "
      f"from {len(all_rows):,} CSV rows ({len(normal):,} normal / {len(anomalous):,} anomalous).")
    w("")
    w("## 1. Why this set has to exist")
    w("")
    w("§21: *“the anomalous set mixes real attacks with harmless odd requests, so it is **not** a "
      "recall yardstick”*. That is measured, not taken on trust — of the 239 anomalous rows the "
      "agent detected in the 2026-12-04 run, **109 carried no attack-family rule at all** and were "
      "flagged only for containing accented Spanish text "
      "([PHASE-P1-REPORT §10.2](../../PHASE-P1-REPORT.md)). A bar built on the raw label would "
      "measure the wrong thing in both directions.")
    w("")
    w("## 2. How “no labeling with the rules being tested” is honoured")
    w("")
    w("The script reads **only the CSIC CSV**. It never opens `soc.db`, a measurement database, a "
      "Coraza audit log or `rules/sigma/`, and it imports nothing from `security_agent`. The "
      "criteria were written from the **syntax of the payloads** — SQL, HTML/JavaScript, SSI — not "
      "from which requests CRS or our own rules flagged. You can check the criteria against the "
      "dataset with the detector entirely out of the loop.")
    w("")
    w("## 3. What counts as a “clear” attack")
    w("")
    w("A candidate must carry a **literal injected construct in a parameter value** — something "
      "with no innocent reading in a shop's registration or basket form. Deliberately **excluded**, "
      "however the dataset labels them: mutated parameter *names* (`modoA=`, `B1A=`, `pwdA=`), "
      "out-of-range numbers, and accented text. Those are §21's “harmless odd requests”.")
    w("")
    w(f"**{len(candidates):,} of {len(anomalous):,} anomalous rows** qualify "
      f"({len(candidates) / len(anomalous) * 100:.1f}%). The other "
      f"{len(anomalous) - len(candidates):,} carry no injected construct.")
    w("")
    w("## 4. The classes, and one that is missing")
    w("")
    w("| class | rows | templates | tuning | held-out |")
    w("|---|---|---|---|---|")
    for cls in CRITERIA:
        rows_in = by_class.get(cls, [])
        tmpl = templates_by_class.get(cls, set())
        tune = len({t for t in tmpl if half_for(t) == "tuning"})
        if not rows_in:
            w(f"| `{cls}` | **0** | 0 | 0 | 0 |")
        else:
            w(f"| `{cls}` | {len(rows_in):,} | {len(tmpl)} | {tune} | {len(tmpl) - tune} |")
    w("")
    w("> **§21 originally named SQLi, XSS and path traversal. CSIC 2010 contains no path "
      "traversal.** Verified: zero `../`, zero `..\\`, zero `%2e%2e`, zero `%252e`, zero "
      "`boot.ini`/`win.ini` across all 25,065 anomalous rows. The 194 rows mentioning "
      "`/etc/passwd` all do so **inside an SSI directive** "
      "(`<!--#exec cmd=\"rm -rf /;cat /etc/passwd\" -->`), which is command execution, not "
      "traversal, and folding them into a “traversal” class would be mislabelling to fit the "
      "spec.")
    w(">")
    w("> **DECIDED 2026-12-04 (Boleka): traversal is dropped from the CSIC clear-attack set.** "
      "§21 carries the amendment and its reasoning. §22's recall bar stays at ≥ 95% — this "
      "narrows one half's population because the data does not exist, it does not lower a bar. "
      "**Traversal recall is still gated** via the Juice Shop half of the same §22 row (4 labelled "
      "traversal attacks, 4 detected), and the traversal criteria below are **kept and still run**, "
      "reporting 0: a criterion that reports zero is evidence the check was made, and it applies "
      "unchanged if another dataset arrives.")
    w("")
    w("## 5. Each criterion, to accept or reject on its own")
    w("")
    w("Counts are every row the criterion fires on, so a row satisfying two criteria appears in "
      "both and the column does not sum to the row total. A criterion that never fires is kept in "
      "the table: the criteria were written from attack syntax before the counts were taken, and "
      "deleting the empty ones afterwards would hide that they were not fitted to this dataset.")
    w("")
    w("Note the `traversal` rows against §4's count of **0**: the *criterion* “absolute sensitive "
      "file path” does fire, on 194 rows, but every one of those rows also carries an SSI `#exec` "
      "directive and is therefore filed under `ssi_command_injection`, the more specific construct "
      "(`CLASS_PRECEDENCE` in the script). That is why the traversal class is empty: the only "
      "traversal-ish signal in this dataset is the argument of a command-execution payload.")
    w("")
    w("| class | criterion | fires on | why it has no innocent reading |")
    w("|---|---|---|---|")
    for cls, criteria in CRITERIA.items():
        for criterion, _rx, why in criteria:
            n = crit_rows.get(criterion, 0)
            cell = f"**{n:,}**" if n else "0 — never"
            w(f"| `{cls}` | {criterion} | {cell} | {why} |")
    w("")
    w("### Illustrative payloads")
    w("")
    w("Short fragments only (the CSIC licence is unresolved, so no rows are tracked in git):")
    w("")
    # Deduplicated by normalised payload: every CSIC attack is stored twice (GET query, then the
    # same attack as a POST body), so without this the examples repeat themselves.
    seen: dict[str, int] = defaultdict(int)
    shown_payloads: set[str] = set()
    for c in candidates:
        key = normalise_template(c["payload"])
        if key in shown_payloads or seen[c["criterion"]] >= max_examples:
            continue
        shown_payloads.add(key)
        seen[c["criterion"]] += 1
        frag = c["payload"][:120].replace("|", "\\|").replace("`", "'")
        w(f"- `{c['class']}` / {c['criterion']} — field `{c['field']}`: `{frag}`")
    w("")
    w("## 6. The split is by attack template, not by row")
    w("")
    w("CSIC's attacks are **generated by Paros proxy**: a small set of fixed payloads pasted into "
      "many parameters and endpoints. The file also stores each attack **twice in a row** — once as "
      "a GET query string, once as the POST body of the same request (idx 36005/36006 and "
      "throughout). Splitting rows at random would put the *same attack* in both halves, and the "
      "“held-out” score would measure memorisation.")
    w("")
    w("So the unit of splitting is the **template**: the offending parameter value, normalised "
      "(lowercased, whitespace collapsed, digits → `N`, non-ASCII Spanish text → `~`) so the same "
      "payload in a different field is recognised as the same attack. Templates are dealt into the "
      "halves by `sha256(template) % 2`, so the deal is deterministic and re-checkable.")
    w("")
    tune_rows = [c for c in candidates if c["half"] == "tuning"]
    held_rows = [c for c in candidates if c["half"] == "heldout"]
    t_t = {c["template"] for c in tune_rows}
    t_h = {c["template"] for c in held_rows}
    w(f"- distinct attack templates: **{len(t_t | t_h)}**")
    w(f"- tuning: **{len(tune_rows):,} rows** from {len(t_t)} templates")
    w(f"- held-out: **{len(held_rows):,} rows** from {len(t_h)} templates")
    w(f"- templates appearing in both halves: **{len(t_t & t_h)}** "
      f"{'— must be 0' if (t_t & t_h) else '(none, as §21 requires)'}")
    w("")
    w("## 7. Control: the same criteria over the 36,000 benign rows")
    w("")
    if normal_hits:
        w(f"**{len(normal_hits)} of {len(normal):,} labelled-normal rows match an attack "
          "criterion.** Each one is either a criterion that is too loose or a mislabelled row, and "
          "it is listed in `data/evidence/csic-recall-proposal/normal_criterion_hits.jsonl`. "
          "**This must be resolved before the set is used.**")
    else:
        w(f"**None.** Not one of the {len(normal):,} labelled-normal rows matches any criterion. "
          "That is the strongest evidence available here that the criteria select attacks rather "
          "than merely unusual text, and it was checked rather than assumed.")
    w("")
    w("## 8. Where this stands")
    w("")
    w("**Settled 2026-12-04 — path traversal: dropped** from the CSIC clear-attack set, on your "
      "decision. §4 above has the evidence, §21 of BUILD-SPEC carries the amendment, and "
      "traversal recall stays gated through the Juice Shop half.")
    w("")
    w("**Signed off 2026-12-05 — the criteria in §5, as proposed.** You answered \"Yes, sign "
      "off\". Recorded precisely, because the strength of the gate rests on what was actually "
      "checked: that is an acceptance of **the criteria**. It is *not* a row-level review of the "
      "candidates — a slice was offered below and not taken — and it is *not* a ruling on "
      "`ssi_command_injection`. So the record reads \"accepted the proposed criteria\", never "
      "\"reviewed the labels\".")
    w("")
    w("**Measured 2026-12-05 — the held-out half scored once: 1,811 of 1,812 = 99.9%** against "
      "§22's >= 95% bar, on all three denominators that were fixed in code before the run. "
      "Full result in `docs/progress/PHASE-P1-REPORT.md` §13, raw output in "
      "`data/evidence/csic-recall-heldout/run-2026-12-05.txt`.")
    w("")
    w("Two things are still open, neither of which changes that number:")
    w("")
    w("1. **`ssi_command_injection`** — §21 does not name it, but it is unambiguous and present "
      "(528 rows, 62 templates). Include it in the recall gate, or report it separately? The "
      "held-out run reports it both ways and **both read 99.9%**, so this now changes what the "
      "number *means*, not whether P1 passes.")
    w("2. **A sample to eyeball**, if you ever want one. Any slice of `candidates.jsonl`; it holds "
      "the row index, endpoint, field, matched fragment, template and half for every candidate. "
      "Re-scoring the held-out half after a label change would no longer be a gate number, so if "
      "a review changes anything the honest move is a fresh split, not a second run.")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
