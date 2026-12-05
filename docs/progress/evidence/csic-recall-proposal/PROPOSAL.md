# Proposed CSIC 2010 “clear attacks” recall set — for Boleka to review

**Status: a proposal.** §21 gives the review to you: *“Claude Code proposes candidates and documents the procedure; **Boleka reviews them** (no labeling with the rules being tested)”*. No recall number has been computed from these labels, and none should be until you have been through them.

Produced by [`scripts/propose_csic_recall_set.py`](../../../../scripts/propose_csic_recall_set.py) from 61,065 CSV rows (36,000 normal / 25,065 anomalous).

## 1. Why this set has to exist

§21: *“the anomalous set mixes real attacks with harmless odd requests, so it is **not** a recall yardstick”*. That is measured, not taken on trust — of the 239 anomalous rows the agent detected in the 2026-12-04 run, **109 carried no attack-family rule at all** and were flagged only for containing accented Spanish text ([PHASE-P1-REPORT §10.2](../../PHASE-P1-REPORT.md)). A bar built on the raw label would measure the wrong thing in both directions.

## 2. How “no labeling with the rules being tested” is honoured

The script reads **only the CSIC CSV**. It never opens `soc.db`, a measurement database, a Coraza audit log or `rules/sigma/`, and it imports nothing from `security_agent`. The criteria were written from the **syntax of the payloads** — SQL, HTML/JavaScript, SSI — not from which requests CRS or our own rules flagged. You can check the criteria against the dataset with the detector entirely out of the loop.

## 3. What counts as a “clear” attack

A candidate must carry a **literal injected construct in a parameter value** — something with no innocent reading in a shop's registration or basket form. Deliberately **excluded**, however the dataset labels them: mutated parameter *names* (`modoA=`, `B1A=`, `pwdA=`), out-of-range numbers, and accented text. Those are §21's “harmless odd requests”.

**3,684 of 25,065 anomalous rows** qualify (14.7%). The other 21,381 carry no injected construct.

## 4. The classes, and one that is missing

| class | rows | templates | tuning | held-out |
|---|---|---|---|---|
| `sqli` | 1,652 | 208 | 94 | 114 |
| `xss` | 1,504 | 126 | 66 | 60 |
| `ssi_command_injection` | 528 | 62 | 30 | 32 |
| `traversal` | **0** | 0 | 0 | 0 |

> **§21 originally named SQLi, XSS and path traversal. CSIC 2010 contains no path traversal.** Verified: zero `../`, zero `..\`, zero `%2e%2e`, zero `%252e`, zero `boot.ini`/`win.ini` across all 25,065 anomalous rows. The 194 rows mentioning `/etc/passwd` all do so **inside an SSI directive** (`<!--#exec cmd="rm -rf /;cat /etc/passwd" -->`), which is command execution, not traversal, and folding them into a “traversal” class would be mislabelling to fit the spec.
>
> **DECIDED 2026-12-04 (Boleka): traversal is dropped from the CSIC clear-attack set.** §21 carries the amendment and its reasoning. §22's recall bar stays at ≥ 95% — this narrows one half's population because the data does not exist, it does not lower a bar. **Traversal recall is still gated** via the Juice Shop half of the same §22 row (4 labelled traversal attacks, 4 detected), and the traversal criteria below are **kept and still run**, reporting 0: a criterion that reports zero is evidence the check was made, and it applies unchanged if another dataset arrives.

## 5. Each criterion, to accept or reject on its own

Counts are every row the criterion fires on, so a row satisfying two criteria appears in both and the column does not sum to the row total. A criterion that never fires is kept in the table: the criteria were written from attack syntax before the counts were taken, and deleting the empty ones afterwards would hide that they were not fitted to this dataset.

Note the `traversal` rows against §4's count of **0**: the *criterion* “absolute sensitive file path” does fire, on 194 rows, but every one of those rows also carries an SSI `#exec` directive and is therefore filed under `ssi_command_injection`, the more specific construct (`CLASS_PRECEDENCE` in the script). That is why the traversal class is empty: the only traversal-ish signal in this dataset is the argument of a command-execution payload.

| class | criterion | fires on | why it has no innocent reading |
|---|---|---|---|
| `sqli` | stacked statement with DDL/DML | **204** | a semicolon followed by a data-definition or data-modifying statement: a second statement smuggled into a parameter, which no form field has reason to contain |
| `sqli` | UNION SELECT / SELECT ... FROM | **204** | a complete query shape inside a parameter value |
| `sqli` | time-delay injection | **1,104** | a deliberate server-side delay primitive; it exists only to prove injection |
| `sqli` | quote-break then SQL comment terminator | **1,104** | closes a string literal and comments out the rest of the statement |
| `sqli` | boolean tautology | **344** | an always-true comparison injected to defeat a WHERE clause |
| `xss` | script element | **1,150** | a script tag in a parameter value is executable markup, never data |
| `xss` | javascript: URL | **354** | a script-scheme URL injected into an attribute or parameter |
| `xss` | inline event handler | 0 — never | an HTML event handler attribute, which only runs code |
| `xss` | executable markup element | 0 — never | an element injected with a source or handler attribute |
| `ssi_command_injection` | SSI exec directive | **528** | a server-side-include exec directive: it runs a shell command on the server |
| `traversal` | relative traversal sequence | 0 — never | climbing out of the document root |
| `traversal` | absolute sensitive file path | **194** | naming a system file a shop parameter has no reason to reference |

### Illustrative payloads

Short fragments only (the CSIC licence is unresolved, so no rows are tracked in git):

- `sqli` / stacked statement with DDL/DML — field `cantidad`: `'; DROP TABLE usuarios; SELECT * FROM datos WHERE nombre LIKE '%`
- `xss` / script element — field `login`: `bob@<SCRipt>alert(Paros)</scrIPT>.parosproxy.org`
- `sqli` / time-delay injection — field `precio`: `183','0','0');waitfor delay '0:0:15';--`
- `xss` / script element — field `modo`: `registro<SCRIPT>alert("Paros");</SCRIPT>`
- `ssi_command_injection` / SSI exec directive — field `errorMsg`: `"><!--#EXEC cmd="dir "--><`
- `sqli` / time-delay injection — field `password`: `8a9c27','0','0');waitfor delay '0:0:15';--`
- `xss` / javascript: URL — field `B2`: `Vaciar carritoparos" style="background:url(javascript:alert('Paros'))`
- `sqli` / stacked statement with DDL/DML — field `modo`: `entrar'; DROP TABLE usuarios; SELECT * FROM datos WHERE nombre LIKE '%`
- `sqli` / boolean tautology — field `nombre`: `' AND '1'='1`
- `sqli` / boolean tautology — field `apellidos`: `Laspiur' AND '1'='1`
- `ssi_command_injection` / SSI exec directive — field `B2`: `Vaciar carrito<!--#exec cmd="rm -rf /;cat /etc/passwd" -->`
- `xss` / javascript: URL — field `cantidad`: `paros" style="background:url(javascript:alert('Paros'))`

## 6. The split is by attack template, not by row

CSIC's attacks are **generated by Paros proxy**: a small set of fixed payloads pasted into many parameters and endpoints. The file also stores each attack **twice in a row** — once as a GET query string, once as the POST body of the same request (idx 36005/36006 and throughout). Splitting rows at random would put the *same attack* in both halves, and the “held-out” score would measure memorisation.

So the unit of splitting is the **template**: the offending parameter value, normalised (lowercased, whitespace collapsed, digits → `N`, non-ASCII Spanish text → `~`) so the same payload in a different field is recognised as the same attack. Templates are dealt into the halves by `sha256(template) % 2`, so the deal is deterministic and re-checkable.

- distinct attack templates: **396**
- tuning: **1,872 rows** from 190 templates
- held-out: **1,812 rows** from 206 templates
- templates appearing in both halves: **0** (none, as §21 requires)

## 7. Control: the same criteria over the 36,000 benign rows

**None.** Not one of the 36,000 labelled-normal rows matches any criterion. That is the strongest evidence available here that the criteria select attacks rather than merely unusual text, and it was checked rather than assumed.

## 8. Where this stands

**Settled 2026-12-04 — path traversal: dropped** from the CSIC clear-attack set, on your decision. §4 above has the evidence, §21 of BUILD-SPEC carries the amendment, and traversal recall stays gated through the Juice Shop half.

**Signed off 2026-12-05 — the criteria in §5, as proposed.** You answered "Yes, sign off". Recorded precisely, because the strength of the gate rests on what was actually checked: that is an acceptance of **the criteria**. It is *not* a row-level review of the candidates — a slice was offered below and not taken — and it is *not* a ruling on `ssi_command_injection`. So the record reads "accepted the proposed criteria", never "reviewed the labels".

**Measured 2026-12-05 — the held-out half scored once: 1,811 of 1,812 = 99.9%** against §22's >= 95% bar, on all three denominators that were fixed in code before the run. Full result in `docs/progress/PHASE-P1-REPORT.md` §13, raw output in `data/evidence/csic-recall-heldout/run-2026-12-05.txt`.

Two things are still open, neither of which changes that number:

1. **`ssi_command_injection`** — §21 does not name it, but it is unambiguous and present (528 rows, 62 templates). Include it in the recall gate, or report it separately? The held-out run reports it both ways and **both read 99.9%**, so this now changes what the number *means*, not whether P1 passes.
2. **A sample to eyeball**, if you ever want one. Any slice of `candidates.jsonl`; it holds the row index, endpoint, field, matched fragment, template and half for every candidate. Re-scoring the held-out half after a label change would no longer be a gate number, so if a review changes anything the honest move is a fresh split, not a second run.
