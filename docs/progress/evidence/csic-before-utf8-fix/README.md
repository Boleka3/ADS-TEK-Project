# CSIC 2010 — the run *before* UTF-8 validation was switched off

The "before" side of the charset fix (BUILD-SPEC §21, §22). Full write-up:
[PHASE-P1-REPORT.md §10](../../PHASE-P1-REPORT.md). The fix itself is
`staging/coraza/config.d/900950-utf8-validation.conf`.

**No CSIC rows, labels or manifests are tracked in git.** CSIC 2010's commercial terms are
unresolved (STATUS), so it is local measurement only: the dataset, the row manifests and the
measurement databases all live under the gitignored `data/` (and `staging/answers/`, also ignored).
This file is the pointer, and the reproduction recipe is what makes the numbers checkable rather
than the artifacts.

To be exact, because "nothing derived" would be too strong: the tracked documentation **does** quote
short fragments of CSIC request data as evidence — matched values like `Altamiranda Aragon\xe9s` and
URL fragments like `nombreA=Jam%F3n+Ib%E9rico` appear in this file, in
[PHASE-P1-REPORT.md §10](../../PHASE-P1-REPORT.md), in STATUS and in the WAF config's header
comment, because a root-cause finding that does not show the data is not evidence. **That is part of
the licence question for Boleka**, listed with it in STATUS: a handful of quoted fragments in an
internal report is a different thing from redistributing the dataset, but it is his call, and
removing them is a `grep` away if he says so.

What that run measured, with the WAF as CRS ships it (UTF-8 validation **on**):

| | before the fix | after the fix, same 1,000 rows |
|---|---|---|
| false positives, 500 labelled-normal | **67 = 1,340 per 10,000** | **0** |
| anomalous rows detected, of 500 | 239 (48%) | 130 (26%) |

All 67 false positives carried exactly one signal rule, **CRS 920250 "UTF8 Encoding Abuse Attack
Attempt"**, on matched data such as `Altamiranda Aragon\xe9s` and `Subir\xe1s Figaredo`. Of the 109
anomalous rows that stopped being detected, **none** carried an attack-family rule and **102**
carried latin-1 high bytes — Spanish words, not exploits.

## Where the artifacts are

Under the gitignored `data/evidence/csic-before-utf8-fix/`:

| file | what it is |
|---|---|
| `csic.jsonl` | the 1,000 replayed CSV rows by `idx`, with labels and request ids — the **tuning-set manifest** |
| `csic_measure.db` | the events and alerts that run produced |
| `csic_measure.audit.log`, `.access.log` | only the log bytes that run appended |
| `csic_measure.head` | the ledger head |

`csic.jsonl` is the file that matters: `scripts/measure_csic.py --exclude-answers` reads it so the
held-out run can prove it scored none of those rows.

## Reproducing it

The manifest is fully determined by the seed, so it can be regenerated rather than archived:

```bash
# the tuning sample, identical rows every time (verified: same idx set across two runs)
.venv/bin/python scripts/measure_csic.py --limit 1000 --seed 1234 \
    --out staging/answers/csic-tuning.jsonl --db data/csic_tuning.db
```

To reproduce the **failing** numbers, remove the `./coraza/config.d:/opt/coraza/config.d:ro` mount
from `staging/compose.yaml`, recreate the WAF (`docker compose up -d waf`), and run the same
command. Put the mount back afterwards — `pytest -m unit` fails while it is missing, by design
(`soc/tests/unit/test_waf_charset_config.py`).
