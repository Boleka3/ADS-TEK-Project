# Using the SOC dashboard and the SOC agent

A practical operator guide: how the loop runs, what each dashboard page shows, and — the part
people get stuck on — **what to base an escalate/dismiss/promote decision on**. Everything here is
verified against the running code (BUILD-SPEC §13/§16/§18), not from memory.

## 1. What the SOC agent does, every ~60 seconds

The `security-agent loop` runs one pass roughly every 60 s (`detection.interval_seconds`). A pass:

1. **Ingest** — tails the WAF's two log files (nginx access + Coraza audit) and writes each new
   request as an **event** in `data/soc.db`.
2. **Detect** — runs the detection layers over the new events and raises **alerts**:
   - L0 honeytokens (deterministic trip-wires),
   - L1 Sigma + CRS rules,
   - L2 correlations (scans, cross-request patterns),
   - L3 baseline deviations.
3. **Build cases** — groups related alerts (same source, within a 30-minute window) into **cases**.
4. **Triage** — for each case, the LLM runs **Investigator → Challenger → Judge** and writes a
   **verdict** to the ledger (e.g. `needs_human: …reasoning…`).
5. The **dashboard** shows the result. It polls — it is not a push stream — so a request becomes a
   visible case within roughly one loop interval.

> If the loop process is **not running**, nothing updates no matter how often you refresh. Check:
> `ps aux | grep "security-agent loop"`. The gateway (`security-agent gateway`) must also be up for
> triage, because the Judge calls the model through it.

## 2. The dashboard pages (`http://127.0.0.1:8010`)

| Page | What it is |
| --- | --- |
| `/` **Review queue** | The open cases. Auto-reloads every 10 s (meta-refresh, no JavaScript). Sort switch: **severity** (honeytokens & Critical first) or **time** (most recently active). Each case id is a link. |
| `/case/<id>` **Case detail** | One case's full story (see §3). This page does **not** auto-refresh — it is a snapshot so it won't reload while you are reading or typing a reason. |
| `/feed` **Live feed** | The raw stream: the latest alerts and the latest log lines *as ingested*. Read-only, auto-reloads every 10 s. Use this to watch traffic arrive, not just finished cases. |
| `/ask` **Ask the agent** | Read-only questions about what is stored, with citations (§18). |
| `/report` **Generate a report** | A period report (summary or engineer tier) for a chosen window. |

## 3. What a case page shows (and whether it's enough)

- **Header** — status + evidence state, source, destination, alert count, and **two clocks kept
  separate on purpose**:
  - **attack window** = when the requests actually arrived at the WAF (`events.timestamp`).
  - **first/last detected** = when the SOC *noticed* (`alerts.detected_at`). On a backlog these
    can be much later than the attack; that is why they are labelled, not called "opened".
- **Rules that fired** — grouped by rule, with count and the real first/last-seen times.
- **Requests behind the alerts** — the actual requests (method, path, the decoded payload, status,
  source). *Sampled:* up to 25, oldest first. Big cases are not shown exhaustively here — use
  `/report` (engineer tier) or `/feed` for the full picture.
- **Journey** — the triage trail from the ledger: `triage_started` → **`verdict`** (the Judge's
  call *and its reasoning*) → `remember`, plus any human decision you record. **This verdict line is
  the single most important thing on the page for deciding what to do.**
- **Record a decision** — the action form (see §4).

## 4. The decision: what to base it on, and what each button does

There is **no single "escalate" button**. You decide from four fields, then pick the matching
action.

**Read these first (all on the case page):**
- **status** — `needs_human` means the Judge could not safely decide and is handing it to you.
  These are your real queue. `new` is untriaged or low. `triaging` means it is back with the AI.
- **severity** — how bad it is *if real*.
- **evidence_state** — `observed` → `corroborated` → `reproduced`: how sure we are.
- **the verdict reasoning** in the Journey — *why* the Judge said what it said.

**The six actions** (dropdown on the case page; each records a ledger decision — the agent never
blocks or fixes anything itself, §16 is recommend-only):

| Action | Use it when | Effect |
| --- | --- | --- |
| **approve_pentest_check** | You want the finding actively **confirmed** against staging. This is the closest thing to "escalate". | Queues a safe verification task. Refuses (with a reason) if the finding isn't reproducible. The runner is the pentest capability, wired in at Combine. |
| **approve_recommendation** | The agent's recommended response is sound and a human will carry it out. | Records acceptance against the case. |
| **decline** | The recommendation is wrong or not worth doing. *(reason required)* | Records the rejection. |
| **dismiss** | It's benign / a false positive. *(reason + benign evidence required)* | Closes the case. |
| **one_more_round** | You need the AI to dig further or answer a question. *(put the question in "reason")* | Sends it back to triage (`status → triaging`). |
| **promote_tier2** | The case produced a durable, trustworthy fact worth citing in **future** verdicts. *(reason required)* | Signs off the case's **memory fact** into Tier-2 memory. **This promotes a fact, not the case's severity.** |

**A simple routine:**
1. Open the case, read the **verdict** reasoning.
2. Confirm it against **Rules that fired** + **Requests behind the alerts**.
3. Real and you want it proven → **approve_pentest_check**. Sound recommendation → **approve_recommendation**.
   Noise → **dismiss** (with evidence). Need more → **one_more_round**. Learned something durable →
   **promote_tier2**.

## 5. "It shows so many cases"

That is the **pre-reset** store (a long run plus a crawler redirect-loop left ~1.8 M events and
~160 k mostly-noise alerts). After `./scripts/reset-soc-clean.sh` the queue holds a small set of
**real** cases from one bounded attack run — which is what this guide assumes.

## 6. Does it update live, or must I refresh/restart?

- The **queue** and the **feed** reload themselves every 10 s — no manual refresh.
- You only **restart the dashboard** to pick up **new code** (like this guide's changes). You do
  not restart it to see new cases.
- New cases appear on their own **as long as the loop (and gateway) are running**. Latency is about
  one loop interval (~60 s) plus the 10 s page reload.
