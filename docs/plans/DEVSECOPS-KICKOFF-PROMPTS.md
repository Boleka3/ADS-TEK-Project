# DevSecOps kickoff prompts for Claude Code

Use these **only after** the DevSecOps plan is approved (Part A `docs/plans/DEVSECOPS-PLAN.md` +
Part B `docs/plans/SAST-DAST-PLAN.md`) and Part A Appendix C's text has been pasted into
BUILD-SPEC.md and CLAUDE.md. Start each prompt in the repository root on the Mac. One phase per session;
sign off each gate before pasting the next prompt.

In the prompts, `A§n` = Part A and `B§n` = Part B.

---

## D0 — paste between the lines

---

You're the lead engineer building the **DevSecOps capability** of the ADS-TEK Security Agent.

**Read fully before doing anything:**
1. `CLAUDE.md`
2. `docs/plans/DEVSECOPS-PLAN.md` (Part A): the whole file. It wins over Part B where they differ.
3. `docs/plans/SAST-DAST-PLAN.md` (Part B v1.2): the whole file
4. `docs/plans/BUILD-SPEC.md` §2, §5, §6, §9, §14, §15, §19, §22–§24
5. `docs/progress/STATUS.md`

**This session: phase D0 only** (B§16 D0, tasks D0.1–D0.9, **plus** A§17.2).

1. Summarise back in at most 15 bullets: D0's tasks (B and A), its gate, the core changes and their
   non-sabotage tests, and anything ambiguous. Ask me (one question at a time, with your
   recommendation) before anything that pulls or builds images, runs `labs fetch` or `update-feeds`
   (network), migrates a store, or touches `.claude/`.
2. D0.1 starts with `git mv security_agent/capabilities/sast_dast security_agent/capabilities/devsecops`
   and the new boundary tests (A§17.2).
3. Check B§19 V1–V8, V12 and A§20 V20–V23, V25, V27, V28, V32 **as you reach them**. They are
   inspection experiments, not sensor code. If one fails, stop and ask with an alternative.
4. Before the tasks v2 migration: run `scripts/backup.sh`, then migrate a **copy** of `data/soc.db`
   first and paste the row counts.
5. Write the vulnlab **held-out half first**, including A§14's additions, record its sha256 in the
   ledger, and only then anything else in `labs/`.
6. Prove the D0 gate with real output, write `docs/progress/PHASE-D0-REPORT.md`, update STATUS.md,
   and **stop** for my sign-off.

**Rules:** never fabricate; `pytest -m unit` stays green; SOC unit + component + staging suites
re-run at the gate; no pentest file changes; never `git push`; local commits only if I allow them
in this session.

---

## Later phases (after I sign off the previous gate)

- **D1:** "D0 is signed off. Do phase D1 exactly as in B§16 (read B§5, B§7, B§8.1–8.2, B§8.8, B§9.1,
  B§12, B§13 first). Write rules only against vulnlab's tuning half; leave A§14's
  `reserved_for_rule_author` items uncovered. Prove the gate with real numbers (every miss listed, the
  per-rule precision table included), write PHASE-D1-REPORT.md, update STATUS.md, and stop."
- **D2:** "D1 is signed off. Do phase D2 (read B§2, B§6.2, B§8.3–8.8, B§13, B§19 V5/V6/V10/V11, and
  A§6.3 for the proxy's `X-ADS-Req` header). Before the first active scan, show me the rendered ZAP
  plan, the policy and the Nuclei allow-list, and wait for my OK. Prove the gate, including 'SOC
  events count unchanged', write PHASE-D2-REPORT.md, and stop."
- **D2b:** "D2 is signed off. Do phase D2b (read B§8.10–§8.12, the TLS rows of B§8.9, B§13 I11 and
  P-Z1/P-AU/P-API/P-TLS, B§15 scenarios 13–17, B§19 V16–V19). Before the first state-changing probe,
  show me the principal list, the probe budgets and the reset command, and wait for my OK. Prove the
  gate, including I11 from the ledger and proxy log, write PHASE-D2b-REPORT.md, and stop."
- **D3:** "D2b is signed off. Do phase D3 (read B§9, B§8.13, B§11.4, B§11.7.1, B§23 and B§15
  scenarios 1, 8, 9, 12, 18). P-COV covers the rows built so far. Prove the gate, write
  PHASE-D3-REPORT.md including a one-page **M1 summary** (what the model-free scanner does today,
  with its real numbers), and stop."
- **D3i:** "D3 is signed off. Do phase D3i (read A§3, A§4.3–4.4, A§6, A§7.1–7.4, A§8, A§9.1, A§13,
  A§14, A§15, A§17.3, A§20 V21–V25, V31). Sensor code goes only under `sensors/` and runs only inside
  `staging/iast/*` twins. Before building any twin image, show me the Dockerfiles and the compose
  profile and wait for my OK. Run the lexer tables and contract tests before any scan. Prove the gate
  (I14, I15 over 3 runs, P-I1–P-I4, P-H1, P-SR, the listed scenarios, SOC suites green), write
  PHASE-D3i-REPORT.md, and stop."
- **D3r:** "D3i is signed off. Do phase D3r (read A§6.10, A§7.5, A§15 I18/P-R1/P-R2/P-PL, A§16
  scenarios 28–29, A§17.4, A§20 V26, V31). Before the first enforce run, show me the run command and
  the twin, and wait for me to start it myself. No SOC code changes. Prove the gate, including the
  SOC store row count unchanged across the phase, write PHASE-D3r-REPORT.md, and stop."
- **D4:** "D3r is signed off. Do phase D4 (read B§10, B§12.3, B§13 I6–I8, P-A*, P-T, and A§10, A§9.3,
  A§12, A§15 I16/I17/P-ACT*/P-RULE/P-RT/P-TM, A§17.5). Report raw and final verdicts separately; don't
  tune prompts against the held-out set; held-out misses never feed the rule author. Report P-ACT2
  honestly and set the confirmer default from it. Prove the gate, write PHASE-D4-REPORT.md including
  an **M2 summary**, and stop."
- **D5:** "D4 is signed off. Do phase D5 (read B§11, B§15, B§17, B§18, B§23 and A§11, A§12.4, A§17.6,
  A§18, A§19, A§23). P-COV must pass for every row in B§23 and A§23. Before generating the signing key
  pair, stop: I generate it and set the env vars myself. Prove every scenario 1–35 as a test, run the
  full SOC suites as the non-sabotage proof, write PHASE-D5-REPORT.md plus the **M3 DevSecOps-standalone
  summary**, and stop."
