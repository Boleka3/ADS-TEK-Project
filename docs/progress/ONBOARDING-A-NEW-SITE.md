# Pointing the agent at a different staging site

**Written 2026-12-05**, answering Boleka's question: *"I want to give you another staging website
rather than Juice Shop to test on with the pentest and monitoring with the SOC one — is the agent
ready for such a process, and what is needed from me to be able to monitor that website?"*

This is an audit of what is actually wired, not a plan. Every claim below was checked against the
code; where something is not ready I say so rather than describing what it would take.

---

## 1. The short answer

**Monitoring: yes, and with less work than you would expect.** The SOC watches the *WAF*, not the
application. Every detection rule keys on `logsource: category: webserver` — nginx access logs and
the Coraza audit log — and **not one rule or correlation filters on the destination host** (checked
across `rules/sigma/*.yml` and `detection/correlations.py`). So a different site behind the same
WAF produces the same shape of evidence and the same rules fire on it. Nothing in the detection
engine knows what Juice Shop is.

**Pentest verification: no, and not because of a missing wire.** §19 says the pentest capability
answers verification tasks *"from Combine on"*. Today a `FakePentestResponder` answers them, and
you have not started the Combine phase. I am also not allowed to touch the pentest code before you
do. So the agent can *monitor* a new site now; it cannot *verify a finding against* it by actually
attacking it until Combine. That is a sequencing fact, not a defect, and I have not tried to work
around it.

**One hard constraint that is yours, not mine.** CLAUDE.md limits attack traffic and verification
to `127.0.0.1:8088` and the internal Docker network. **So the new site has to run locally, behind
this lab's WAF.** If what you have in mind is a site hosted somewhere else, that needs you to
change that rule explicitly — I will not infer it, and `confira.adstek.co` is named in CLAUDE.md as
out of scope.

---

## 2. What was hard-wired to Juice Shop, and what I changed

I grepped `security_agent/`, `config/`, `staging/`, `rules/` and `scripts/` for `juice`, `8088`,
`staging-juice-shop` and `:3000`, then classified every hit.

### Fixed today (two real defects, not preparation)

| What | Where | Why it mattered |
|---|---|---|
| **The target allow-list was unreadable from config** | `core/orchestrator/tasks.py` | `config/default.yaml` has carried `handoff.allowed_targets` since §20, and a test asserted its value — but **nothing read it**. `validate()` checked a hardcoded `frozenset({"staging-juice-shop"})`. Two sources of truth with no way to notice they disagreed. Now `allowed_targets_from(config)` reads it and `TaskQueue` takes it, still defaulting to the restrictive list. |
| **~~The WAF's backend forced a file edit~~ — my fix was wrong and is reverted** | `staging/compose.yaml` | I changed `BACKEND` to `${STAGING_BACKEND:-…}` and wrote here that it was how to point the lab elsewhere. **It is not.** `BACKEND` is read only by the *image's* nginx template, and we replace `nginx.conf` wholesale; what actually routes traffic is `upstream backend { server juice-shop:3000; }` in `staging/nginx/{detection,blocking}/nginx.conf`, which the entrypoint copies **without envsubst** and so cannot contain a variable. Reverted to the literal with a comment saying all of this, because an env var that looks like a switch and silently changes nothing is worse than a literal. |

**Changing *which* targets are allowed is still yours.** §19 calls it "the declared staging list",
and adding a target to it is a decision, not a refactor. I made the mechanism configurable and
changed nothing about what is allowed today.

### Generic already — no change needed

- **Every Sigma rule** (`rules/sigma/*.yml`): all `category: webserver`, all matching on URI,
  decoded body and search text. None names a host.
- **The detection engine, correlations, baselines, case builder, L0–L3 scoring.** Checked: no
  destination filtering anywhere.
- **Both log adapters** (`nginx_access`, `coraza_audit`): they parse the WAF's output, which does
  not change with the application behind it.
- **The Ask panel and the ledger.** Nothing site-specific.

### Genuinely site-specific — this is the work

| What | Where | Why it cannot just be configured |
|---|---|---|
| **The lab's own service** | `staging/compose.yaml` | A new site is a new container on the internal `lab` network, with its own image, port and healthcheck. The WAF then proxies to it. |
| **Honeytokens** | `config/honeytokens.yaml`, `scripts/seed_honeytokens.py` | They are planted *through the application's own API* (`POST /api/Users`, `POST /api/Products`). A different app has different endpoints, or none, so the seeding is bespoke per site. |
| **Benign traffic** | `staging/probe.sh`, the Locust generator | The L3 baselines are learned from benign traffic. The current generator walks Juice Shop's catalogue and login. A new site needs its own, or the baselines learn nothing usable. |
| **Attack traffic** | `staging/attack.sh` | The purple-team run's 28 steps target Juice Shop endpoints. Reusing them against another site would report misses that are really 404s. |
| **Rule-test fixture default** | `detection/rule_tests.py:58` | `destination_domain: "staging-juice-shop"` is a default in the synthetic-event builder for rule tests. Cosmetic — no rule reads it — but it should become generic when a second site exists. |
| **Reset** | `staging/reset.sh` | Resets by recreating the Juice Shop container. A new site resets its own way, and §19's `reset_after_task` assumes it can. |

---

## 3. What I need from you

In rough order of how much it unblocks:

1. **The site itself, as something that runs locally.** A Docker image (ideally pinned by digest,
   as Juice Shop is), or a Dockerfile, or a repo I can build. Plus the port it listens on, and a
   URL that returns 200 when it is ready, for the healthcheck.
2. **Whether it may be attacked.** The purple-team run sends real SQLi, XSS, traversal and command
   injection. Non-destructive, but it is still attack traffic. If the site has a database that
   matters, say so and I will reset it between runs the way §19 does for Juice Shop.
3. **A name for the target**, to add to `handoff.allowed_targets` — e.g. `staging-acme-shop`.
   Follow the `staging-` convention; §19 matches exactly, with no pattern or suffix match.
4. **What normal traffic looks like.** Even a list of 10–20 URLs a real user hits, with methods and
   any form fields. This is what the L3 baselines learn, and it is the input I cannot invent: made-up
   benign traffic produces baselines that look fine and mean nothing.
5. **Where secrets would be planted**, if you want honeytokens. For Juice Shop it is a fake admin
   user and a product description. The equivalent on your site is a judgement about the app.
6. **Whether it has a login**, and a throwaway credential if so. Without one, roughly half the
   attack classes (auth bypass, session handling, privilege escalation) have nothing to aim at.
7. **Whether you are starting Combine.** Monitoring needs none of this. Real pentest verification
   against the new site needs it, and I will not start it on my own.

---

## 4. What I would do once I have 1–4

Deliberately stated as a plan rather than done, because it restructures the lab and CLAUDE.md says
a phase gets a plan and your approval first.

1. Add the site as a service on the internal `lab` network, then change `upstream backend` in
   **both** `staging/nginx/detection/nginx.conf` and `staging/nginx/blocking/nginx.conf` to point
   at it, and keep `BACKEND` in compose in step. Those nginx files cannot take a variable (the
   entrypoint copies them without envsubst), so this is a real edit in three places. If a second
   site becomes permanent, the honest fix is our own templating step for `nginx.conf` — that is a
   lab restructure and belongs in a plan, not in this list.
2. Generalise the lab's vocabulary: `staging/compose.yaml`'s service name, `reset.sh`, and the
   rule-test fixture default, so "the monitored site" is a variable rather than Juice Shop with
   Juice Shop's name in six places.
3. Write that site's `probe.sh` (benign) and `attack.sh` (purple-team) from what you give me in
   item 4, with each attack step carrying its own expected detection, as the current ones do.
4. Re-run the §23 level-3 staging suite and the purple-team measurement against it, and report the
   real numbers — including, specifically, **how much of the 96.6% purple-team score survives on a
   site the rules were not written against.** I expect it to drop, and that number is more
   informative about the agent than the Juice Shop one.
5. Honeytokens and baselines last, because both depend on the traffic in item 4 existing first.

**One thing I will say in advance.** The current detection rules were written while looking at
Juice Shop traffic. They key on attack *technique* rather than on Juice Shop's endpoints, which is
why I expect them to carry over — but "I expect" is not a measurement, and step 4 is where that
belief gets tested properly for the first time. A second site is the best test this agent has been
offered, precisely because nothing in it was tuned for one.
