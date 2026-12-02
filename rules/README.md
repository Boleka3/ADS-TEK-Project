# Detection rules

`sigma/` holds the Sigma rules the SOC runs as its L1 signature source (BUILD-SPEC §11).
`tests/` holds a must-match / must-not-match test for every rule; `pytest -m unit` runs them all,
and a rule with no test file is itself a test failure.

## Field names

Rules are written against SigmaHQ's **W3C** field names for `logsource: category: webserver`
(`cs-uri-query`, `cs-method`, `sc-status`, …), not against our column names, so a community rule
from SigmaHQ drops in unchanged. `security_agent/capabilities/soc/detection/pipeline.py` maps
them to our `events` columns, and maps the URI and body fields to **both** the raw and the decoded
column so one rule catches a double-encoded payload too.

A field we have no column for is deliberately **not** mapped: the rule then fails to load and is
counted as broken, instead of compiling into a query that quietly matches the wrong column.

## Third-party rules (DRL 1.1)

Rules taken or adapted from SigmaHQ are under the **Detection Rule License (DRL) 1.1**
(<https://github.com/SigmaHQ/Detection-Rule-License>), not the same licence as this repository.
Any such rule must keep its original `id`, `author` and `references`, and say in a comment where
it came from. The rules currently in `sigma/` are **our own**, written for this schema; the field
names were confirmed against three real SigmaHQ web rules
(`web_path_traversal_exploitation_attempt.yml`, `web_sql_injection_in_access_logs.yml`,
`web_xss_in_access_logs.yml`).

Licence obligations of DRL 1.1 have **not** been read in full yet — §24 P4 lists the licence notes
as a task. Before any rule is copied from SigmaHQ, read the DRL text and record what it requires.

## Rule conventions

- `id` is a UUID and never changes once a rule has fired in anger; it is what an alert is stamped
  with.
- `version` under `custom_attributes` is optional; without it the alert is stamped with the
  rule file's SHA-256, so a stamp always identifies exact rule text.
- `level` maps to the severity tiers in §9: critical/high/medium/low/informational.
- A rule must not depend on a column that masking redacts (B9) — see `pipeline.UNMAPPED_FIELDS`.
