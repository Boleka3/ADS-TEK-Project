#!/usr/bin/env python3
"""Plant the honeytokens from `config/honeytokens.yaml` into the staging Juice Shop (§11, L0).

    .venv/bin/python scripts/seed_honeytokens.py          # plant, then verify
    .venv/bin/python scripts/seed_honeytokens.py --check   # verify only, plant nothing

Scope: it talks ONLY to http://127.0.0.1:8088, the staging WAF, and refuses any other target.
A honeytoken is a deliberate change to someone's data, so planting one anywhere else needs written
authorisation and is not something this script will do.

The requests go **through the WAF**, not straight to Juice Shop, so the seeding traffic appears in
both logs like anything else. That matters: the seeding run is the one legitimate touch each token
will ever get, and it has to be visible and attributable rather than invisible.

Idempotent: Juice Shop rejects a duplicate email, which is treated as "already planted".
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
INVENTORY = PROJECT_ROOT / "config" / "honeytokens.yaml"

#: The only target this script will ever touch (BUILD-SPEC §8, CLAUDE.md scope rule).
WAF = "http://127.0.0.1:8088"

#: The honeytoken rule's id, from rules/sigma/web_honeytoken_touch.yml. The seeding run is
#: allow-listed for THIS RULE ONLY, so a real attack on the same request id would still alert.
HONEYTOKEN_RULE_ID = "7a1c6e2b-4d58-4f31-9f0a-1b2c3d4e5f07"

#: Every X-Request-ID this script caused. These exact ids -- and nothing broader -- become the
#: allow-list entries that tell the seeding run apart from an attacker (§11, I10).
SEEDED_REQUEST_IDS: list[str] = []

#: A long random-looking password nobody will guess. It is NOT a secret worth protecting -- the
#: account exists to be attacked -- but a weak one would let an attacker actually log in, which
#: turns a detection into an incident.
HONEY_PASSWORD = "Hny-7Qx4Lm2Vt9Rz-Bk8Wd3Np6Cs1Yg"


def _record_request_id(response: Any) -> None:
    """Keep the X-Request-ID the WAF returned. The label travels in the RESPONSE, so it never
    appears in a log line the SOC ingests -- the same reason the Locust generator does this."""
    try:
        request_id = response.headers.get("X-Request-ID")
    except Exception:  # pragma: no cover - a response with no headers
        return
    if request_id:
        SEEDED_REQUEST_IDS.append(request_id)


def _post(path: str, payload: dict, token: str | None = None) -> tuple[int, str]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        f"{WAF}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            _record_request_id(response)
            # NOT truncated: the login response carries a JWT, and a 300-character cut made the
            # JSON unparseable, so `login()` silently returned None and the honey product was
            # reported as un-plantable. Error bodies are trimmed where they are printed instead.
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        _record_request_id(exc)
        return exc.code, exc.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        return 0, f"unreachable: {exc.reason}"


def _get(path: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(f"{WAF}{path}", timeout=15) as response:
            _record_request_id(response)
            return response.status, response.read().decode("utf-8", "replace")[:4000]
    except urllib.error.HTTPError as exc:
        _record_request_id(exc)
        return exc.code, exc.read().decode("utf-8", "replace")[:300]
    except urllib.error.URLError as exc:
        return 0, f"unreachable: {exc.reason}"


def seed_account(email: str) -> str:
    status, body = _post(
        "/api/Users",
        {"email": email, "password": HONEY_PASSWORD, "passwordRepeat": HONEY_PASSWORD},
    )
    if status in (200, 201):
        return "planted"
    if status in (400, 401, 409) and ("already" in body.lower() or "unique" in body.lower()):
        return "already planted"
    if status == 0:
        return f"FAILED ({body})"
    return f"FAILED (HTTP {status}: {body[:120]})"


def login(email: str) -> str | None:
    """A bearer token for a honey account, or None.

    Product creation needs authentication (an anonymous POST /api/Products returns 401, measured).
    We hold the honey account's own password, so the honey account plants the honey product --
    which is also the most realistic story: a service account leaked its own key.
    """
    status, body = _post(
        "/rest/user/login", {"email": email, "password": HONEY_PASSWORD}
    )
    if status not in (200, 201):
        return None
    try:
        return json.loads(body).get("authentication", {}).get("token") or None
    except (ValueError, AttributeError):
        return None


def seed_product(name: str, description: str, token: str | None) -> str:
    if not token:
        return "FAILED (no token: could not log in as the honey account)"
    status, body = _post(
        "/api/Products",
        {"name": name, "description": description, "price": 13.37},
        token=token,
    )
    if status in (200, 201):
        return "planted"
    if status in (400, 401, 403):
        return f"FAILED: the app refused it (HTTP {status}) -- plant it another way"
    if status == 0:
        return f"FAILED ({body})"
    return f"FAILED (HTTP {status})"


def verify_account(email: str) -> str:
    """A honey account is planted if logging in with the WRONG password says "invalid", not
    "unknown user". Juice Shop returns 401 either way, so instead we check the user listing when
    it is reachable and otherwise report honestly that we cannot confirm it."""
    status, body = _get("/api/Users")
    if status in (200, 201):
        return "confirmed in /api/Users" if email in body else "NOT FOUND in /api/Users"
    return f"cannot confirm (GET /api/Users -> HTTP {status})"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify only, plant nothing")
    args = parser.parse_args()

    inventory = yaml.safe_load(INVENTORY.read_text(encoding="utf-8"))
    tokens = inventory["honeytokens"]

    # Seeding must be re-run after every `staging/reset.sh`: it recreates Juice Shop from the
    # pinned image, which wipes every planted account and product. A honeytoken rule firing on
    # nothing because the token was reset away would be an invisible detection gap.
    print("note: re-run this after every ./staging/reset.sh -- a reset wipes planted tokens.")

    status, _ = _get("/")
    if status != 200:
        print(f"the staging WAF at {WAF} is not serving (HTTP {status}).", file=sys.stderr)
        print("start it with ./scripts/start.sh", file=sys.stderr)
        return 1
    print(f"target: {WAF} (staging only)\n")

    results: dict[str, str] = {}
    for token in tokens:
        kind, match, token_id = token["kind"], token["match"], token["id"]
        if args.check:
            results[token_id] = verify_account(match) if kind == "account" else "not checked"
            continue
        if kind == "account":
            results[token_id] = seed_account(match)
        elif kind == "api_key":
            token = login(tokens[0]["match"])
            carrier = seed_product(
                "Internal DB Backup Utility",
                f"Automated backup tool. Service key: {match}. "
                f"Status endpoint: /api/v1/internal/db-backup",
                token,
            )
            results[token_id] = carrier
            # The endpoint token lives INSIDE that product description, so it is planted only if
            # the product was. Reporting it as planted regardless would be a trap that catches
            # nothing -- exactly what the inventory warns against.
            endpoint_ids = [t["id"] for t in tokens if t["kind"] == "endpoint"]
            for endpoint_id in endpoint_ids:
                results[endpoint_id] = (
                    "planted (inside the honey product description)"
                    if carrier == "planted"
                    else "NOT planted: its carrier product failed, see above"
                )
        elif kind == "endpoint":
            results.setdefault(token_id, "pending: planted with the api_key product")
        else:
            results[token_id] = "not planted (see the inventory note)"

    width = max(len(t) for t in results)
    for token_id, outcome in results.items():
        print(f"  {token_id:<{width}}  {outcome}")

    failures = [t for t, o in results.items() if o.startswith("FAILED")]
    print()
    if failures:
        print(f"{len(failures)} token(s) FAILED to plant: {failures}", file=sys.stderr)
        print("Nothing has been marked seeded in the inventory.", file=sys.stderr)
        return 1
    _allow_list_this_run()
    print()
    print("Update `seeded:` in config/honeytokens.yaml for the tokens reported planted.")
    return 0


def _allow_list_this_run() -> None:
    """Record THIS run's request ids as the one legitimate touch of each honeytoken.

    Without this the trap drowns itself: seeding two honey accounts and a honey product fires the
    honeytoken rule on our own traffic, and an operator who sees 15 Critical alerts from a seeding
    run learns to ignore the rule. Measured before this existed: 15 alerts, nearly all ours.

    The entries are the narrowest possible -- (honeytoken rule, exact request id) pairs. The
    source IP is NOT allow-listed, the endpoints are NOT allow-listed, and a real attack carrying
    a different request id still alerts. They are written unreviewed on purpose, so
    `security-agent detect` reports them as awaiting review (I10).
    """
    if not SEEDED_REQUEST_IDS:
        print("no X-Request-ID was returned, so nothing was allow-listed.", file=sys.stderr)
        print("The seeding traffic WILL raise honeytoken alerts. That is loud but not wrong.",
              file=sys.stderr)
        return

    from security_agent.core import store as core_store
    from security_agent.core.config import load_config
    from security_agent.core.memory.facts import FactStore, allow_request_ids

    config = load_config()
    conn = core_store.connect(
        config.path("store.path"),
        journal_mode=config.get("store.journal_mode", default="wal"),
    )
    facts = FactStore(conn)
    facts.ensure_schema()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    added = allow_request_ids(
        facts,
        SEEDED_REQUEST_IDS,
        rule_id=HONEYTOKEN_RULE_ID,
        reason=(
            "honeytoken seeding run by scripts/seed_honeytokens.py: this is the one legitimate "
            "touch of each token. Scoped to the honeytoken rule and these exact request ids only."
        ),
        added_by="scripts/seed_honeytokens.py",
        added_at=now,
    )
    conn.close()
    print(f"allow-listed {added} request id(s) for the honeytoken rule only (awaiting review).")


if __name__ == "__main__":
    raise SystemExit(main())
