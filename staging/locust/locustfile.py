"""Benign traffic generator for the staging lab (BUILD-SPEC §8, blocker B7).

Browses, searches, registers, logs in with right **and wrong** passwords, and fills a basket —
the ordinary behaviour of real visitors, including the failures real visitors produce. Those
failures matter: a detector that calls every failed login an attack is useless, so the L3 baselines
(§11) are learned from this traffic and the false-positive rate in §22 is measured against it.

The number of mistyped logins per visitor is **capped** (see `typos_left`). An earlier version let
each visitor mistype indefinitely, which produced 14 failures for one account in ten minutes and
fired five L2 correlations on benign traffic. That is brute force by any reasonable definition, so
calling it benign would have forced the detector's threshold above any real attack.

**The answer file.** Every request's nginx ``X-Request-ID`` (returned by
``staging/nginx/detection/nginx.conf``) is appended to ``ANSWER_FILE`` as labeled benign. The SOC
**never reads this file** (§8): it is the truth key used afterwards to score, and an alert on any
id in it is a false positive. The label travels in the *response* header, so it never appears in a
log line the SOC ingests.

This runs **only** inside its own container on the ``edge`` network, never in ``.venv`` and never
against anything but the local WAF.
"""

from __future__ import annotations

import json
import os
import random
import string
import threading
import time
from pathlib import Path

from locust import HttpUser, between, events, task

TARGET = os.environ.get("TARGET", "http://waf:8080")
ANSWER_FILE = Path(os.environ.get("ANSWER_FILE", "/answers/benign.jsonl"))

#: Ordinary shopper searches. Nothing here is an attack payload.
SEARCH_TERMS = [
    "apple", "juice", "banana", "lemon", "shirt", "sticker", "cherry", "melon",
    "coffee", "mug", "honey", "sauce", "orange juice", "green smoothie",
]

#: Pages a visitor actually opens.
BROWSE_PATHS = [
    "/", "/#/", "/rest/products/1/reviews", "/api/Products", "/api/Challenges",
    "/rest/admin/application-configuration", "/assets/public/favicon_js.ico",
]

_lock = threading.Lock()


def _record(request_id: str | None, *, label: str, note: str) -> None:
    """Append one labeled request to the answer file. Never read by the SOC."""
    if not request_id:
        # No id means this request cannot be scored later. Say so rather than guessing.
        request_id = ""
    line = json.dumps(
        {
            "request_id": request_id,
            "label": label,
            "note": note,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "generator": "locust",
        }
    )
    with _lock:
        ANSWER_FILE.parent.mkdir(parents=True, exist_ok=True)
        with ANSWER_FILE.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def _random_email() -> str:
    tag = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
    return f"shopper.{tag}@example.test"


@events.test_start.add_listener
def _on_start(environment, **_: object) -> None:  # pragma: no cover - runs in the container
    _record(None, label="run_start", note=f"benign generator started against {TARGET}")


class Shopper(HttpUser):
    """One ordinary visitor."""

    host = TARGET
    wait_time = between(1, 4)

    def on_start(self) -> None:
        self.email = _random_email()
        self.password = "Sh0pper-" + "".join(random.choices(string.ascii_letters, k=8))
        self.registered = False
        self.token: str | None = None
        #: How many times this visitor will mistype its own password BEFORE getting it right.
        #: A real person mistypes once or twice and then succeeds or resets; they do not fail
        #: fourteen times in ten minutes on their own account.
        #:
        #: MEASURED, not guessed: with an uncapped `@task(3)` wrong-password task, one generator
        #: account produced 14 failures in a single 10-minute window and five L2 brute-force and
        #: credential-stuffing correlations fired on benign traffic. Those were real false
        #: positives -- but the honest fix is here, not in the detector. Raising the brute-force
        #: threshold above 14 to accommodate this would have blunted a real signal to fit
        #: unrealistic test data, and a genuine attacker doing 10 attempts would then pass unseen.
        self.typos_left = random.choice([0, 1, 1, 2])

    # -- helpers --------------------------------------------------------------------------------

    def _note(self, response, note: str) -> None:
        _record(response.headers.get("X-Request-ID"), label="benign", note=note)

    # -- what a visitor does --------------------------------------------------------------------

    @task(10)
    def browse(self) -> None:
        path = random.choice(BROWSE_PATHS)
        with self.client.get(path, name="browse", catch_response=True) as response:
            self._note(response, f"GET {path}")
            response.success()

    @task(8)
    def search(self) -> None:
        term = random.choice(SEARCH_TERMS)
        with self.client.get(
            "/rest/products/search", params={"q": term}, name="search", catch_response=True
        ) as response:
            self._note(response, f"search q={term}")
            response.success()

    @task(2)
    def register(self) -> None:
        if self.registered:
            return
        payload = {
            "email": self.email,
            "password": self.password,
            "passwordRepeat": self.password,
            "securityQuestion": {"id": 1},
            "securityAnswer": "Fluffy",
        }
        with self.client.post(
            "/api/Users", json=payload, name="register", catch_response=True
        ) as response:
            self._note(response, "register a new account")
            self.registered = response.status_code in (200, 201)
            response.success()

    @task(4)
    def login_correct(self) -> None:
        if not self.registered:
            return
        with self.client.post(
            "/rest/user/login",
            json={"email": self.email, "password": self.password},
            name="login_ok",
            catch_response=True,
        ) as response:
            self._note(response, "login with the right password")
            if response.status_code == 200:
                try:
                    self.token = response.json()["authentication"]["token"]
                except Exception:
                    self.token = None
            response.success()

    @task(3)
    def login_wrong_password(self) -> None:
        """A real visitor mistypes -- a couple of times, not forever.

        A detector that called an occasional typo an attack would be useless, so these requests
        are in the baseline and in the false-positive measurement. But a visitor who fails
        indefinitely is not a visitor, and including that in "benign" would force the brute-force
        threshold up until it stopped catching brute force.
        """
        if not self.registered or self.typos_left <= 0:
            return
        self.typos_left -= 1
        with self.client.post(
            "/rest/user/login",
            json={"email": self.email, "password": self.password + "-typo"},
            name="login_fail",
            catch_response=True,
        ) as response:
            self._note(response, "login with a mistyped password (expected 401)")
            response.success()  # a 401 here is correct behaviour, not a failure

    @task(3)
    def fill_basket(self) -> None:
        if not self.token:
            return
        headers = {"Authorization": f"Bearer {self.token}"}
        product_id = random.randint(1, 10)
        with self.client.post(
            "/api/BasketItems",
            json={"ProductId": product_id, "BasketId": "1", "quantity": random.randint(1, 3)},
            headers=headers,
            name="basket_add",
            catch_response=True,
        ) as response:
            self._note(response, f"add product {product_id} to the basket")
            response.success()

    @task(2)
    def read_product(self) -> None:
        product_id = random.randint(1, 10)
        with self.client.get(
            f"/api/Products/{product_id}", name="product", catch_response=True
        ) as response:
            self._note(response, f"open product {product_id}")
            response.success()
