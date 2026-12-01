# Benign traffic generator (BUILD-SPEC §8, blocker B7).
# Locust runs ONLY here, never in the Security Agent's .venv (§7).
# Pinned to a TAG, not a digest: the digest is unknown until it is pulled. Replace this with
# `locustio/locust@sha256:…` after the first pull, so a rebuild cannot silently change the
# generator that produces the benign baseline. The tag itself is also unverified.
FROM locustio/locust:2.32.4

WORKDIR /mnt/locust
COPY locustfile.py /mnt/locust/locustfile.py

# Headless: no web UI, no published port. It talks to the WAF on the internal `edge` network only.
ENTRYPOINT ["sh", "-c", "exec locust \
  --locustfile /mnt/locust/locustfile.py \
  --host \"$TARGET\" \
  --headless \
  --users \"${LOCUST_USERS:-4}\" \
  --spawn-rate \"${LOCUST_SPAWN_RATE:-1}\" \
  --run-time \"${LOCUST_RUN_TIME:-10m}\" \
  --only-summary"]
