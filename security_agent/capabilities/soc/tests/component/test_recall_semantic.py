"""§23 level 2: recall with the REAL embedder and a live Chroma server (BUILD-SPEC §14, §7, §26).

The decision (2026-12-03) is Chroma's default ONNX all-MiniLM-L6-v2, matching the pentest code.
These tests prove the three things that made that decision safe, against the real model rather
than a scripted one:

- it is **semantic** — it connects "auth bypass" to "SQL injection on login", which the lexical
  fallback cannot;
- it makes **no outbound connection** when the model is cached (§26's "does Chroma phone home?");
- the Chroma branch of RecallIndex, which never ran until the server existed, actually works —
  cosine scoring and the rebuildable version-mismatch recreate.

They SKIP (not fail) when the model is not cached or the server is down: that is a suite that did
not run, not one that failed.
"""

from __future__ import annotations

import socket

import pytest

from security_agent.core.memory import recall as R

pytestmark = pytest.mark.component


@pytest.fixture()
def embedder():
    if not R.onnx_model_cached():
        pytest.skip(
            f"ONNX MiniLM model not cached at {R.ONNX_MODEL_FILE}. §14's semantic recall needs it; "
            "this is a suite that did not run, not one that failed."
        )
    return R.OnnxMiniLmEmbedder()


@pytest.fixture()
def chroma():
    client = R.connect_chroma()
    if client is None:
        pytest.skip(
            "no Chroma server on 127.0.0.1:8001. §7: start it with "
            "ANONYMIZED_TELEMETRY=False .venv/bin/chroma run --path ./data/chroma "
            "--host 127.0.0.1 --port 8001"
        )
    return client


# --- the embedder itself ------------------------------------------------------------------------


def test_the_embedder_is_minilm_384_and_semantic(embedder) -> None:
    vectors = embedder.embed(["SQL injection on the login endpoint"])
    assert len(vectors) == 1 and len(vectors[0]) == 384
    assert all(isinstance(x, float) for x in vectors[0]), "Chroma returns float32; must be float"
    assert embedder.semantic is True
    assert embedder.version == "onnx-all-MiniLM-L6-v2"


def test_recall_is_semantic_not_lexical(embedder) -> None:
    """The whole point of the decision. The query shares NO words with the SQLi-login fact, so a
    lexical embedder would miss it; a semantic one ranks it above an unrelated XSS fact."""
    index = R.RecallIndex(embedder=embedder)
    index.add("sqli", "POST /rest/user/login SQL-injection authentication bypass in email", tier=2, kind="sqli")
    index.add("xss", "reflected XSS in the search parameter", tier=1, kind="xss")

    hits = index.search("credentials can be skipped at sign-in", limit=2, min_score=0.0)
    assert hits[0].doc_id == "sqli", f"semantic recall ranked {hits[0].doc_id} first"
    assert hits[0].score >= R_MIN_SEMANTIC, f"a real match scored {hits[0].score:.3f}"


def test_the_embedder_makes_no_outbound_connection(embedder) -> None:
    """§26, encoded as a test: with the model cached, embedding reaches no non-loopback host. If
    this ever fails, the model cache was evicted and something tried to re-download — which must
    never happen from a running agent."""
    attempts: list[str] = []
    real_connect = socket.socket.connect

    def guard(self, address):
        host = address[0] if isinstance(address, tuple) else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            attempts.append(host)
            raise OSError(f"blocked outbound connect to {host}")
        return real_connect(self, address)

    socket.socket.connect = guard
    try:
        R.OnnxMiniLmEmbedder().embed(["directory traversal reading /etc/passwd"])
    finally:
        socket.socket.connect = real_connect
    assert attempts == [], f"the embedder tried to reach {attempts}"


# --- the Chroma branch, which never ran until the server existed --------------------------------


def test_recall_index_scores_on_cosine_against_the_live_server(embedder, chroma) -> None:
    chroma_safe_reset(chroma, "soc_recall_test")
    index = R.RecallIndex(embedder=embedder, chroma_client=chroma, collection="soc_recall_test")
    assert index.using_chroma and index.semantic

    index.add("a", "SQL injection authentication bypass on login", tier=2, kind="sqli")
    hits = index.search("skip the credential check at sign-in", limit=1, min_score=0.0)
    assert hits and hits[0].doc_id == "a"
    assert 0.0 <= hits[0].score <= 1.0, "cosine score must be in range; a wrong space breaks this"
    chroma_safe_reset(chroma, "soc_recall_test")


def test_a_different_embedding_version_recreates_the_collection(embedder, chroma) -> None:
    """§14, "Rebuildable": 512-dim hashing vectors and 384-dim MiniLM vectors cannot share a
    collection, so opening one with a different embedder drops and recreates it."""
    chroma_safe_reset(chroma, "soc_recall_test")
    lexical = R.RecallIndex(embedder=R.HashingEmbedder(), chroma_client=chroma,
                            collection="soc_recall_test")
    lexical.add("h", "hashing vector lives here", tier=1, kind="t")
    assert len(lexical) == 1

    semantic = R.RecallIndex(embedder=embedder, chroma_client=chroma, collection="soc_recall_test")
    assert len(semantic) == 0, "the 512-dim vectors must have been dropped, not appended into"
    chroma_safe_reset(chroma, "soc_recall_test")


def test_the_ip_and_destination_do_not_suppress_a_semantic_match(embedder) -> None:
    """A regression guard for the query construction. A case carries a source IP and destination;
    blended into a semantic query those halve the cosine score (measured: 0.50 -> 0.34) and drop a
    real match below the bar. recall_for_case must query semantically on the attack, so a past SQLi
    fact is recalled for a new SQLi case even though their wording and IP context differ."""
    from security_agent.core import store
    from security_agent.core.memory.tiers import TieredMemory
    from security_agent.capabilities.soc import recalling as R2

    conn = store.connect(":memory:", journal_mode="memory")
    memory = TieredMemory(conn)
    memory.ensure_schema()
    memory.observe(
        fact_id="soc-case-0001", capability="soc", kind="soc_attack_pattern",
        fact="POST /rest/user/login SQL-injection authentication bypass in email field",
        at="2026-12-03T12:00:00.000000Z", evidence=["case-1"],
    )
    case = {"case_id": 7, "source_ip": "172.18.0.1", "destination": "staging"}
    index = R.RecallIndex(embedder=embedder)  # in-process semantic: no server pollution
    past, idx = R2.recall_for_case(
        conn, case=case, rule_titles=["SQL injection in request"], index=index
    )
    assert idx.semantic is True
    assert [p.fact_id for p in past] == ["soc-case-0001"], "semantic recall was suppressed"
    assert past[0].score >= R_MIN_SEMANTIC


def test_an_empty_live_collection_returns_no_match_rather_than_an_error(embedder, chroma) -> None:
    """The first-ever triage: the collection exists but holds nothing. Search must return [] — if
    it raised, the pipeline's except would report "could not be read", turning an empty index into
    a phantom failure, the exact confusion §14 warns against."""
    chroma_safe_reset(chroma, "soc_recall_test")
    index = R.RecallIndex(embedder=embedder, chroma_client=chroma, collection="soc_recall_test")
    assert len(index) == 0
    assert index.search("SQL injection on login", limit=5, min_score=0.0) == []
    chroma_safe_reset(chroma, "soc_recall_test")


def test_reconcile_converges_the_live_collection_without_wiping_it(embedder, chroma) -> None:
    """§14 + the concurrency fix: reconcile upserts live facts and drops only the stale ids, so two
    processes triaging at once converge the shared collection instead of one wiping the other."""
    chroma_safe_reset(chroma, "soc_recall_test")
    index = R.RecallIndex(embedder=embedder, chroma_client=chroma, collection="soc_recall_test")

    index.reconcile({
        "M1": ("SQL injection on login", {"tier": 2, "kind": "sqli"}),
        "M2": ("reflected XSS in search", {"tier": 1, "kind": "xss"}),
    })
    assert len(index) == 2

    # One fact revoked/expired (gone from live), one new: the gone id is dropped, the new added,
    # and the surviving id is NOT touched out from under a concurrent reader.
    index.reconcile({
        "M1": ("SQL injection on login", {"tier": 2, "kind": "sqli"}),
        "M3": ("path traversal to /etc/passwd", {"tier": 1, "kind": "lfi"}),
    })
    ids = set(index._collection.get(include=[])["ids"])
    assert ids == {"M1", "M3"}, f"reconcile left {ids}, not the live set"
    chroma_safe_reset(chroma, "soc_recall_test")


R_MIN_SEMANTIC = 0.40


def chroma_safe_reset(client, name: str) -> None:
    try:
        client.delete_collection(name)
    except Exception:  # noqa: BLE001 - absent is fine
        pass
