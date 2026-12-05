"""The recall embedder decision, at the unit level (BUILD-SPEC §14).

§14: all capabilities use the SAME embedding function. The pentest code uses Chroma's default
(ONNX all-MiniLM-L6-v2), so the SOC does too. These tests pin the two things that must hold
whatever the machine's state: the factory NEVER downloads a model from a triage path, and a
version mismatch in the index is treated as rebuildable rather than appended into.

They are model-free on purpose. Whether the ONNX model is actually on this machine is a level-2
(component) question; here we drive the cache check with a flag so the test is the same on a
machine that has the model and one that does not.
"""

from __future__ import annotations

import pytest

from security_agent.core.memory import recall as R

pytestmark = pytest.mark.unit


def test_make_embedder_hashing_is_lexical_and_offline() -> None:
    embedder = R.make_embedder("hashing")
    assert isinstance(embedder, R.HashingEmbedder)
    assert embedder.semantic is False


def test_make_embedder_onnx_uses_the_model_when_it_is_cached(monkeypatch) -> None:
    """The decision: when the model is present, recall is semantic and matches the pentest."""
    monkeypatch.setattr(R, "onnx_model_cached", lambda: True)
    monkeypatch.setattr(R, "OnnxMiniLmEmbedder", lambda: _FakeOnnx())
    embedder = R.make_embedder("onnx")
    assert embedder.semantic is True
    assert embedder.version == "onnx-all-MiniLM-L6-v2"


def test_make_embedder_falls_back_to_hashing_when_the_model_is_absent(monkeypatch) -> None:
    """The rail that matters: a machine without the cached model gets LEXICAL recall, not a
    download kicked off from the triage loop."""
    monkeypatch.setattr(R, "onnx_model_cached", lambda: False)
    embedder = R.make_embedder("onnx")
    assert isinstance(embedder, R.HashingEmbedder)
    assert embedder.semantic is False


def test_the_onnx_embedder_refuses_to_construct_without_the_cached_model(monkeypatch) -> None:
    """Constructing it must never trigger a fetch. make_embedder guards this; the embedder itself
    also refuses, so a direct caller cannot reach the network either."""
    monkeypatch.setattr(R, "onnx_model_cached", lambda: False)
    with pytest.raises(FileNotFoundError):
        R.OnnxMiniLmEmbedder()


def test_reset_clears_the_in_process_index() -> None:
    index = R.RecallIndex(embedder=R.HashingEmbedder())
    index.add("a", "sql injection on login", tier=1, kind="sqli")
    assert len(index) == 1
    index.reset()
    assert len(index) == 0


def test_a_mixed_embedding_version_is_detectable_in_process() -> None:
    """§14: a mixed index must be detectable rather than quietly wrong. Scores from two embedders
    are not comparable, so the index reports every version present."""
    index = R.RecallIndex(embedder=R.HashingEmbedder())
    index.add("a", "x", tier=1, kind="t")
    assert index.mixed_embedding_versions() == {"hashing-v1"}


class _FakeOnnx:
    version = "onnx-all-MiniLM-L6-v2"
    semantic = True

    def embed(self, texts):
        return [[0.0] * 384 for _ in texts]
