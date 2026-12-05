"""Shared pytest fixtures for the Security Agent.

The one thing here that must hold for every UNIT test: recall stays offline, lexical and
in-process. Unit tests must not load the ONNX model or reach the Chroma server — and, more
sharply, a unit test that reached a running Chroma on :8001 would rebuild and so could delete the
real ``soc_recall`` index. This guard forces the offline path for anything marked ``unit`` and
leaves component/staging/integration tests (which exercise the real embedder on purpose) alone.
"""

from __future__ import annotations

import pytest


class _LexicalInProcess:
    def get(self, key, default=None):
        return {
            "memory.recall.embedding": "hashing",
            "memory.recall.backend": "in-process",
        }.get(key, default)


@pytest.fixture(autouse=True)
def _offline_recall_for_unit(request):
    """Pin recall to the hashing, in-process backend for unit tests only."""
    if request.node.get_closest_marker("unit") is None:
        yield
        return
    from security_agent.capabilities.soc import recalling

    previous = recalling._CONFIG
    recalling.set_recall_config(_LexicalInProcess())
    try:
        yield
    finally:
        recalling.set_recall_config(previous)
