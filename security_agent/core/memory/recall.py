"""RecallIndex: the second memory interface (BUILD-SPEC §14, §7).

§14 asks for two interfaces so backends can be swapped: **FactStore** (exact key, in ``facts.py``)
and **RecallIndex** (a Chroma server on 127.0.0.1:8001), and it is strict that *"all capabilities
use the same embedding function"*.

The embedding function is decided (2026-12-03). The pentest code's ``memory.py`` passes no
``embedding_function`` to Chroma, so it uses Chroma's built-in default: ONNX ``all-MiniLM-L6-v2``,
384 dimensions, cosine. :class:`OnnxMiniLmEmbedder` is that exact function, made explicit, so SOC
recall is **semantic** and matches the pentest. The model (~83 MB) is already cached on this Mac
from the pentest's own runs; with it present the embedder makes **no network call** (proven: a
non-loopback ``socket.connect`` guard saw zero attempts), and the Chroma *server* run with
``ANONYMIZED_TELEMETRY=False`` holds only its ``127.0.0.1:8001`` listener (proven with ``lsof``).

:class:`HashingEmbedder` stays as the offline fallback: deterministic, zero-download, **lexical**.
:func:`make_embedder` picks ONNX when the model is cached and falls back to hashing otherwise,
rather than ever fetching from the triage loop. Every document stores its ``embedding_version``, so
a mixed index is detectable and :attr:`RecallIndex.semantic` tells callers which kind they have.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, Sequence

# Chroma's anonymized telemetry is the one thing here that could leave the Mac. Off before any
# chromadb import does its work. CLAUDE.md: nothing leaves the Mac but counts-only ntfy.
os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")

#: §7: Chroma's own port.
DEFAULT_CHROMA_HOST = "127.0.0.1"
DEFAULT_CHROMA_PORT = 8001

#: Chroma stores every collection vector at one dimension; cosine is what the pentest code sets
#: (``memory.py``: ``{"hnsw": {"space": "cosine"}}``) and what ``RecallIndex.search`` assumes when
#: it reads ``score = 1 - distance``. A collection created with another space would score wrongly.
CHROMA_SPACE = "cosine"

#: Where Chroma's default ONNX MiniLM caches its model. If every file is here, the embedder is
#: offline; if any is missing, instantiating the embedder would download, which the loop must not.
ONNX_CACHE_DIR = Path.home() / ".cache" / "chroma" / "onnx_models" / "all-MiniLM-L6-v2" / "onnx"
ONNX_MODEL_FILE = ONNX_CACHE_DIR / "model.onnx"

#: The exact files chromadb's own ``_download_model_if_not_exists`` checks before deciding the
#: model is present. Matching that list means ``onnx_model_cached()`` agrees with what would
#: actually trigger a download, rather than passing on a half-extracted cache.
_ONNX_CACHE_FILES = (
    "config.json", "model.onnx", "special_tokens_map.json",
    "tokenizer_config.json", "tokenizer.json", "vocab.txt",
)


def onnx_model_cached() -> bool:
    """True when the whole MiniLM model is on disk, so the embedder needs no network."""
    return all((ONNX_CACHE_DIR / name).is_file() for name in _ONNX_CACHE_FILES)

#: Dimensions of the hashing embedder. Large enough that ordinary vocabularies rarely collide,
#: small enough to stay cheap.
HASH_DIMENSIONS = 512

_WORD = re.compile(r"[A-Za-z0-9_.:/%-]{2,}")


class EmbeddingFunction(Protocol):
    """§14: all capabilities use the SAME embedding function, so it is an explicit interface."""

    #: Stored with every document. Two documents embedded by different versions are not
    #: comparable, and a mixed index must be detectable rather than quietly wrong.
    version: str
    #: Whether this embedder captures meaning or only shared words.
    semantic: bool

    def embed(self, texts: Sequence[str]) -> list[list[float]]: ...


class HashingEmbedder:
    """Deterministic, offline, lexical. The honest default.

    Hashes each token into a fixed number of buckets and L2-normalises, so cosine similarity
    becomes a measure of shared vocabulary. No model, no download, no network, same answer every
    time -- which also makes recall reproducible in tests, something a real embedder is not.
    """

    version = "hashing-v1"
    semantic = False

    def __init__(self, dimensions: int = HASH_DIMENSIONS) -> None:
        self.dimensions = dimensions

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._one(text) for text in texts]

    def _one(self, text: str) -> list[float]:
        vector = [0.0] * self.dimensions
        for token in _WORD.findall(str(text).lower()):
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
            index = int.from_bytes(digest[:4], "big") % self.dimensions
            sign = 1.0 if digest[4] % 2 == 0 else -1.0
            vector[index] += sign
        norm = math.sqrt(sum(v * v for v in vector))
        if norm == 0.0:
            return vector
        return [v / norm for v in vector]


class OnnxMiniLmEmbedder:
    """Chroma's default embedder, made explicit: ONNX ``all-MiniLM-L6-v2``, 384-dim, cosine.

    §14 wants one embedding function across capabilities, and the pentest code uses Chroma's
    default. This is that default, wrapped so the vectors are plain ``float`` lists (Chroma returns
    ``numpy.float32``) and so the model is never fetched implicitly: construct it only when
    :func:`onnx_model_cached` is true.
    """

    version = "onnx-all-MiniLM-L6-v2"
    semantic = True

    def __init__(self) -> None:
        if not onnx_model_cached():
            raise FileNotFoundError(
                f"ONNX MiniLM model not cached at {ONNX_MODEL_FILE}. Refusing to download from a "
                "triage path; use make_embedder(), which falls back to hashing."
            )
        from chromadb.utils import embedding_functions

        self._fn = embedding_functions.ONNXMiniLM_L6_V2()

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        return [[float(x) for x in vector] for vector in self._fn(list(texts))]


def make_embedder(kind: str = "onnx") -> "EmbeddingFunction":
    """The configured embedder, falling back to hashing rather than ever downloading a model.

    ``onnx`` is the decision (semantic, matches the pentest) but only when the model is already
    cached; otherwise this returns :class:`HashingEmbedder` so recall is lexical-but-working rather
    than a startup that reaches out to the network. ``hashing`` forces the offline embedder.
    """
    if str(kind).lower() == "hashing":
        return HashingEmbedder()
    if onnx_model_cached():
        return OnnxMiniLmEmbedder()
    return HashingEmbedder()


@dataclass(frozen=True)
class Recalled:
    doc_id: str
    text: str
    score: float
    metadata: dict[str, Any]


class RecallIndex:
    """Similarity search over remembered text.

    Two backends behind one interface (§14): an in-process store that needs nothing running, and
    a Chroma server on 8001 when one is up. ``using_chroma`` says which, because "no related
    cases" from an index that was never populated means something entirely different from "no
    related cases" from a full one -- and a caller that cannot tell will report the first as the
    second.
    """

    def __init__(
        self,
        *,
        embedder: EmbeddingFunction | None = None,
        collection: str = "soc_recall",
        chroma_client: Any | None = None,
    ) -> None:
        self.embedder = embedder or HashingEmbedder()
        self.collection_name = collection
        self._chroma = chroma_client
        self._collection = None
        self._local: dict[str, tuple[str, list[float], dict[str, Any]]] = {}

        if self._chroma is not None:
            self._collection = self._open_collection()

    def _open_collection(self) -> Any:
        """Open the Chroma collection, recreating it if its vectors are a different embedding.

        A 512-dim hashing vector and a 384-dim MiniLM vector cannot share one collection, and a
        collection built with the wrong distance space would make ``1 - distance`` meaningless. The
        index is "Rebuildable" (§14), so on any mismatch we drop and recreate rather than append
        into something incomparable.
        """
        config = {"hnsw": {"space": CHROMA_SPACE}}
        collection = self._chroma.get_or_create_collection(
            name=self.collection_name, configuration=config, embedding_function=None
        )
        try:
            versions = {
                str((m or {}).get("embedding_version", "unknown"))
                for m in (collection.get(include=["metadatas"]).get("metadatas") or [])
            }
        except Exception:  # noqa: BLE001
            versions = set()
        if versions and versions != {self.embedding_version}:
            self._chroma.delete_collection(name=self.collection_name)
            collection = self._chroma.get_or_create_collection(
                name=self.collection_name, configuration=config, embedding_function=None
            )
        return collection

    def reset(self) -> None:
        """Empty the index. The in-process backend uses this each rebuild; Chroma does NOT (see
        :meth:`reconcile`), because dropping a shared collection would wipe it under any other
        process that is mid-triage."""
        if self._collection is not None:
            self._chroma.delete_collection(name=self.collection_name)
            self._collection = self._open_collection()
        else:
            self._local.clear()

    def reconcile(self, live: "dict[str, tuple[str, dict[str, Any]]]") -> None:
        """Make the index hold exactly ``live`` (id -> (text, metadata)): add/update the live
        facts, drop the ids no longer live.

        This is how the derived-from-truth rebuild stays safe on a SHARED Chroma server. Two
        processes triaging at once both converge the collection to the same live set, where a
        drop-and-recreate would have one wipe the other's index mid-triage. For the in-process
        backend it is a plain rebuild — nothing else shares it.
        """
        if self._collection is None:
            self._local.clear()
            for doc_id, (text, metadata) in live.items():
                self.add(doc_id, text, **metadata)
            return

        try:
            existing = set(self._collection.get(include=[]).get("ids") or [])
        except Exception:  # noqa: BLE001
            existing = set()
        for doc_id, (text, metadata) in live.items():
            self.add(doc_id, text, **metadata)  # upsert: idempotent
        stale = existing - set(live)
        if stale:
            self._collection.delete(ids=list(stale))

    # -- what the caller needs to know about this index ---------------------------------------

    @property
    def using_chroma(self) -> bool:
        return self._collection is not None

    @property
    def semantic(self) -> bool:
        """False with the default embedder. A caller reporting "nothing similar found" should say
        so differently when the retriever only matches shared words."""
        return bool(getattr(self.embedder, "semantic", False))

    @property
    def embedding_version(self) -> str:
        return str(getattr(self.embedder, "version", "unknown"))

    def describe(self) -> str:
        backend = (
            f"Chroma at {DEFAULT_CHROMA_HOST}:{DEFAULT_CHROMA_PORT}"
            if self.using_chroma
            else "in-process (no Chroma server)"
        )
        kind = "semantic" if self.semantic else "LEXICAL ONLY (shares words, not meaning)"
        return f"{backend}, embedding {self.embedding_version}, {kind}, {len(self)} documents"

    def __len__(self) -> int:
        if self._collection is not None:
            try:
                return int(self._collection.count())
            except Exception:  # noqa: BLE001
                return 0
        return len(self._local)

    # -- writing -------------------------------------------------------------------------------

    def add(self, doc_id: str, text: str, **metadata: Any) -> None:
        """Remember one piece of text. The embedding version travels with it."""
        meta = {**metadata, "embedding_version": self.embedding_version}
        vector = self.embedder.embed([text])[0]
        if self._collection is not None:
            self._collection.upsert(
                ids=[doc_id], documents=[text], embeddings=[vector], metadatas=[meta]
            )
            return
        self._local[doc_id] = (text, vector, meta)

    def add_many(self, items: Sequence[tuple[str, str, dict[str, Any]]]) -> int:
        for doc_id, text, metadata in items:
            self.add(doc_id, text, **metadata)
        return len(items)

    # -- reading -------------------------------------------------------------------------------

    def search(self, text: str, *, limit: int = 5, min_score: float = 0.0) -> list[Recalled]:
        """The most similar remembered documents. An empty list is an empty list, not a verdict."""
        if not str(text).strip():
            return []
        query = self.embedder.embed([text])[0]

        if self._collection is not None:
            result = self._collection.query(query_embeddings=[query], n_results=limit)
            out: list[Recalled] = []
            ids = (result.get("ids") or [[]])[0]
            documents = (result.get("documents") or [[]])[0]
            distances = (result.get("distances") or [[]])[0]
            metadatas = (result.get("metadatas") or [[]])[0]
            for index, doc_id in enumerate(ids):
                distance = distances[index] if index < len(distances) else 1.0
                score = 1.0 - float(distance)
                if score >= min_score:
                    out.append(
                        Recalled(
                            doc_id=str(doc_id),
                            text=str(documents[index]) if index < len(documents) else "",
                            score=score,
                            metadata=dict(metadatas[index]) if index < len(metadatas) else {},
                        )
                    )
            return out

        scored = [
            Recalled(
                doc_id=doc_id,
                text=stored_text,
                score=sum(a * b for a, b in zip(query, vector)),
                metadata=metadata,
            )
            for doc_id, (stored_text, vector, metadata) in self._local.items()
        ]
        scored.sort(key=lambda r: r.score, reverse=True)
        return [r for r in scored if r.score >= min_score][:limit]

    def mixed_embedding_versions(self) -> set[str]:
        """Every embedding version present. More than one means the scores are not comparable."""
        if self._collection is not None:
            try:
                result = self._collection.get(include=["metadatas"])
                return {
                    str((m or {}).get("embedding_version", "unknown"))
                    for m in (result.get("metadatas") or [])
                }
            except Exception:  # noqa: BLE001
                return set()
        return {str(meta.get("embedding_version", "unknown")) for _t, _v, meta in self._local.values()}


def connect_chroma(
    *, host: str = DEFAULT_CHROMA_HOST, port: int = DEFAULT_CHROMA_PORT
) -> Any | None:
    """A Chroma HTTP client, or None when no server is running.

    None is returned rather than raised so a caller can fall back to the in-process index and
    **say** it did. §26 has an open question about whether the Chroma server phones home; until
    that is answered, nothing here starts one.
    """
    try:
        import chromadb
    except ImportError:
        return None
    try:
        client = chromadb.HttpClient(host=host, port=port)
        client.heartbeat()
        return client
    except Exception:  # noqa: BLE001 - no server, or a version mismatch
        return None
