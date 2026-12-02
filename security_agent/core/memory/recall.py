"""RecallIndex: the second memory interface (BUILD-SPEC §14, §7).

§14 asks for two interfaces so backends can be swapped: **FactStore** (exact key, in
``facts.py``) and **RecallIndex** (a Chroma server on 127.0.0.1:8001). This is the second one,
plus the thing §14 says matters most about it -- *"All capabilities use the same embedding
function"* -- made explicit instead of implicit.

The embedding problem, stated rather than hidden
------------------------------------------------
Semantic recall needs an embedding function, and on this machine neither obvious source is
available without a decision only Boleka can make:

- **Ollama has embeddings disabled.** ``POST /api/embed`` returns
  ``501 "This server does not support embeddings. Start it with --embeddings"``. Enabling it means
  changing how the Homebrew service starts, and a dedicated embedding model (``nomic-embed-text``
  is ~274 MB) would have to be pulled.
- **Chroma's default embedder downloads a model.** ``chromadb``'s default is an ONNX MiniLM fetched
  from the internet on first use. CLAUDE.md says local-first and §26 already has "whether the
  Chroma server phones home" open.

So the default here is :class:`HashingEmbedder`: deterministic, offline, zero download. It gives
**lexical** recall -- it finds text that shares words -- and it is honest about that. It is NOT
semantic: it will not connect "login bypass" to "authentication bypass" the way a real embedder
would, and :attr:`RecallIndex.semantic` says so to anything that asks.

That is the right default for a system whose job is evidence: a weak retriever that says it is
weak is safe, while a retriever that silently fails to find a related case looks exactly like
"there is no related case". Swapping in a real embedder is one constructor argument, and the
version string is stored with every document so a mixed index can never be read as a consistent
one.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from typing import Any, Protocol, Sequence

#: §7: Chroma's own port.
DEFAULT_CHROMA_HOST = "127.0.0.1"
DEFAULT_CHROMA_PORT = 8001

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
            self._collection = self._chroma.get_or_create_collection(name=collection)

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
