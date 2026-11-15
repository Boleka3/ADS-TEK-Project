"""Persistent, two-tier ChromaDB memory for local pentest findings.

Observed findings are stored automatically with verification_status=scanner_detected.
Verified findings are stored separately and only after an operator confirms
manual reproduction. Both collections use cosine distance and local persistence.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
import chromadb

PROJECT_DIR = Path(__file__).resolve().parent
MEMORY_DIR = Path(os.getenv("PENTEST_AGENT_MEMORY_DIR", PROJECT_DIR / "agent_memory")).expanduser()
MEMORY_DIR.mkdir(parents=True, exist_ok=True)

# Chroma 1.x uses collection configuration (rather than legacy hnsw:space metadata).
_COLLECTION_CONFIGURATION = {"hnsw": {"space": "cosine"}}
client = chromadb.PersistentClient(path=str(MEMORY_DIR))
observed_collection = client.get_or_create_collection(
    name="observed_findings_v2",
    metadata={"description": "Scanner-detected, not yet human-verified local security findings"},
    configuration=_COLLECTION_CONFIGURATION,
)
verified_collection = client.get_or_create_collection(
    name="verified_findings_v2",
    metadata={"description": "Findings manually reproduced and approved by the operator"},
    configuration=_COLLECTION_CONFIGURATION,
)

DEFAULT_MAX_COSINE_DISTANCE = float(os.getenv("PENTEST_MEMORY_MAX_DISTANCE", "0.45"))


def make_finding_id(
    target: str,
    tool: str,
    description: str,
    url: str | None = None,
    parameter: str | None = None,
) -> str:
    """Stable ID: rerunning the same tool against the same finding upserts it."""
    normalized_url = url or ""
    if url:
        try:
            parsed = urlsplit(url)
            # Ignore query values so changing a harmless test value does not create
            # a new memory identity for the same endpoint/parameter finding.
            normalized_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        except ValueError:
            normalized_url = url
    raw = "|".join((target or "", tool or "", description or "", normalized_url, parameter or ""))
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:32]


def _safe_metadata(metadata: dict[str, Any] | None) -> dict[str, str | int | float | bool]:
    safe: dict[str, str | int | float | bool] = {}
    for key, value in (metadata or {}).items():
        if value is None:
            continue
        if isinstance(value, (str, int, float, bool)):
            safe[str(key)] = value
        else:
            safe[str(key)] = str(value)
    return safe


def remember_observation(
    finding_id: str,
    description: str,
    severity: str = "Unclassified",
    metadata: dict[str, Any] | None = None,
) -> None:
    """Persist scanner output without treating it as a confirmed vulnerability."""
    merged = {
        "memory_type": "observed",
        "confirmed": False,
        "verification_status": "scanner_detected",
        "severity": str(severity or "Unclassified"),
        **_safe_metadata(metadata),
    }
    # These two fields are invariants; callers cannot accidentally promote an observation.
    merged["memory_type"] = "observed"
    merged["confirmed"] = False
    merged["verification_status"] = "scanner_detected"
    observed_collection.upsert(
        ids=[finding_id],
        documents=[description or "Unspecified security observation"],
        metadatas=[merged],
    )


def remember_verified_finding(
    finding_id: str,
    description: str,
    severity: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Persist a finding only after explicit operator confirmation."""
    merged = {
        "memory_type": "verified",
        "confirmed": True,
        "verification_status": "human_reproduced",
        "severity": str(severity or "Unclassified"),
        **_safe_metadata(metadata),
    }
    merged["memory_type"] = "verified"
    merged["confirmed"] = True
    merged["verification_status"] = "human_reproduced"
    verified_collection.upsert(
        ids=[finding_id],
        documents=[description or "Unspecified verified finding"],
        metadatas=[merged],
    )
    # The same finding started life in the OBSERVED tier (every scanner finding is
    # auto-stored there). Once it is human-verified it must not appear twice, so
    # remove the observed copy — memory then holds exactly one record for it, the
    # verified one. Same id in both tiers, so this is an exact, safe delete; if no
    # observed copy exists (e.g. a finding verified without a prior scan record),
    # the delete is a harmless no-op.
    try:
        observed_collection.delete(ids=[finding_id])
    except Exception:
        pass


def remember_finding(
    finding_id: str,
    description: str,
    confirmed: bool,
    severity: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Backward-compatible API; routes records to the correct memory tier."""
    if confirmed:
        remember_verified_finding(finding_id, description, severity, metadata)
    else:
        remember_observation(finding_id, description, severity, metadata)


def _query_collection(collection: Any, description: str, n_results: int) -> list[dict[str, Any]]:
    count = collection.count()
    if count <= 0:
        return []
    result = collection.query(
        query_texts=[description],
        n_results=min(max(1, n_results), count),
        include=["documents", "metadatas", "distances"],
    )
    documents = (result.get("documents") or [[]])[0]
    metadatas = (result.get("metadatas") or [[]])[0]
    ids = (result.get("ids") or [[]])[0]
    distances = (result.get("distances") or [[]])[0]
    matches: list[dict[str, Any]] = []
    for index, document in enumerate(documents):
        metadata = metadatas[index] if index < len(metadatas) and metadatas[index] else {}
        distance = distances[index] if index < len(distances) else None
        matches.append({
            "id": ids[index] if index < len(ids) else None,
            "description": document or "",
            "metadata": metadata,
            "distance": float(distance) if distance is not None else None,
            "memory_type": metadata.get("memory_type", "unknown"),
        })
    return matches


def recall_similar(
    description: str,
    n_results: int = 5,
    max_distance: float | None = None,
    exclude_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Search observed and verified memory; lower cosine distance is more similar.

    Chroma cosine distance is 1 - cosine similarity. Matches above the configured
    maximum distance are omitted rather than presented as relevant history.
    """
    if not description or not description.strip():
        return {"ids": [[]], "documents": [[]], "metadatas": [[]], "distances": [[]]}
    threshold = DEFAULT_MAX_COSINE_DISTANCE if max_distance is None else float(max_distance)
    excluded = exclude_ids or set()
    matches: list[dict[str, Any]] = []
    # Retrieve independently from both tiers so verified items are not crowded out
    # by a larger collection of scanner observations.
    per_collection = max(1, n_results)
    for collection in (verified_collection, observed_collection):
        try:
            matches.extend(_query_collection(collection, description, per_collection))
        except Exception as exc:
            # A problem in one collection should not suppress the other collection.
            print(f"Memory query warning ({collection.name}): {exc}")
    matches = [
        item for item in matches
        if item.get("id") not in excluded
        and (item.get("distance") is None or item["distance"] <= threshold)
    ]
    # If an item exists in both tiers, keep only its verified copy.
    deduplicated: dict[str, dict[str, Any]] = {}
    for item in matches:
        item_id = str(item.get("id") or f"anonymous-{len(deduplicated)}")
        previous = deduplicated.get(item_id)
        if previous is None or (
            item.get("memory_type") == "verified" and previous.get("memory_type") != "verified"
        ) or (
            item.get("memory_type") == previous.get("memory_type")
            and (item.get("distance") or 999.0) < (previous.get("distance") or 999.0)
        ):
            deduplicated[item_id] = item
    matches = list(deduplicated.values())
    # Prefer verified memory when distances are close, then rank by distance.
    matches.sort(key=lambda item: (
        item.get("distance") if item.get("distance") is not None else 999.0,
        0 if item.get("memory_type") == "verified" else 1,
    ))
    matches = matches[:max(1, n_results)]
    return {
        "ids": [[item["id"] for item in matches]],
        "documents": [[item["description"] for item in matches]],
        "metadatas": [[item["metadata"] for item in matches]],
        "distances": [[item["distance"] for item in matches]],
        "memory_types": [[item["memory_type"] for item in matches]],
    }


def memory_counts() -> dict[str, int]:
    """Return collection counts for startup/report diagnostics."""
    return {
        "observed": observed_collection.count(),
        "verified": verified_collection.count(),
    }


def migrate_legacy_findings() -> int:
    """Copy the previous single 'findings' collection into the new tiers.

    The legacy collection is retained untouched. This migration is safe to rerun
    because the new collections are upserted by the original IDs.
    """
    try:
        legacy = client.get_collection(name="findings")
    except Exception:
        return 0
    migrated = 0
    offset = 0
    batch_size = 250
    while True:
        batch = legacy.get(
            limit=batch_size,
            offset=offset,
            include=["documents", "metadatas"],
        )
        ids = batch.get("ids") or []
        documents = batch.get("documents") or []
        metadatas = batch.get("metadatas") or []
        if not ids:
            break
        for index, finding_id in enumerate(ids):
            description = documents[index] if index < len(documents) else None
            if not description:
                continue
            metadata = metadatas[index] if index < len(metadatas) and metadatas[index] else {}
            is_confirmed = metadata.get("confirmed") is True or str(metadata.get("confirmed", "")).lower() == "true"
            legacy_metadata = {**metadata, "migrated_from_legacy": True}
            if is_confirmed:
                remember_verified_finding(finding_id, description, str(metadata.get("severity") or "Unclassified"), legacy_metadata)
            else:
                remember_observation(finding_id, description, str(metadata.get("severity") or "Unclassified"), legacy_metadata)
            migrated += 1
        offset += len(ids)
        if len(ids) < batch_size:
            break
    return migrated


# Migrate the old single collection when present; never delete or modify it.
try:
    LEGACY_MIGRATED_COUNT = migrate_legacy_findings()
except Exception as migration_error:  # keep agent startup possible if an old DB needs manual repair
    LEGACY_MIGRATED_COUNT = 0
    print(f"Legacy ChromaDB migration warning: {migration_error}")
