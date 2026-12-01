"""The normalized SOC event (BUILD-SPEC §9, §10).

ECS-style **dotted** field names are the wire format, so the same shape survives a move to a
client's SIEM later. Rules:

- ``@timestamp`` is ISO-8601 **UTC text** (pySigma's SQLite backend calls ``julianday()`` on it),
  and ``event.original_time`` keeps the line's own timestamp verbatim.
- A timestamp with no zone is **rejected**: guessing one would shift every event silently.
- ``raw.line`` is the **masked** line; ``raw.sha256`` is of the **original** (see ``masking.py``).
- Unknown fields are rejected, so a typo in an adapter fails loudly instead of adding a field that
  nothing reads.
- A field the log does not carry stays ``None``. Nothing is invented: "unknown - not logged" is a
  real answer in this system.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")

#: Datasets the agent writes itself. These are **not traffic**: the per-run canary (§10) proves the
#: pipeline is alive, so counting it as a request would inflate every metric and make a silent
#: source look busy. Reads exclude them unless asked not to.
SYNTHETIC_DATASETS: frozenset[str] = frozenset({"soc.canary"})


def _iso_utc(value: str) -> str:
    """Normalize an ISO-8601 string to UTC text ending in ``Z``. A naive value is an error.

    The precision is **always** six fractional digits, even for a whole second. That is not
    cosmetic: these timestamps are compared and ordered **as text** (``ORDER BY timestamp``,
    ``timestamp >= ? AND timestamp < ?``), and mixing the two forms breaks that, because ``.``
    sorts before ``Z``. So ``…:31.123000Z`` would sort *before* ``…:31Z`` although it is later.
    nginx logs whole seconds and Coraza logs fractions, so this is the normal case, not an edge
    one.
    """
    text = value.strip()
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValueError(f"not an ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(
            f"timestamp {value!r} has no timezone offset; the adapter must convert to UTC "
            "(guessing a zone would shift every event)"
        )
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


NonEmptyStr = Annotated[str, Field(min_length=1)]


class Event(BaseModel):
    """One normalized log event. Frozen: an ingested event is never edited in place."""

    model_config = ConfigDict(
        populate_by_name=True,
        extra="forbid",
        frozen=True,
        validate_assignment=True,
    )

    # -- identity and time --------------------------------------------------------------------
    #: Assigned by the store on insert (``ev-<rowid>``), so it is absent at parse time.
    event_id: str | None = Field(default=None, alias="event.id")
    timestamp: NonEmptyStr = Field(alias="@timestamp")
    original_time: NonEmptyStr = Field(alias="event.original_time")
    dataset: NonEmptyStr = Field(alias="event.dataset")

    # -- request ------------------------------------------------------------------------------
    #: Shared by the nginx access line and the Coraza audit entry: the join key (§10, I14).
    request_id: str | None = Field(default=None, alias="http.request.id")
    source_ip: str | None = Field(default=None, alias="source.ip")
    destination_domain: str | None = Field(default=None, alias="destination.domain")
    method: str | None = Field(default=None, alias="http.request.method")
    url_path: str | None = Field(default=None, alias="url.path")
    url_query: str | None = Field(default=None, alias="url.query")
    status_code: int | None = Field(default=None, alias="http.response.status_code", ge=100, le=599)
    user_agent: str | None = Field(default=None, alias="user_agent.original")
    #: Masked, from Coraza audit part C.
    request_body: str | None = Field(default=None, alias="http.request.body")

    # -- detection inputs ---------------------------------------------------------------------
    #: URL/JSON-decoded text, so rules match what the server received (§10 prepare, §11).
    decoded: str | None = Field(default=None, alias="event.decoded")
    #: CRS rule ids from Coraza audit part K: a second L1 alert source (§11).
    crs_matched_rules: list[str] = Field(default_factory=list, alias="crs.matched_rules")

    # -- provenance ---------------------------------------------------------------------------
    #: The MASKED line. The original is never stored.
    raw_line: str = Field(alias="raw.line")
    #: sha256 of the ORIGINAL line, before masking.
    raw_sha256: str = Field(alias="raw.sha256")
    raw_masked: bool = Field(alias="raw.masked")
    ingest_source: NonEmptyStr = Field(alias="ingest.source")
    ingest_offset: int = Field(alias="ingest.offset", ge=0)
    #: When we ingested it. Retention purges by THIS, not by ``@timestamp`` (§9, I13).
    ingest_time: NonEmptyStr = Field(alias="ingest.time")

    # -- validators ---------------------------------------------------------------------------

    @field_validator("timestamp", "ingest_time")
    @classmethod
    def _normalize_time(cls, value: str) -> str:
        return _iso_utc(value)

    @field_validator("raw_sha256")
    @classmethod
    def _check_sha256(cls, value: str) -> str:
        lowered = value.strip().lower()
        if not _SHA256_RE.match(lowered):
            raise ValueError("raw.sha256 must be 64 hexadecimal characters")
        return lowered

    @field_validator("source_ip")
    @classmethod
    def _check_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"not a valid IP address: {value!r}") from exc
        return value

    @field_validator("crs_matched_rules", mode="before")
    @classmethod
    def _coerce_rule_ids(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, (list, tuple)):
            return [str(v) for v in value]
        return value
