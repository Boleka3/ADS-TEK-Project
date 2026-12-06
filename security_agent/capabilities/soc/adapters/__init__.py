"""Ingest adapters, registered by type (BUILD-SPEC §10, I4).

An adapter turns one log line into one normalized :class:`Event`. They register **by type name**,
so deploying against a client's WAF later is a new adapter plus a config line, not a rewrite.

Every adapter inherits the same guarantees from :class:`Adapter`, so no subclass can forget them:

- **hash before mask** (B9): the sha256 is of the original line; only the masked line is stored;
- **prepare** (§10): URL- and JSON-decode into ``event.decoded``, so §11's rules match what the
  server actually received, while the raw text is kept beside it;
- **reject, never guess** (§10): a line that does not fit the format comes back as a
  :class:`ParseResult` with an ``error``, for the caller to count.

A subclass implements only :meth:`Adapter.parse_fields`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping
from urllib.parse import unquote_plus

from pydantic import ValidationError

from security_agent.capabilities.soc.events import Event
from security_agent.capabilities.soc.masking import Masker

#: How many times to unwrap percent-encoding when decoding (double encoding is common).
MAX_DECODE_PASSES = 3

#: Every event field that holds text from the request, and therefore might hold a secret. All of
#: them are masked in :meth:`Adapter.parse`, not in the subclasses: masking only ``raw.line``
#: leaves the parsed copies (``url.query``, ``event.decoded``) in the clear, and ``search_text``
#: then copies them into the database. Masking happens **after** decoding, because
#: ``p%61ssword=secret`` only looks like a password field once decoded.
MASKED_FIELDS: tuple[str, ...] = (
    "url.path",
    "url.query",
    "event.decoded",
    "http.request.body",
    "user_agent.original",
)


class LineFormatError(ValueError):
    """The line does not match this adapter's format."""


@dataclass(frozen=True)
class ParseResult:
    """Exactly one of ``event`` / ``error`` is set."""

    event: Event | None = None
    error: str | None = None


def decode_text(text: str | None) -> str | None:
    """Percent- and plus-decode repeatedly, so a double-encoded payload becomes readable."""
    if not text:
        return None
    current = text
    for _ in range(MAX_DECODE_PASSES):
        try:
            nxt = unquote_plus(current)
        except Exception:  # pragma: no cover - unquote_plus is forgiving
            break
        if nxt == current:
            break
        current = nxt
    return current


def _absent(value: Any) -> bool:
    """nginx writes ``-`` for a field it has no value for."""
    return value is None or (isinstance(value, str) and value.strip() in {"", "-"})


def clean(value: Any) -> Any:
    return None if _absent(value) else value


class Adapter:
    """Base class. Subclasses set ``type`` and ``dataset`` and implement :meth:`parse_fields`."""

    #: The name used in ``config/default.yaml`` under ``ingest.sources[].type``.
    type: str = ""
    #: The value stored in ``event.dataset``.
    dataset: str = ""

    def __init__(self, *, masker: Masker | None = None) -> None:
        self._masker = masker or Masker()

    def parse_fields(self, line: str) -> Mapping[str, Any]:
        """Return the event's aliased fields for one line, or raise :class:`LineFormatError`.

        Must not set ``raw.*``, ``ingest.*`` or ``event.dataset``: :meth:`parse` owns those.
        """
        raise NotImplementedError

    def parse(self, line: str, *, source: str, offset: int, ingest_time: str) -> ParseResult:
        """Parse one line into an event. Never raises for bad input: it reports it."""
        stripped = line.rstrip("\n").rstrip("\r")
        try:
            fields = dict(self.parse_fields(stripped))
        except LineFormatError as exc:
            return ParseResult(error=str(exc))
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            return ParseResult(error=f"{type(exc).__name__}: {exc}")

        # Hash the ORIGINAL line first, then mask (B9). Never reorder.
        masked = self._masker.mask_line(stripped)
        masked_any = masked.masked_any

        # Mask every parsed text field too. The subclasses extract these from the UNMASKED line,
        # so without this a password in a query string reaches url.query, event.decoded and
        # search_text, and the P0 gate ("a planted password never appears unmasked in soc.db")
        # would fail even though raw.line looked clean.
        for alias in MASKED_FIELDS:
            value = fields.get(alias)
            if isinstance(value, str) and value:
                field_result = self._masker.mask_line(value)
                if field_result.masked_any:
                    fields[alias] = field_result.masked
                    masked_any = True

        fields.setdefault("event.dataset", self.dataset)
        fields.update(
            {
                "raw.line": masked.masked,
                "raw.sha256": masked.sha256,
                "raw.masked": masked_any,
                "ingest.source": source,
                "ingest.offset": offset,
                "ingest.time": ingest_time,
            }
        )

        try:
            return ParseResult(event=Event.model_validate(fields))
        except ValidationError as exc:
            return ParseResult(error=f"schema rejected the line: {_short(exc)}")

    # -- helpers for subclasses ---------------------------------------------------------------

    def mask(self, text: str | None) -> str | None:
        """Mask a field that is stored separately from the raw line (e.g. a request body)."""
        return None if text is None else self._masker.mask_line(text).masked


def _short(exc: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(p) for p in error['loc'])}: {error['msg']}" for error in exc.errors()[:3]
    )


# --- registry ---------------------------------------------------------------------------------

_REGISTRY: dict[str, type[Adapter]] = {}


def register(adapter_cls: type[Adapter]) -> type[Adapter]:
    """Register an adapter class under its ``type``. Usable as a decorator."""
    if not adapter_cls.type:
        raise ValueError(f"{adapter_cls.__name__} must set a non-empty `type`")
    _REGISTRY[adapter_cls.type] = adapter_cls
    return adapter_cls


def unregister(type_name: str) -> None:
    _REGISTRY.pop(type_name, None)


def registered_types() -> list[str]:
    return sorted(_REGISTRY)


def get(type_name: str, **options: Any) -> Adapter:
    """Build the adapter registered for ``type_name``."""
    try:
        adapter_cls = _REGISTRY[type_name]
    except KeyError:
        raise KeyError(
            f"no ingest adapter registered for type {type_name!r}; "
            f"registered types: {registered_types()}"
        ) from None
    return adapter_cls(**options)


def iter_sources(sources: Iterable[Mapping[str, Any]]) -> list[tuple[Adapter, Mapping[str, Any]]]:
    """Build an adapter per configured source (``ingest.sources`` in §20)."""
    return [(get(source["type"]), source) for source in sources]


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


# Importing the concrete adapters registers them.
from security_agent.capabilities.soc.adapters import (  # noqa: E402,F401
    coraza_audit,
    json_lines,
    nginx_access,
)

__all__ = [
    "Adapter",
    "LineFormatError",
    "MAX_DECODE_PASSES",
    "ParseResult",
    "clean",
    "decode_text",
    "get",
    "iter_sources",
    "register",
    "registered_types",
    "unregister",
]
