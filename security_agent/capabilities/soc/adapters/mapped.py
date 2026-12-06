"""The shared "producer's key -> our field" machinery (BUILD-SPEC §10, I4).

Four adapters need the same thing: a client's log calls the client IP ``cli`` / ``src`` /
``ClientIP`` / column 3, and we need it in ``source.ip``. Written once here, because four copies of
a field-mapping table is how two of them quietly drift apart.

:class:`MappedAdapter` adds to :class:`Adapter`:

- a **validated** ``field_map`` -- a target that is not a real event field raises at startup rather
  than silently dropping the value (the `handoff.allowed_targets` defect: config read by nothing);
- ``strict``, so a real deployment uses ONLY its configured map and a renamed key becomes a counted
  rejection instead of a column that is always empty;
- the shared **finishing** step: require a timestamp, split a path that still carries its query,
  coerce the status to an int, and build ``event.decoded`` for §11's rules.

A subclass only has to turn one line into a flat ``{producer_key: value}`` dict. What the keys mean
is config's business, not the subclass's.
"""

from __future__ import annotations

from typing import Any, Mapping

from security_agent.capabilities.soc.adapters import (
    Adapter,
    LineFormatError,
    clean,
    decode_text,
)

#: The event fields a ``field_map`` may target. Anything else is a config error.
MAPPABLE: frozenset[str] = frozenset(
    {
        "@timestamp",
        "event.original_time",
        "http.request.id",
        "source.ip",
        "destination.domain",
        "http.request.method",
        "url.path",
        "url.query",
        "http.response.status_code",
        "user_agent.original",
        "http.request.body",
    }
)

#: The one field with no sensible default: an event with no time cannot be correlated, put on a
#: timeline, or aged out by retention, so a missing one is a rejection rather than a guess (§10).
REQUIRED: tuple[str, ...] = ("@timestamp",)

#: At least one of these must be mapped, or the event says nothing about a request and detection
#: has nothing to work with. A timestamp on its own is a misconfiguration, not a log line.
REQUIRED_ANY: tuple[str, ...] = ("source.ip", "url.path", "http.request.method")


class MappedAdapter(Adapter):
    """An adapter whose field names come from config."""

    #: Key names common enough to try when config does not say. A convenience for a first look at
    #: an unknown log, NOT a claim to understand any vendor's format.
    defaults: Mapping[str, str] = {}

    def __init__(
        self,
        *,
        masker: Any = None,
        field_map: Mapping[str, str] | None = None,
        dataset: str | None = None,
        strict: bool = False,
    ) -> None:
        super().__init__(masker=masker)
        supplied = dict(field_map or {})
        unknown = sorted(set(supplied.values()) - MAPPABLE)
        if unknown:
            raise ValueError(
                f"field_map targets unknown event field(s) {unknown}; "
                f"allowed targets: {sorted(MAPPABLE)}"
            )
        if strict and not supplied:
            raise ValueError("strict=True needs a field_map; otherwise nothing would be mapped")
        self.strict = strict
        self.field_map: dict[str, str] = supplied if strict else {**self.defaults, **supplied}
        if dataset:
            self.dataset = dataset

    # -- what a subclass implements -------------------------------------------------------------

    def read_line(self, line: str) -> Mapping[str, Any]:
        """One line -> a flat ``{producer_key: value}`` mapping, or raise :class:`LineFormatError`."""
        raise NotImplementedError

    def lookup(self, data: Mapping[str, Any], key: str) -> Any:
        """How a key is resolved against the parsed line. Overridden by the JSON adapter to walk
        dots into nested objects; flat formats need nothing cleverer than a lookup."""
        return data.get(key)

    # -- the shared pipeline --------------------------------------------------------------------

    def parse_fields(self, line: str) -> Mapping[str, Any]:
        data = self.read_line(line)
        fields: dict[str, Any] = {}
        for source_key, target in self.field_map.items():
            value = clean(self.lookup(data, source_key))
            # First mapping to produce a value wins, so an explicit field_map entry is never
            # overwritten by a default that happens to match some other key.
            if value is not None and fields.get(target) is None:
                fields[target] = value
        return self.finish(fields, data)

    def finish(self, fields: dict[str, Any], data: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """``data`` is the raw parsed line, for a subclass that needs a value the field map does
        not carry (CEF's signature name). Passed as an argument rather than kept on the instance:
        state left on an adapter between lines is a bug waiting for the second log source."""
        for required in REQUIRED:
            if fields.get(required) is None:
                named = ", ".join(sorted(k for k, v in self.field_map.items() if v == required))
                raise LineFormatError(
                    f"no value for {required}: none of the mapped keys ({named or 'none mapped'}) "
                    "are present. Set ingest.sources[].options.field_map for this log's format."
                )

        # A producer that logs the full target in one field (nginx's `request_uri`, Cloudflare's
        # URI, an ALB request line) would otherwise leave url.query empty, and every URL-query rule
        # would match nothing.
        path = fields.get("url.path")
        if isinstance(path, str) and "?" in path and fields.get("url.query") is None:
            head, _, query = path.partition("?")
            fields["url.path"] = clean(head)
            fields["url.query"] = clean(query)

        status = fields.get("http.response.status_code")
        if status is not None:
            try:
                fields["http.response.status_code"] = int(str(status).strip())
            except (TypeError, ValueError):
                raise LineFormatError(f"status {status!r} is not a number") from None

        # A line that maps a timestamp and NOTHING about the request is a config error wearing a
        # success: it stores an event with no IP, no path and no method, so the pipeline looks
        # healthy while detection has nothing to match on. Measured -- a nested JSON log read with
        # no `field_map` did exactly this. Rejected and counted instead (§10).
        if not any(fields.get(f) for f in REQUIRED_ANY):
            raise LineFormatError(
                "mapped a timestamp but nothing about the request (no "
                f"{', '.join(REQUIRED_ANY)}): set ingest.sources[].options.field_map for this "
                "log's format, or detection would have nothing to match on"
            )

        timestamp = str(fields["@timestamp"])
        fields["@timestamp"] = timestamp
        # §10: keep the producer's own rendering of the time, defaulting to the timestamp when the
        # log carries only one time field.
        fields.setdefault("event.original_time", timestamp)
        fields["event.decoded"] = decoded_text(
            fields.get("url.path"), fields.get("url.query"), fields.get("http.request.body")
        )
        return fields


def decoded_text(*values: Any) -> str | None:
    """URL-decoded text for §11's rules, kept beside the raw values rather than replacing them.

    The body is included wherever a producer logs it: §25's scenario 1 is an attack that lives only
    in a POST body, which no URL rule can see.
    """
    parts = [decode_text(v) for v in values if isinstance(v, str) and v]
    joined = "\n".join(p for p in parts if p)
    return joined or None
