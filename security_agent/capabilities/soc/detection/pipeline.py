"""The Sigma processing pipeline: SigmaHQ's W3C field names to our schema (BUILD-SPEC §11, I6).

SigmaHQ's ``category: webserver`` rules are written against the **W3C extended log format**:
``cs-uri-query``, ``cs-method``, ``sc-status`` and so on. Our ``events`` table is ECS-style with
plain column names. Without a mapping, every community web rule compiles to SQL referencing
columns that do not exist, and SQLite answers "no such column" rather than "no match" — which in a
detector is the worst possible failure, because it looks like silence.

**Confirmed, not assumed (I6).** The field names below were read off real SigmaHQ rules:

- ``web_path_traversal_exploitation_attempt.yml`` uses ``cs-uri-query|contains``
- ``web_sql_injection_in_access_logs.yml`` uses ``cs-method`` and ``sc-status``
- ``web_xss_in_access_logs.yml`` uses ``cs-method`` and ``sc-status``

All three declare only ``logsource: category: webserver`` — no product, no service — and all three
also use **fieldless keyword lists**, which is why a full-text column is not optional.

SigmaHQ rules are licensed under the Detection Rule License (DRL) 1.1. See ``rules/README.md``.

**Raw and decoded (§11).** A mapping value may be a *list*, which pySigma renders as an OR across
those columns. ``cs-uri-query`` therefore matches ``url_query`` **or** ``decoded``, so a
double-encoded payload is caught by the same rule that catches the plain one, without every rule
author having to remember it.
"""

from __future__ import annotations

from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

#: The table detection queries run against.
EVENTS_TABLE = "events"

#: The full-text column a fieldless keyword matches (§11). It holds the raw line **and** the
#: decoded text, so a keyword rule sees both without any field mapping.
FULLTEXT_COLUMN = "search_text"

#: W3C (and common alias) field name -> our column(s). A list means "match any of these", which is
#: how one rule covers both the raw and the decoded form of a payload.
#:
#: Every name on the left is a name a community rule might use; every name on the right must exist
#: in ``events``, which ``test_pipeline.py`` asserts against the live schema so a renamed column
#: cannot silently break detection.
WEB_FIELD_MAPPING: dict[str, str | list[str]] = {
    # --- the URI ---------------------------------------------------------------------------
    "cs-uri-query": ["url_query", "decoded"],
    "cs-uri-stem": ["url_path", "decoded"],
    "cs-uri": ["url_path", "url_query", "decoded"],
    "c-uri": ["url_path", "url_query", "decoded"],
    "c-uri-query": ["url_query", "decoded"],
    "c-uri-stem": ["url_path", "decoded"],
    "c-uri-extension": ["url_path"],
    "uri": ["url_path", "url_query", "decoded"],
    "uri_query": ["url_query", "decoded"],
    "uri_path": ["url_path", "decoded"],
    # --- the request -----------------------------------------------------------------------
    "cs-method": "method",
    "c-method": "method",
    # --- the response ----------------------------------------------------------------------
    "sc-status": "status_code",
    "cs-status": "status_code",
    # --- the client ------------------------------------------------------------------------
    "c-ip": "source_ip",
    "src_ip": "source_ip",
    "clientip": "source_ip",
    "cs-user-agent": ["user_agent", "decoded"],
    "c-useragent": ["user_agent", "decoded"],
    "useragent": ["user_agent", "decoded"],
    "cs-referer": ["decoded"],
    # --- the host --------------------------------------------------------------------------
    "cs-host": "destination_domain",
    "r-dns": "destination_domain",
    "dst_host": "destination_domain",
    # --- the body (our own, not W3C: W3C has no body) --------------------------------------
    "cs-body": ["request_body", "decoded"],
    "request_body": ["request_body", "decoded"],
}

#: Names that appear in community rules but that we deliberately do NOT map, with the reason. A
#: rule using one of these must fail loudly rather than compile into a query that cannot match.
#:
#: This is the honest half of the mapping: §11 asks for a pipeline, not for the pretence that our
#: schema covers the whole W3C format.
#: A near-miss mapping is WORSE than none. Mapping `sc-bytes` to `status_code` because both are
#: numbers would turn `sc-bytes: 0` into `status_code = 0`: a rule that matches the wrong thing and
#: reports it as a detection. Unmapped means the rule fails to load and is counted as broken.
UNMAPPED_FIELDS: dict[str, str] = {
    "sc-bytes": "we do not store the response size, so no rule can reason about it",
    "cs-bytes": "we do not store the request size, only the body text itself",
    "cs-version": "we do not store the HTTP version as its own column",
    "s-ip": "the server IP is constant in staging and carries no signal, so it is not stored",
    "s-port": "the server port is constant in staging and carries no signal, so it is not stored",
    "cs-cookie": "cookies are masked at ingest (B9), so a cookie rule would match the placeholder",
    "cs-username": "Juice Shop has no structured auth log (§10); the username is in the body",
    "time-taken": "we do not store the response time; a timing rule would need it added first",
}


def soc_webserver_pipeline() -> ProcessingPipeline:
    """The pipeline every detection query is compiled through.

    ``strict=False`` on purpose: a rule naming a field we have no mapping for keeps that field
    name, so the compiled SQL references a column that does not exist and the rule **fails to
    load** with "no such column". That is the behaviour we want -- `rules.py` catches it per rule,
    counts it, and reports the rule as broken. A `strict=True` here would raise during
    transformation instead, which is also loud but gives a worse message.
    """
    return ProcessingPipeline(
        name="adstek-soc-webserver",
        priority=20,
        items=[
            ProcessingItem(
                identifier="adstek_w3c_to_soc_schema",
                transformation=FieldMappingTransformation(WEB_FIELD_MAPPING),
            ),
        ],
    )


def mapped_columns() -> set[str]:
    """Every `events` column the mapping can target. Checked against the real schema in tests."""
    columns: set[str] = set()
    for target in WEB_FIELD_MAPPING.values():
        if isinstance(target, str):
            columns.add(target)
        else:
            columns.update(target)
    return columns
