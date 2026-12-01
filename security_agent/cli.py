"""Command line for the ADS-TEK Security Agent: ``security-agent`` / ``python -m security_agent``.

Only commands that do real work are registered. Capabilities add their own as they are built.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Sequence

from security_agent import __version__
from security_agent.core import store
from security_agent.core.config import Config, ConfigError, load_config
from security_agent.core.ledger import Ledger


def _load(args: argparse.Namespace) -> Config:
    """Load the config. A ``--config-dir`` implies its parent is the project root, so relative
    paths in that config resolve next to it rather than next to the installed package."""
    if args.config_dir:
        directory = Path(args.config_dir)
        return load_config(directory, root=directory.parent)
    return load_config()


def _cmd_config(args: argparse.Namespace) -> int:
    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(config.as_dict(), indent=2, sort_keys=False))
    return 0


def _cmd_verify_ledger(args: argparse.Namespace) -> int:
    """Recompute the ledger hash chain and compare the head file (BUILD-SPEC §9)."""
    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}: nothing to verify", file=sys.stderr)
        return 1

    conn = store.connect(
        db_path,
        journal_mode=config.get("store.journal_mode", default="wal"),
        busy_timeout_ms=config.get("store.busy_timeout_ms", default=5000),
    )
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ledger'"
        ).fetchone()
        if not exists:
            print(f"no ledger table in {db_path}: nothing to verify", file=sys.stderr)
            return 1

        report = Ledger(conn, head_path=config.path("ledger.head_hash_file")).verify()
        print(report)
        return 0 if report.ok else 1
    except sqlite3.Error as exc:
        print(f"database error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()


def _open_soc(config: Config, *, create: bool = True):
    """Build the SOC's store, ledger, ingestor and retention from the config (§20)."""
    from security_agent.capabilities.soc.event_store import EventStore
    from security_agent.capabilities.soc.ingest import Ingestor
    from security_agent.capabilities.soc.retention import Retention

    db_path = config.path("store.path")
    if not create and not db_path.is_file():
        raise FileNotFoundError(db_path)

    conn = store.connect(
        db_path,
        journal_mode=config.get("store.journal_mode", default="wal"),
        busy_timeout_ms=config.get("store.busy_timeout_ms", default=5000),
    )
    events = EventStore(conn)
    ledger = Ledger(conn, head_path=config.path("ledger.head_hash_file"))

    root = config.root
    sources = []
    for source in config.get("ingest.sources"):
        path = Path(source["path"])
        sources.append(
            {
                "type": source["type"],
                "path": str(path if path.is_absolute() else root / path),
                "name": source.get("name") or source["type"],
            }
        )

    ingestor = Ingestor(conn, events=events, ledger=ledger, sources=sources)
    retention = Retention(
        conn,
        events=events,
        ledger=ledger,
        days=config.get("retention.events_days", default=30),
        keep_cited=config.get("retention.keep_cited", default=True),
        exempt=tuple(config.get("retention.exempt", default=())),
    )
    return conn, events, ledger, ingestor, retention


def _cmd_ingest(args: argparse.Namespace) -> int:
    """One ingest pass over every configured source (§10)."""
    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    purge_by = config.get("retention.purge_by", default="ingest_time")
    if purge_by != "ingest_time":
        print(
            f"retention.purge_by is {purge_by!r}; only 'ingest_time' is implemented "
            "(BUILD-SPEC §9 requires it)",
            file=sys.stderr,
        )
        return 1

    conn, events, ledger, ingestor, retention = _open_soc(config)
    try:
        events.ensure_schema()
        ledger.ensure_schema()
        ingestor.ensure_schema()
        retention.ensure_schema()

        results = ingestor.run_once()
        for name in sorted(results):
            result = results[name]
            state = "" if result.exists else "  [log file missing: coverage gap]"
            print(
                f"{name}: {result.inserted} new, {result.duplicates} already stored, "
                f"{result.malformed} malformed{state}"
            )
            for offset, reason in result.errors:
                print(f"    rejected at byte {offset}: {reason}")

        silent = ingestor.report_silence(
            threshold_seconds=int(args.silent_after_minutes) * 60
        )
        for item in silent:
            print(
                f"source silent: {item.source}, {item.seconds_silent / 3600:.1f}h "
                "— coverage gap, not an absence of incidents"
            )

        if args.purge:
            purged = retention.purge()
            print(
                f"retention: {purged.deleted} purged before {purged.cutoff}, "
                f"{purged.kept_cited} kept as cited, {purged.kept_exempt} kept as exempt"
            )

        print(
            f"stored: {events.count()} events, {events.count_requests()} distinct requests "
            "(synthetic canaries excluded)"
        )
        return 0
    except sqlite3.Error as exc:
        print(f"database error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-agent",
        description="ADS-TEK Security Agent: one agent with capability modules "
        "(SOC now; pentest and SAST/DAST join later).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        sub_parser = sub.add_parser(name, help=help_text)
        sub_parser.add_argument(
            "--config-dir",
            type=Path,
            default=None,
            help="folder holding default.yaml (default: ./config)",
        )
        return sub_parser

    add(
        "config",
        "print the merged configuration (default.yaml + local.yaml) as JSON; secrets are never "
        "included, only the names of their environment variables",
    ).set_defaults(func=_cmd_config)

    ingest = add(
        "ingest",
        "run one ingest pass over every source in ingest.sources: parse, mask, store, record "
        "the heartbeat and canary, and report silent sources",
    )
    ingest.add_argument(
        "--purge",
        action="store_true",
        help="also apply the retention window afterwards (purge by ingest time, keep cited)",
    )
    ingest.add_argument(
        "--silent-after-minutes",
        type=int,
        default=60,
        help="report a source silent when its last event is older than this (default: 60)",
    )
    ingest.set_defaults(func=_cmd_ingest)

    add(
        "verify-ledger",
        "recompute the ledger hash chain and compare it with data/ledger.head; exits non-zero if "
        "anything was edited, removed or truncated",
    ).set_defaults(func=_cmd_verify_ledger)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
