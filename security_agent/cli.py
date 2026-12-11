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
from security_agent.core.ledger import Ledger, ResultKind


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


def _cmd_detect(args: argparse.Namespace) -> int:
    """One detection pass (§11, §24 P1)."""
    from datetime import datetime, timezone

    from security_agent.capabilities.soc.detection.engine import DetectionEngine

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    # `detection.rules_dir` is a configured key (§20) and this used to ignore it, building
    # `<root>/rules/sigma` instead -- while `loop` below read the config. Two commands could load
    # different rule sets from one config and nothing would say so. Same defect as
    # `handoff.allowed_targets`, which was also configured and also unread.
    rules_dir = args.rules_dir or config.path("detection.rules_dir")
    if not rules_dir.is_dir():
        print(f"no rules directory at {rules_dir}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}; run `security-agent ingest` first", file=sys.stderr)
        return 1

    conn = store.connect(
        db_path,
        journal_mode=config.get("store.journal_mode", default="wal"),
        busy_timeout_ms=config.get("store.busy_timeout_ms", default=5000),
    )
    ledger = Ledger(conn, head_path=config.path("ledger.head_hash_file"))

    def clock() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"

    try:
        ledger.ensure_schema()
        engine = DetectionEngine(conn, ledger, rules_dir=rules_dir, clock=clock)
        engine.ensure_schema()
        # Drain the whole backlog in bounded batches. A single unbounded pass binds one SQL host
        # parameter per event id and SQLite caps a statement at 32766, so detect over a store
        # larger than one batch (an operator running it by hand, or `--full` on a busy store) used
        # to crash with "too many SQL variables". `run_until_caught_up` batches it the same way the
        # 60-second loop does.
        detect_batch = int(config.get("detection.batch_size", default=5000))
        result = engine.run_until_caught_up(limit=detect_batch, full=args.full)

        print(f"rules: {result.rules_loaded} loaded, {len(result.broken)} broken")
        for broken in result.broken:
            print(f"    BROKEN {broken.source_path.name}: {broken.reason}", file=sys.stderr)

        if result.events_seen == 0:
            print(
                "events: 0 new — nothing to examine. A coverage statement, not an all-clear."
            )
        else:
            print(f"events: {result.events_seen} examined")

        if result.alerts:
            severities = ", ".join(
                f"{n} {sev}" for sev, n in sorted(result.by_severity.items())
            )
            print(f"alerts: {len(result.alerts)} ({severities}); {result.new_alerts} new")
        elif result.events_seen:
            print("alerts: 0 — empty, not benign: these rules cover what they cover")

        if result.correlations:
            kinds = ", ".join(sorted({c.kind for c in result.correlations}))
            print(f"L2: {len(result.correlations)} correlation(s) — {kinds}")
        else:
            print("L2: 0 correlations")

        if result.baseline_deviations:
            print(f"L3: {len(result.baseline_deviations)} endpoint(s) above their benign baseline")
            for dev in result.baseline_deviations[:5]:
                print(f"    {dev.title}")
        if result.baseline_gaps:
            print(
                f"L3: {len(result.baseline_gaps)} endpoint(s) have no usable baseline — "
                "a coverage gap, not a clean result"
            )

        if result.suppressed:
            print(
                f"suppressed: {len(result.suppressed)} by the allow-list "
                "(stored with the entry that caused each one, never dropped)"
            )

        # §12: alerts become cases in the same pass. A detection nobody can act on is not a
        # detection, and the case is the unit a human reviews.
        from security_agent.capabilities.soc.cases.builder import CaseBuilder

        builder = CaseBuilder(conn)
        builder.ensure_schema()
        with store.transaction(conn):
            cases = builder.build(now=clock())
        if cases.opened or cases.joined or cases.overflowed:
            line = (
                f"cases: {len(cases.opened)} opened, {len(set(cases.joined))} joined, "
                f"{cases.alerts_placed} alerts placed"
            )
            if cases.linked:
                line += f", {len(cases.linked)} linked"
            if cases.overflowed:
                line += f", {cases.overflowed} over the flood cap (counted, not dropped)"
            print(line)

        unreviewed = engine.allow.unreviewed()
        if unreviewed:
            print(
                f"allow-list: {len(unreviewed)} entr{'y' if len(unreviewed) == 1 else 'ies'} "
                "awaiting review (I10)"
            )

        return 1 if result.broken else 0
    except sqlite3.Error as exc:
        print(f"database error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()


def _gateway(config, conn, clock, *, via_service: bool = False):
    """A gateway for a caller.

    `via_service=True` routes through §15's one process on :8002 instead of calling Ollama
    directly, with NO fallback: a caller that silently fell back is how one queue becomes four
    again. The SOC loop uses it; one-off commands call Ollama directly, which is honest for a
    single foreground call and says so in `--help`.
    """
    from security_agent.core.model.gateway import ModelGateway, OllamaBackend

    if via_service:
        from security_agent.core.model.remote import RemoteGatewayBackend

        backend = RemoteGatewayBackend(
            config.get("gateway.url", default="http://127.0.0.1:8002"),
            model=config.get("model.name", default="qwen3:8b"),
            ollama_fallback=False,
        )
    else:
        backend = OllamaBackend(
            host=config.get("model.host", default="http://127.0.0.1:11434"),
            model=config.get("model.name", default="qwen3:8b"),
        )
    ledger = Ledger(conn, head_path=config.path("ledger.head_hash_file"))
    return ModelGateway(backend, ledger=ledger, clock=clock), ledger, backend


def _cmd_triage(args: argparse.Namespace) -> int:
    """Run Investigator -> Challenger -> Judge over cases awaiting review (§13)."""
    from security_agent.capabilities.soc.cases.builder import CaseBuilder
    from security_agent.capabilities.soc.triage.pipeline import triage_case

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}; run `security-agent ingest` first", file=sys.stderr)
        return 1

    conn = store.connect(db_path, journal_mode=config.get("store.journal_mode", default="wal"))
    gateway, ledger, backend = _gateway(config, conn, _utc_now)
    try:
        if not backend.available():
            print(
                "the model gateway cannot reach Ollama. Alerts and cases are already stored; "
                "only the AI review is behind (§15).",
                file=sys.stderr,
            )
            return 1
        ledger.ensure_schema()
        builder = CaseBuilder(conn)
        builder.ensure_schema()

        cases = [c for c in builder.open_cases() if c["status"] in ("new", "triaging")]
        if args.case:
            cases = [c for c in builder.open_cases() if c["case_id"] == args.case]
        cases = cases[: args.limit]
        if not cases:
            print("no cases awaiting triage. That is a statement about this queue.")
            return 0

        for case in cases:
            outcome = triage_case(
                conn=conn, gateway=gateway, case_id=case["case_id"], ledger=ledger,
                clock=_utc_now,
            )
            empties = sum(1 for c in outcome.tool_calls if c.result_kind == "empty")
            print(
                f"case {case['case_id']} [{case['severity']}]: "
                f"{outcome.verdict or 'no verdict'} "
                f"({len(outcome.tool_calls)} searches, {empties} empty, "
                f"{len(outcome.cited_event_ids)} cited)"
            )
            if outcome.reason:
                print(f"    {outcome.reason[:150]}")
            for rejection in outcome.rejections:
                print(f"    REJECTED: {rejection[:140]}", file=sys.stderr)
        return 0
    except sqlite3.Error as exc:
        print(f"database error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()


def _cmd_ask(args: argparse.Namespace) -> int:
    """§18's Ask panel, from the command line."""
    from security_agent.capabilities.soc.ask_tools import build_soc_panel

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}", file=sys.stderr)
        return 1

    conn = store.connect(db_path, journal_mode=config.get("store.journal_mode", default="wal"))
    gateway, ledger, backend = _gateway(config, conn, _utc_now)
    try:
        if not backend.available():
            print("the model is unreachable, so no question can be answered", file=sys.stderr)
            return 1
        ledger.ensure_schema()
        panel = build_soc_panel(conn, gateway, ledger=ledger, clock=_utc_now)
        answer = panel.ask(" ".join(args.question))
        if not answer.ok:
            print(f"refused: {answer.rejected}", file=sys.stderr)
            return 1
        print(answer.text)
        if answer.resolved_ids:
            print(f"\ncited: {', '.join(answer.resolved_ids[:12])}")
        for proposal in answer.proposals:
            print(f"\nproposal (not executed): {proposal.action} — {proposal.why}")
        return 0
    finally:
        conn.close()


def _cmd_report(args: argparse.Namespace) -> int:
    """Write the three report tiers plus a postmortem for one case (§24 P3)."""
    from security_agent.capabilities.soc.reporting.incident import BUILDERS, postmortem, write_all

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}", file=sys.stderr)
        return 1

    conn = store.connect(db_path, journal_mode=config.get("store.journal_mode", default="wal"))
    try:
        if args.tier:
            builder = BUILDERS.get(args.tier) if args.tier != "postmortem" else postmortem
            if builder is None:
                print(f"unknown tier {args.tier!r}", file=sys.stderr)
                return 1
            print(builder(conn, args.case).render())
            return 0

        out_dir = args.out or (config.root / "reports")
        for path in write_all(conn, args.case, out_dir):
            print(path)
        return 0
    except ValueError as exc:
        print(f"{exc}", file=sys.stderr)
        return 1
    except sqlite3.Error as exc:
        print(f"database error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()


def _cmd_period_report(args: argparse.Namespace) -> int:
    """Report everything in a time window, in one or all three tiers.

    Answers "what happened in the last 24 hours?", which `report` cannot: that one takes a case id.
    Read-only -- it opens the store, reads, and writes nothing to it.
    """
    from security_agent.capabilities.soc.reporting.period import BUILDERS, build

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}", file=sys.stderr)
        return 1

    tiers = list(BUILDERS) if args.all_tiers else [args.tier]
    conn = store.connect(db_path, journal_mode=config.get("store.journal_mode", default="wal"))
    try:
        for tier in tiers:
            report = build(conn, tier=tier, window=args.window)
            text = report.render()
            if args.out:
                out_dir = Path(args.out)
                out_dir.mkdir(parents=True, exist_ok=True)
                stamp = report.generated_at.replace(":", "").replace("-", "")
                path = out_dir / f"period-{args.window}-{tier}-{stamp}.md"
                path.write_text(text, encoding="utf-8")
                print(path)
            else:
                print(text)
                if tier != tiers[-1]:
                    print()
        return 0
    except (KeyError, ValueError) as exc:
        print(f"{exc}", file=sys.stderr)
        return 1
    except sqlite3.Error as exc:
        print(f"database error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()


def _cmd_hunt(args: argparse.Namespace) -> int:
    """Run the hunt library, or one named hunt (§24 P3)."""
    from security_agent.capabilities.soc.playbooks.library import HUNTS, run_all_hunts, run_hunt

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}", file=sys.stderr)
        return 1

    conn = store.connect(db_path, journal_mode=config.get("store.journal_mode", default="wal"))
    rules_dir = config.path("detection.rules_dir")  # was hardcoded; see `detect` above
    try:
        if args.name:
            hunt = next((h for h in HUNTS if h.name == args.name), None)
            if hunt is None:
                print(
                    f"no hunt named {args.name!r}; the hunts are "
                    + ", ".join(h.name for h in HUNTS),
                    file=sys.stderr,
                )
                return 1
            results = [run_hunt(hunt, conn, rules_dir=rules_dir)]
        else:
            results = run_all_hunts(conn, rules_dir=rules_dir)

        unavailable = 0
        for result in results:
            print(f"\n== {result.hunt.name} ==")
            print(f"   {result.hunt.question}")
            if result.unavailable:
                unavailable += 1
                print(f"   COULD NOT RUN: {result.unavailable}")
                print("   This is not a result.")
                continue
            if not result.rows:
                print(f"   no rows. {result.hunt.empty_means}")
                continue
            print(f"   {len(result.rows)} row(s):")
            for row in result.rows[: args.limit]:
                print(f"     {row}")
        if unavailable:
            print(
                f"\n{unavailable} hunt(s) could not run. A hunt that could not run has NOT "
                "found nothing."
            )
        return 0
    finally:
        conn.close()


def _cmd_dashboard(args: argparse.Namespace) -> int:
    """§16's dashboard on 127.0.0.1:8010."""
    from security_agent.ui.app import BIND_PORT, login_configured, run

    if not login_configured():
        print(
            "SECURITY_AGENT_UI_PASSWORD is not set, so there is no account and the dashboard "
            "would be unusable. Set it to the SHA-256 of your password:\n"
            "  export SECURITY_AGENT_UI_PASSWORD=$(printf %s 'your-password' | shasum -a 256 | cut -d' ' -f1)",
            file=sys.stderr,
        )
        return 1
    print(f"dashboard on http://127.0.0.1:{args.port or BIND_PORT} (loopback only)")
    run(port=args.port or BIND_PORT)
    return 0


def _utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _cmd_metrics(args: argparse.Namespace) -> int:
    """§22's three reported metrics. Reported, NEVER gated: this command cannot fail on a number.

    §24 P2 lists "Measure cases/hour" as a build item and nothing implemented it, so the three
    figures §22 asks to be reported had no code behind them at all.
    """
    from security_agent.capabilities.soc import metrics as soc_metrics

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}", file=sys.stderr)
        return 1

    conn = store.connect(db_path, journal_mode=config.get("store.journal_mode", default="wal"))
    try:
        result = soc_metrics.collect(conn)
    finally:
        conn.close()

    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(result.render())
    # Always 0. A reported metric that set an exit code would be a gate by the back door.
    return 0


def _cmd_brief(args: argparse.Namespace) -> int:
    """§17's 09:00 Africa/Cairo brief: counts only.

    Prints by default and sends ONLY with --send, because a command that notifies someone as a
    side effect of being run is a command that gets run by accident. `NTFY_TOPIC` unset means
    nothing leaves the Mac either way (§17: "unset = notifications off").
    """
    from security_agent.capabilities.soc.notifying import daily_brief
    from security_agent.core import notify

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}", file=sys.stderr)
        return 1

    now = _utc_now()
    conn = store.connect(db_path, journal_mode=config.get("store.journal_mode", default="wal"))
    try:
        brief = daily_brief(conn, now=now, late=args.late, gap_hours=args.gap_hours)
        text = brief.render()
        print(text)
        if not args.send:
            print()
            print("Not sent. Pass --send to notify; §17's brief is due at 09:00 Africa/Cairo"
                  f" (due this hour: {notify.brief_due()}).")
            return 0

        if not notify.enabled():
            print()
            print("NTFY_TOPIC is unset, so notifications are off (§17) and nothing was sent.")
            return 0

        ledger = Ledger(conn, head_path=config.path("ledger.head_hash_file"))
        sent = notify.send(text, title="ADS-TEK SOC daily brief")
        ledger.append(
            actor="core/notify",
            action="ntfy_brief",
            input="daily brief",
            result="sent" if sent else "not sent: ntfy was unreachable",
            result_kind=ResultKind.OK if sent else ResultKind.EMPTY,
            at=now,
            details={"message": text, "late": bool(args.late)},
        )
        print()
        print("sent" if sent else "ntfy was unreachable; the brief is in the ledger")
    finally:
        conn.close()
    return 0


def _cmd_baselines(args: argparse.Namespace) -> int:
    """§11 L3: learn a per-endpoint baseline from labelled-benign traffic only (§24 P1).

    `baselines.learn` had NO CALLER. The detection engine reads baselines -- it reports a
    `baseline_gap` when an endpoint has none usable -- and nothing ever learned one, so in normal
    operation L3 compared against whatever happened to be in the table.

    Learning is a maintenance pass, not part of detection: it is a window query over labelled
    traffic, and folding it into `detect` would relearn the past on every run over new events.
    """
    from security_agent.capabilities.soc.detection import baselines as baselines_mod

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    if not db_path.is_file():
        print(f"no database at {db_path}", file=sys.stderr)
        return 1

    conn = store.connect(db_path, journal_mode=config.get("store.journal_mode", default="wal"))
    try:
        benign = baselines_mod.benign_source_ips(conn)
        if not benign:
            # §11: it REFUSES to learn when it cannot identify the benign source, because a
            # baseline learned from attack traffic teaches that scanning is normal.
            print("no labelled-benign source address, so nothing was learned.", file=sys.stderr)
            print("§11 refuses to learn from unlabelled traffic: a baseline learned from attack "
                  "traffic teaches the detector that scanning is normal.", file=sys.stderr)
            return 1

        if args.learn:
            learned = baselines_mod.learn(conn, now=_utc_now(), window_days=args.window_days)
            usable = [b for b in learned if b.usable]
            print(f"benign sources: {', '.join(benign)}")
            print(f"learned {len(learned)} endpoint baseline(s) over {args.window_days} day(s); "
                  f"{len(usable)} usable, {len(learned) - len(usable)} insufficient")
        else:
            print(f"benign sources: {', '.join(benign)}")
            print("Nothing learned. Pass --learn to write baselines.")

        rows = conn.execute(
            "SELECT method, url_path, requests, distinct_ips, status, learned_at "
            "FROM baselines ORDER BY status, url_path"
        ).fetchall()
        if not rows:
            print("no baselines stored.")
            return 0
        print()
        print(f"{'status':13} {'method':7} {'requests':>8}  endpoint")
        for row in rows:
            print(f"  {row['status']:11} {row['method']:7} {row['requests']:>8}  "
                  f"{row['url_path']}")
        insufficient = sum(1 for r in rows if r["status"] != "learned")
        if insufficient:
            print()
            print(f"{insufficient} endpoint(s) have too little benign traffic to compare "
                  "against. §11 stores them as 'insufficient' and L3 skips them, rather than "
                  "comparing against a number it does not trust.")
    finally:
        conn.close()
    return 0


def _cmd_gateway(args: argparse.Namespace) -> int:
    """§15: serve the model gateway as ONE process on 127.0.0.1:8002, owning the priority queue.

    The gateway's per-call rules were always implemented; what was missing was the process. Every
    caller built its own `ModelGateway`, so the priority queue was per-process and ordered
    nothing between callers -- which is the one thing §15 asks of it.
    """
    from security_agent.core.model.gateway import ModelGateway, OllamaBackend
    from security_agent.core.model.service import GatewayService, run as serve_gateway

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    backend = OllamaBackend(model=config.get("model.name", default="qwen3:8b"))
    if not backend.available():
        print("Ollama is not answering, so the gateway would queue calls it cannot serve.",
              file=sys.stderr)
        print("Start Ollama first: the gateway is a queue in front of it, not a replacement.",
              file=sys.stderr)
        return 1

    db_path = config.path("store.path")
    journal = config.get("store.journal_mode", default="wal")
    head = config.path("ledger.head_hash_file")
    if not db_path.is_file():
        print(f"no database at {db_path}: serving, but model calls will not be recorded.",
              file=sys.stderr)

    def build_gateway():
        """Built by the WORKER thread. SQLite connections are thread-bound, so a gateway (and the
        ledger connection inside it) made here on the main thread would raise on the first call
        that records anything."""
        ledger = None
        if db_path.is_file():
            conn = store.connect(db_path, journal_mode=journal)
            ledger = Ledger(conn, head_path=head)
        return ModelGateway(OllamaBackend(model=config.get("model.name", default="qwen3:8b")),
                            ledger=ledger, clock=_utc_now)

    service = GatewayService(gateway_factory=build_gateway)
    serve_gateway(host=args.host, port=args.port, service=service)
    return 0


def _cmd_loop(args: argparse.Namespace) -> int:
    """§3: the SOC running continuously. §7's order puts it after the model gateway.

    There was no loop. Every step was a manual CLI call, and `security-agent metrics` measured the
    cost: cases waiting EIGHTEEN HOURS while triage itself takes 55 seconds, §17's 09:00 brief
    unable to fire because nothing fired it, and §16's 24-hour reminder never reaching anyone.
    """
    from security_agent.capabilities.soc.cases.builder import CaseBuilder
    from security_agent.capabilities.soc.loop import SocLoop
    from security_agent.capabilities.soc.triage.pipeline import triage_case

    try:
        config = _load(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    # `_open_soc` builds the store, ledger, ingestor and retention from the config, exactly as
    # `ingest` does -- the loop must run the same stages the one-off commands run, not its own
    # reimplementation of them.
    try:
        conn, events, ledger, ingestor, retention = _open_soc(config, create=True)
    except FileNotFoundError as exc:
        print(f"no database at {exc}; run `security-agent ingest` once first", file=sys.stderr)
        return 1

    gateway, _ledger, backend = _gateway(config, conn, _utc_now, via_service=not args.direct_model)
    # Ensure the SAME schema the `ingest` command does, in the same order. The loop used to ensure
    # only the ledger and the case tables, so on a FRESH store its first pass failed every stage
    # with "no such table: events" and never self-healed -- nothing else creates the events/
    # ingest_runs/retention tables. Found bringing the stack up on an empty store, 2026-12-10.
    events.ensure_schema()
    ledger.ensure_schema()
    ingestor.ensure_schema()
    retention.ensure_schema()
    builder = CaseBuilder(conn)
    builder.ensure_schema()

    if not args.direct_model and not backend.available():
        # Said once, up front, rather than once per pass. The loop still RUNS -- ingest and detect
        # need no model and must keep storing evidence (§15: "alerts are stored instantly, AI
        # review falls behind").
        print(f"the model gateway at {config.get('gateway.url', default='')} is not answering, "
              "so triage will fail each pass until it is up. Ingest and detection do not need a "
              "model and will keep running.", file=sys.stderr)
        print("Start it in another terminal: security-agent gateway", file=sys.stderr)

    def ingest_once() -> str:
        results = ingestor.run_once()
        inserted = sum(r.inserted for r in results.values())
        malformed = sum(r.malformed for r in results.values())
        missing = [name for name, r in results.items() if not r.exists]
        out = f"{inserted} new event(s)"
        if malformed:
            # §10: "reject and count malformed lines instead of guessing."
            out += f", {malformed} malformed (counted, not guessed)"
        if missing:
            # §10: silence is a coverage gap, never "0 incidents".
            out += f", COVERAGE GAP: {', '.join(missing)} not readable"
        return out

    detect_batch = int(config.get("detection.batch_size", default=5000))
    catchup_seconds = float(config.get("detection.catchup_seconds", default=45))

    def detect_once() -> str:
        import time as _time

        from security_agent.capabilities.soc.detection.engine import DetectionEngine

        engine = DetectionEngine(
            conn, ledger, rules_dir=config.path("detection.rules_dir"), clock=_utc_now
        )
        engine.ensure_schema()

        # DRAIN, then one window pass. Each pass examines at most `detect_batch` events
        # (`run_once`'s limit keeps the SQL parameter count under SQLite's 32766 cap -- the bug
        # that silently froze detection). A backlog larger than one batch is drained here across
        # several bounded batches within `catchup_seconds`, with the ~20s whole-window L2/L3
        # analysis DEFERRED (`correlate=False`) so it runs once at the end instead of on every
        # 5000-event batch. Whatever is left after the budget is picked up next pass.
        new_alerts = 0
        batches = 0
        deadline = _time.monotonic() + catchup_seconds
        while True:
            outcome = engine.run_once(limit=detect_batch, correlate=False)
            new_alerts += outcome.new_alerts
            batches += 1
            caught_up = outcome.events_seen < detect_batch
            if caught_up or _time.monotonic() >= deadline:
                break
        # A final pass runs the window-wide correlation and baseline analysis once. With the
        # backlog drained it sees few or no new events; its job is the L2/L3 pass and the ledger.
        outcome = engine.run_once(limit=detect_batch, correlate=True)
        new_alerts += outcome.new_alerts

        with store.transaction(conn):
            cases = builder.build(now=_utc_now())

        # §17 real-time: a honeytoken touch and a Critical case are known the INSTANT the case
        # opens — `reason_for` decides them from the case's own fields, no model needed. They used
        # to be pinged only inside triage, which is model-paced and handles 3 cases a pass, so under
        # a flood a Critical ping arrived minutes late or never. Ping them here, as cases open. The
        # once-per-case dedup lives in `ping_for_case` (it asks the ledger), so when triage later
        # reaches the case it will not ping a second time. `likely_succeeded` still waits for triage
        # because only the model's verdict can set that evidence state.
        from security_agent.capabilities.soc.notifying import ping_for_case

        pinged = 0
        for case_id in sorted(getattr(cases, "touched", set())):
            case = builder.case(case_id)
            if case is None:
                continue
            if ping_for_case(
                conn, case=case, verdict=None, ledger=ledger, at=_utc_now()
            ).get("pinged"):
                pinged += 1

        opened = len(getattr(cases, "opened", []) or [])
        joined = len(getattr(cases, "joined", []) or [])
        out = f"{new_alerts} new alert(s), {opened} case(s) opened"
        if joined:
            out += f", {joined} joined"
        if pinged:
            out += f", {pinged} ntfy alert(s) sent"
        if batches > 1:
            out += f" (drained {batches} batch(es) of backlog)"
        if outcome.baseline_gaps:
            # §10: a gap is reported as a gap, never as "0 incidents".
            out += f", {len(outcome.baseline_gaps)} endpoint(s) with no usable baseline"
        return out

    def triage_one(case_id: int) -> str:
        outcome = triage_case(
            conn=conn, gateway=gateway, case_id=int(case_id), ledger=ledger, clock=_utc_now
        )
        return f"case {case_id}: {outcome.verdict}"

    def pending() -> list[int]:
        return [
            int(c["case_id"])
            for c in builder.open_cases()
            if c["status"] in ("new", "triaging")
        ]

    def send_brief(late: bool, gap: int | None) -> str:
        from security_agent.capabilities.soc.notifying import daily_brief
        from security_agent.core import notify

        brief = daily_brief(conn, now=_utc_now(), late=late, gap_hours=gap)
        text = brief.render()
        sent = notify.send(text, title="ADS-TEK SOC daily brief")
        ledger.append(
            actor="core/notify", action="ntfy_brief", input="daily brief",
            result="sent" if sent else "not sent: notifications are off or ntfy was unreachable",
            result_kind=ResultKind.OK if sent else ResultKind.EMPTY, at=_utc_now(),
            details={"message": text, "late": late, "gap_hours": gap},
        )
        return text

    def remind() -> str:
        """§16: "a case waiting > 24 h triggers a reminder, repeating. Silence never closes a
        case." The reminder is a ledger entry and an ntfy ping; nothing closes anything."""
        from security_agent.core import notify
        from security_agent.ui.app import overdue_cases

        overdue = list(
            overdue_cases(conn, now=_utc_now(),
                          hours=int(config.get("review_queue.reminder_hours", default=24)))
        )
        if not overdue:
            return "nothing overdue"
        oldest = overdue[0]
        notify.send(
            f"{len(overdue)} case(s) have been waiting over "
            f"{config.get('review_queue.reminder_hours', default=24)}h. "
            "Details on the dashboard.",
            title="ADS-TEK SOC reminder",
        )
        ledger.append(
            actor="core/notify", action="ntfy_reminder",
            input=f"{len(overdue)} overdue", case=str(oldest["case_id"]),
            result=f"{len(overdue)} case(s) overdue; silence never closes a case (§16)",
            result_kind=ResultKind.OK, at=_utc_now(),
            details={"case_ids": [int(c["case_id"]) for c in overdue]},
        )
        return f"{len(overdue)} case(s) overdue"

    from security_agent.core import notify

    loop = SocLoop(
        ingest=ingest_once,
        detect=detect_once,
        triage=triage_one,
        pending_cases=pending,
        brief=send_brief,
        brief_due=notify.brief_due,
        brief_tz=notify.BRIEF_TIMEZONE,
        reminders=remind,
        interval_seconds=float(config.get("detection.interval_seconds", default=60)),
        triage_batch=args.triage_batch,
        on_pass=lambda result: print(result.render(), flush=True),
    )

    # Seed the once-a-day brief guard from the ledger. `last_brief_date` is otherwise in-memory only,
    # so a loop restarted after the brief hour would re-send the day's brief on its first pass, every
    # restart (a duplicate ntfy ping and ledger row). The last `ntfy_brief` row tells us whether one
    # already went out today, in the brief's own zone.
    try:
        from datetime import datetime as _dt

        row = conn.execute(
            "SELECT at FROM ledger WHERE action = 'ntfy_brief' ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row and row[0]:
            when = _dt.fromisoformat(str(row[0]).replace("Z", "+00:00"))
            loop.last_brief_date = loop._brief_local(when).strftime("%Y-%m-%d")
    except (sqlite3.Error, ValueError):
        pass  # no ledger row, or an unparseable time: fall back to "send on the first due hour"

    loop.install_signal_handlers()

    where = "§15's gateway on " + str(config.get("gateway.url", default="")) if not args.direct_model else "Ollama directly"
    print(f"SOC loop: every {loop.interval_seconds:.0f}s, up to {loop.triage_batch} case(s) per "
          f"pass, model calls via {where}. Ctrl-C finishes the pass and stops.")
    try:
        loop.run(max_passes=args.passes)
    finally:
        conn.close()
    return 0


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

    detect = add(
        "detect",
        "run one detection pass (L0 honeytokens + L1 Sigma and CRS) over the events that arrived "
        "since the last pass; alerts and allow-list suppressions are both stored",
    )
    detect.add_argument(
        "--full",
        action="store_true",
        help="examine every event, not only those newer than the last pass",
    )
    detect.add_argument(
        "--rules-dir",
        type=Path,
        default=None,
        help="folder of Sigma rules (default: ./rules/sigma)",
    )
    detect.set_defaults(func=_cmd_detect)

    triage = add(
        "triage",
        "run Investigator -> Challenger -> Judge over cases awaiting review; every verdict is "
        "checked against the evidence it cites and nothing is executed",
    )
    triage.add_argument("--case", type=int, default=None, help="triage one case by id")
    triage.add_argument("--limit", type=int, default=5, help="how many cases (default: 5)")
    triage.set_defaults(func=_cmd_triage)

    ask = add("ask", "ask the agent a question about what it has stored (read-only, §18)")
    ask.add_argument("question", nargs="+", help="the question")
    ask.set_defaults(func=_cmd_ask)

    dashboard = add("dashboard", "serve the review queue on 127.0.0.1:8010 (§16)")
    dashboard.add_argument("--port", type=int, default=None, help="override the port")
    dashboard.set_defaults(func=_cmd_dashboard)

    report = add(
        "report",
        "write the three report tiers (engineer, summary, remediation) plus a postmortem for "
        "one case; every report says what it does NOT cover",
    )
    report.add_argument("case", type=int, help="the case id")
    report.add_argument(
        "--tier",
        choices=["engineer", "summary", "remediation", "postmortem"],
        default=None,
        help="print one tier to stdout instead of writing all four",
    )
    report.add_argument("--out", type=Path, default=None, help="output folder (default: ./reports)")
    report.set_defaults(func=_cmd_report)

    from security_agent.capabilities.soc.reporting.period import WINDOWS as _WINDOWS

    period = add(
        "period-report",
        "report everything in a time window, in one of the three tiers; states how current the "
        "data is and says what it does NOT cover",
    )
    period.add_argument(
        "--window",
        choices=list(_WINDOWS),
        default="24h",
        help="the time window (default: 24h)",
    )
    period.add_argument(
        "--tier",
        choices=["summary", "engineer", "remediation"],
        default="summary",
        help="level of detail (default: summary)",
    )
    period.add_argument(
        "--out",
        type=Path,
        default=None,
        help="write to this folder instead of printing (default: print to stdout)",
    )
    period.add_argument(
        "--all-tiers",
        action="store_true",
        help="build all three tiers for the window",
    )
    period.set_defaults(func=_cmd_period_report)

    metrics = add(
        "metrics",
        "print §22's reported metrics: time-to-detect (total and the detector's own share), "
        "time-to-triage and cases/hour. Reported, never gated — it always exits 0",
    )
    metrics.add_argument("--json", action="store_true", help="machine-readable output")
    metrics.set_defaults(func=_cmd_metrics)

    brief = add(
        "brief",
        "print §17's daily brief (counts only — never IPs, URLs, payloads, usernames or log "
        "text); --send also notifies, if NTFY_TOPIC is set",
    )
    brief.add_argument("--send", action="store_true",
                       help="also send it to ntfy (§17); without this it only prints")
    brief.add_argument("--late", action="store_true",
                       help="mark it late, for a brief sent after the Mac was asleep (§17)")
    brief.add_argument("--gap-hours", type=int, default=None,
                       help="with --late: how many hours were missed")
    brief.set_defaults(func=_cmd_brief)

    baselines = add(
        "baselines",
        "§11 L3: show the per-endpoint baselines, and with --learn relearn them from "
        "labelled-benign traffic only",
    )
    baselines.add_argument("--learn", action="store_true",
                           help="relearn and store baselines from labelled-benign traffic")
    baselines.add_argument("--window-days", type=int, default=7,
                           help="how many days of benign traffic to learn from (default 7)")
    baselines.set_defaults(func=_cmd_baselines)

    gateway = add(
        "gateway",
        "§15: serve the model gateway as one process on 127.0.0.1:8002, owning the priority "
        "queue (honeytoken/Critical → human questions → routine triage → pentest)",
    )
    gateway.add_argument("--host", default="127.0.0.1", help="loopback only")
    gateway.add_argument("--port", type=int, default=8002, help="§7's port for the gateway")
    gateway.set_defaults(func=_cmd_gateway)

    loop = add(
        "loop",
        "§3: run the SOC continuously — ingest, detect, triage a bounded batch, plus §17's 09:00 "
        "brief and §16's 24h reminders. Ctrl-C finishes the pass and stops",
    )
    loop.add_argument("--passes", type=int, default=None,
                      help="stop after this many passes (default: forever)")
    loop.add_argument("--triage-batch", type=int, default=3,
                      help="how many cases one pass may triage (default 3)")
    loop.add_argument("--direct-model", action="store_true",
                      help="call Ollama directly instead of §15's gateway service. Honest for a "
                           "one-off, but it bypasses the one priority queue")
    loop.set_defaults(func=_cmd_loop)

    hunt = add(
        "hunt",
        "run the hunt library; a hunt that could not run is reported as such, never as a hunt "
        "that found nothing",
    )
    hunt.add_argument("--name", default=None, help="run one named hunt")
    hunt.add_argument("--limit", type=int, default=10, help="rows to print per hunt")
    hunt.set_defaults(func=_cmd_hunt)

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
