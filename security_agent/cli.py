"""Command line for the ADS-TEK Security Agent: ``security-agent`` / ``python -m security_agent``.

Only commands that do real work are registered. Capabilities add their commands in their own
phases (P0 on: ingest, verify_ledger, ...).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from security_agent import __version__
from security_agent.core.config import ConfigError, load_config


def _cmd_config(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config_dir) if args.config_dir else load_config()
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(config.as_dict(), indent=2, sort_keys=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-agent",
        description="ADS-TEK Security Agent: one agent with capability modules "
        "(SOC now; pentest and SAST/DAST join later).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p_config = sub.add_parser(
        "config",
        help="print the merged configuration (default.yaml + local.yaml) as JSON; secrets are "
        "never included, only the names of their environment variables",
    )
    p_config.add_argument(
        "--config-dir", type=Path, default=None, help="folder holding default.yaml (default: ./config)"
    )
    p_config.set_defaults(func=_cmd_config)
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
