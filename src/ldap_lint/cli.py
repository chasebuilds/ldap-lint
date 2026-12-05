"""Command line: ``ldap-lint scan <files...>``."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .checks import CHECKS, SEV_RANK, SEVERITIES, Config
from .report import RENDERERS
from .scan import build_report, scan, worst


def _as_of(text: str) -> datetime:
    try:
        return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"--as-of must be YYYY-MM-DD, got {text!r}") from exc


def _positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be a positive number of days")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ldap-lint", description="Offline Active Directory hygiene auditor for LDIF and CSV exports.")
    p.add_argument("--version", action="version", version=f"ldap-lint {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan LDIF / CSV export files")
    s.add_argument("files", nargs="+", help="LDIF (.ldf/.ldif) or Export-Csv (.csv) files")
    s.add_argument("--as-of", type=_as_of, default=None, help="reference date YYYY-MM-DD (default: today UTC); fix it for reproducible output")
    s.add_argument("--stale-days", type=_positive, default=90, help="days without logon before an enabled account is stale (default 90)")
    s.add_argument("--priv-pwd-days", type=_positive, default=365, help="max password age for privileged accounts (default 365)")
    s.add_argument("--krbtgt-days", type=_positive, default=180, help="max krbtgt password age (default 180)")
    s.add_argument("--format", choices=sorted(RENDERERS), default="text", help="output format (default text)")
    s.add_argument("-o", "--output", help="write to this file instead of stdout")
    s.add_argument("--fail-on", choices=[*SEVERITIES, "none"], default="none",
                   help="exit 1 if any finding is at or above this severity")
    sub.add_parser("checks", help="list the checks")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "checks":
        for c in CHECKS:
            print(f"{c.id}  {c.severity:<8} {c.check:<26} {c.title}")
        return 0
    missing = [f for f in args.files if not Path(f).is_file()]
    if missing:
        print(f"ldap-lint: file not found: {', '.join(Path(m).name for m in missing)}", file=sys.stderr)
        return 2
    as_of = args.as_of or datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    config = Config(as_of=as_of, stale_days=args.stale_days, priv_pwd_days=args.priv_pwd_days, krbtgt_days=args.krbtgt_days)
    result = scan(args.files, config)
    text = RENDERERS[args.format](build_report(result))
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {Path(args.output).name}: {len(result.findings)} findings", file=sys.stderr)
    else:
        sys.stdout.write(text)
    top = worst(result.findings)
    if args.fail_on != "none" and top is not None and SEV_RANK[top] >= SEV_RANK[args.fail_on]:
        return 1
    return 0
