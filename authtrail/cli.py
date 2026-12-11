"""Command-line interface.

    authtrail analyze [ROOT] [--format text|md|json] [-o FILE]
    authtrail timeline [ROOT] [--ip IP] [--user USER] [--kind KIND] [--all]
    authtrail sources [ROOT]

ROOT defaults to "/" (the live system). Point it at a mounted image or a folder of
collected files to analyse offline. authtrail never writes to ROOT.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from authtrail import __version__
from authtrail.analysis import analyze
from authtrail.collect import collect
from authtrail.models import SEVERITIES
from authtrail.parsers.auth import NOISE_KINDS, parse_auth_logs
from authtrail.report import RENDERERS


def _root(value: str) -> Path:
    path = Path(value)
    if not path.is_dir():
        raise argparse.ArgumentTypeError(f"{value} is not a directory")
    return path


def cmd_analyze(args: argparse.Namespace) -> int:
    report = analyze(args.root, args.year, args.threshold, args.window, args.full_timeline)
    output = RENDERERS[args.format](report, args.min_severity)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(output)
    if not report.sources:
        print("warning: no evidence files found under the given root", file=sys.stderr)
    return 1 if any(f.severity in ("critical", "high") for f in report.findings) else 0


def cmd_timeline(args: argparse.Namespace) -> int:
    events = parse_auth_logs(collect(args.root).auth_logs, args.year)
    for e in events:
        if not args.all and e.kind in NOISE_KINDS:
            continue
        if (args.ip and e.ip != args.ip) or (args.user and e.user != args.user) or (args.kind and e.kind != args.kind):
            continue
        print(f"{e.time:%Y-%m-%d %H:%M:%S}  {e.kind:<20} {e.summary}   <{e.evidence.ref}>")
    return 0


def cmd_sources(args: argparse.Namespace) -> int:
    c = collect(args.root)
    for s in c.all_files:
        print(f"{s.sha256}  {len(s.lines):>7}  {s.rel}")
    for path in c.unreadable:
        print(f"{'UNREADABLE':<64}  {'':>7}  {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="authtrail", description="Reconstruct Linux intrusion timelines from auth logs and system files.")
    parser.add_argument("--version", action="version", version=f"authtrail {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("root", nargs="?", type=_root, default=Path("/"), help="system root or evidence folder (default: /)")
        p.add_argument("--year", type=int, help="year of the oldest log entry, for logs without years in timestamps")

    p = sub.add_parser("analyze", help="detect suspicious activity and build an incident timeline")
    add_common(p)
    p.add_argument("--format", choices=sorted(RENDERERS), default="text")
    p.add_argument("-o", "--output", help="write the report to a file")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this severity")
    p.add_argument("--threshold", type=int, default=10, help="failed logins from one IP that count as brute force (default 10)")
    p.add_argument("--window", type=int, default=10, help="brute-force window in minutes (default 10)")
    p.add_argument("--full-timeline", action="store_true", help="include unflagged events in the timeline")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("timeline", help="list parsed events for manual investigation")
    add_common(p)
    p.add_argument("--ip")
    p.add_argument("--user")
    p.add_argument("--kind", help="e.g. ssh_accepted, sudo_command, user_added")
    p.add_argument("--all", action="store_true", help="include noisy events (failed logins, sessions)")
    p.set_defaults(func=cmd_timeline)

    p = sub.add_parser("sources", help="list evidence files found, with SHA-256 hashes")
    add_common(p)
    p.set_defaults(func=cmd_sources)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
