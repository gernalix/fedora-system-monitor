from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .collector import CollectionError, SCRIPT_VERSION, execute


PRIVACY_REPORT = """fedora-diagnostics privacy policy

The archive includes selected Prometheus metrics, bounded system and journal state,
and monitoring service summaries. Raw Prometheus configuration and rules are
intentionally not read. Credential-bearing text is omitted in full; structured
authentication fields are redacted before JSON/CSV encoding. It excludes personal file contents, shell
history, browser data, full process command lines, MegaVault content, Uptime Kuma
credentials/database, keys, cookies, and secret environment values. Username,
home path, hostname, public IPs, MACs, emails, UUIDs, SSIDs, and suspicious secret
parameters are redacted. A high-confidence secret scan runs before ZIP creation.
Always review an archive before sharing it.
"""


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="fedora-diagnostics", description="Create a bounded, sanitized Fedora diagnostic ZIP archive.")
    window = result.add_mutually_exclusive_group()
    window.add_argument("--days", type=int, metavar="N", help="period in whole days (1-30)")
    window.add_argument("--hours", type=int, metavar="N", help="period in whole hours (1-720)")
    result.add_argument("--output", type=Path, default=Path.cwd(), help="destination directory or a new .zip path")
    result.add_argument("--fan-analysis", action="store_true", help="include historical fan, power, GPU, scheduling, and top-process analysis")
    result.add_argument("--privacy-report", action="store_true", help="print the privacy policy and exit")
    result.add_argument("--version", action="version", version=f"fedora-diagnostics {SCRIPT_VERSION}")
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.privacy_report:
        print(PRIVACY_REPORT)
        return 0
    if args.days is not None and not 1 <= args.days <= 30:
        parser().error("--days must be between 1 and 30")
    if args.hours is not None and not 1 <= args.hours <= 720:
        parser().error("--hours must be between 1 and 720")
    hours = args.hours if args.hours is not None else (args.days * 24 if args.days is not None else 7 * 24)
    queries = Path(__file__).with_name("queries.json")
    fan_queries = Path(__file__).with_name("fan_queries.json")
    try:
        archive, exit_code = execute(
            hours,
            args.output,
            queries,
            fan_analysis=args.fan_analysis,
            fan_queries_path=fan_queries if args.fan_analysis else None,
        )
    except CollectionError as exc:
        message = str(exc)
        code = 3 if "another fedora-diagnostics process" in message else 4
        print(f"fedora-diagnostics: {message}", file=sys.stderr)
        return code
    except KeyboardInterrupt:
        print("fedora-diagnostics: interrupted; temporary data cleaned", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"fedora-diagnostics: archive creation failed: {exc}", file=sys.stderr)
        return 5
    print(f"[fedora-diagnostics] archive: {archive}")
    print(f"[fedora-diagnostics] result: {'complete' if exit_code == 0 else 'partial'} (exit {exit_code})")
    return exit_code
