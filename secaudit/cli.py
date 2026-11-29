"""Command-line entry point for SecAudit-CLI."""

from __future__ import annotations

import argparse
import ssl
import sys
from typing import Any, Sequence
from urllib.error import URLError

from rich.console import Console
from rich.table import Table

from secaudit.log_hunter import hunt_log_file
from secaudit.reporter import write_reports
from secaudit.web_scanner import scan_url


console = Console()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secaudit",
        description="Non-intrusive web posture checks and defensive access-log threat hunting.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    web_parser = subparsers.add_parser("web", help="Audit HTTP headers and TLS on a URL")
    web_parser.add_argument("--url", required=True, help="Authorized HTTP(S) URL to audit")
    web_parser.add_argument("--output", required=True, help="Report basename (writes .json and .md)")
    web_parser.add_argument("--timeout", type=float, default=5.0, help="Network timeout in seconds")

    hunt_parser = subparsers.add_parser("hunt", help="Hunt for threats in a web access log")
    hunt_parser.add_argument("--log-file", required=True, help="Nginx/Apache combined access log")
    hunt_parser.add_argument("--output", required=True, help="Report basename (writes .json and .md)")
    hunt_parser.add_argument("--threshold", type=int, default=10, help="Auth failures needed to alert")
    hunt_parser.add_argument("--window-seconds", type=int, default=300, help="Brute-force window")

    return parser


def _print_findings(report: dict[str, Any]) -> None:
    table = Table(title="SecAudit-CLI Findings")
    table.add_column("Severity")
    table.add_column("Score")
    table.add_column("Category")
    table.add_column("Source")
    table.add_column("Finding")
    for finding in report["findings"]:
        table.add_row(
            finding["severity"].upper(),
            str(finding.get("severity_score", "-")),
            finding["category"],
            finding.get("ip", report.get("target", "-")),
            finding["title"],
        )
    if report["findings"]:
        console.print(table)
    else:
        console.print("[green]No findings.[/green]")


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "web":
            report = scan_url(args.url, timeout=args.timeout)
        else:
            report = hunt_log_file(
                args.log_file,
                failure_threshold=args.threshold,
                window_seconds=args.window_seconds,
            )
        _print_findings(report)
        json_path, markdown_path = write_reports(args.output, report)
        console.print(f"Reports written: {json_path} and {markdown_path}")
    except (OSError, URLError, ssl.SSLError, ValueError) as error:
        console.print(f"[red]Error: {error}[/red]", stderr=True)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
