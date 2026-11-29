"""JSON and Markdown report output for SecAudit-CLI."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def render_markdown(report: dict[str, Any]) -> str:
    """Render a report dictionary as a readable Markdown audit/incident report."""
    title = "Web Security Audit" if report["kind"] == "web_audit" else "Log Threat Hunt"
    lines = [
        f"# SecAudit-CLI {title}",
        "",
        f"- Generated: {datetime.now(timezone.utc).isoformat()}",
        f'- Source: `{report.get("target", report.get("source", "unknown"))}`',
        f'- Findings: {report["summary"]["finding_count"]}',
        "",
        "## Findings",
        "",
    ]

    findings = report.get("findings", [])
    if not findings:
        lines.append("No findings.")
    else:
        for finding in findings:
            lines.extend([
                f'### [{finding["severity"].upper()}] {finding["title"]}',
                "",
                finding["description"],
                "",
                f'- Category: `{finding["category"]}`',
            ])
            if "severity_score" in finding:
                lines.append(f'- Severity score (1-3): `{finding["severity_score"]}`')
            if finding.get("ip"):
                lines.append(f'- Source IP: `{finding["ip"]}`')
            if finding.get("mitre_technique"):
                lines.append(f'- MITRE ATT&CK: `{finding["mitre_technique"]}`')
            if finding.get("evidence"):
                lines.append(f'- Evidence: `{finding["evidence"]}`')
            lines.append("")

    if report["kind"] == "web_audit":
        lines.extend(["## Checks", ""])
        for name, value in report.get("checks", {}).items():
            lines.append(f"- **{name}**: `{json.dumps(value, sort_keys=True)}`")
    else:
        lines.extend(["## Suggested IP blocklist", ""])
        blocklist = report.get("blocklist", [])
        lines.extend([f"- `{ip}`" for ip in blocklist] if blocklist else ["None"])
        lines.extend([
            "",
            "This is a review-only suggestion; no firewall rules were changed.",
            f'- Parsed entries: {report.get("entries_analyzed", 0)}',
            f'- Skipped lines: {report.get("skipped_lines", 0)}',
        ])

    return "\n".join(lines).rstrip() + "\n"


def write_reports(output: str | Path, report: dict[str, Any]) -> tuple[Path, Path]:
    """Write JSON and Markdown reports using output as their shared basename."""
    output_path = Path(output)
    base = output_path.with_suffix("") if output_path.suffix else output_path
    json_path = base.with_suffix(".json")
    markdown_path = base.with_suffix(".md")
    json_path.parent.mkdir(parents=True, exist_ok=True)

    with json_path.open("w", encoding="utf-8") as destination:
        json.dump(report, destination, indent=2, sort_keys=True)
        destination.write("\n")
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, markdown_path
