"""Parse common web access logs and identify suspicious request patterns."""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import unquote


_LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) \S+ '
    r'"[^"]*" "(?P<user_agent>[^"]*)"'
)
_REQUEST_PATTERN = re.compile(r"^(?P<method>\S+)\s+(?P<path>\S+)(?:\s+.*)?$")
_SQL_INJECTION_PATTERN = re.compile(
    r"union\s+select|'\s*or\s+1\s*=\s*1|sqlmap", re.IGNORECASE
)
_TRAVERSAL_PATTERN = re.compile(r"\.\./|/etc/passwd", re.IGNORECASE)


@dataclass(frozen=True)
class LogEntry:
    ip: str
    timestamp: datetime
    method: str
    path: str
    status: int
    user_agent: str


def parse_log_line(line: str) -> LogEntry | None:
    """Parse one combined-format Nginx/Apache access-log line."""
    match = _LOG_PATTERN.match(line.strip())
    if not match:
        return None

    request_match = _REQUEST_PATTERN.match(match.group("request"))
    if not request_match:
        return None
    try:
        ip = str(ipaddress.ip_address(match.group("ip")))
        timestamp = datetime.strptime(
            match.group("timestamp"), "%d/%b/%Y:%H:%M:%S %z"
        )
    except ValueError:
        return None

    return LogEntry(
        ip=ip,
        timestamp=timestamp,
        method=request_match.group("method"),
        path=request_match.group("path"),
        status=int(match.group("status")),
        user_agent=match.group("user_agent"),
    )


def parse_log_file(log_file: str) -> tuple[list[LogEntry], int]:
    """Return parsed entries and the number of skipped malformed lines."""
    entries: list[LogEntry] = []
    skipped_lines = 0
    with open(log_file, encoding="utf-8", errors="replace") as source:
        for line in source:
            entry = parse_log_line(line)
            if entry is None:
                skipped_lines += 1
            else:
                entries.append(entry)
    return entries, skipped_lines


def detect_threats(
    entries: list[LogEntry],
    failure_threshold: int = 10,
    window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """Return deduplicated findings for brute force, SQLi, and traversal patterns."""
    if failure_threshold < 1 or window_seconds < 1:
        raise ValueError("failure_threshold and window_seconds must be positive")

    findings: list[dict[str, Any]] = []
    failures_by_ip: dict[str, deque[datetime]] = defaultdict(deque)
    brute_force_reported: set[str] = set()
    window = timedelta(seconds=window_seconds)

    for entry in sorted(entries, key=lambda item: item.timestamp):
        decoded_path = unquote(entry.path)
        request_context = f"{decoded_path} {entry.user_agent}"

        if _SQL_INJECTION_PATTERN.search(request_context):
            findings.append({
                "category": "sql_injection",
                "title": "SQL injection pattern detected",
                "severity": "high",
                "description": "A request contains a common SQL injection indicator.",
                "ip": entry.ip,
                "mitre_technique": "T1190",
                "evidence": f"{entry.method} {entry.path}; user-agent={entry.user_agent}",
            })

        if _TRAVERSAL_PATTERN.search(decoded_path):
            findings.append({
                "category": "path_traversal",
                "title": "Path traversal pattern detected",
                "severity": "high",
                "description": "A request attempts to traverse directories or access /etc/passwd.",
                "ip": entry.ip,
                "mitre_technique": "T1190",
                "evidence": f"{entry.method} {entry.path}",
            })

        if entry.status in {401, 403}:
            failures = failures_by_ip[entry.ip]
            failures.append(entry.timestamp)
            while failures and entry.timestamp - failures[0] > window:
                failures.popleft()
            if len(failures) > failure_threshold and entry.ip not in brute_force_reported:
                brute_force_reported.add(entry.ip)
                findings.append({
                    "category": "brute_force",
                    "title": "Authentication failure spike",
                    "severity": "high",
                    "description": (
                        f"More than {failure_threshold} HTTP 401/403 responses from "
                        f"this IP occurred within {window_seconds} seconds."
                    ),
                    "ip": entry.ip,
                    "mitre_technique": "T1110",
                    "evidence": f"{len(failures)} authentication failures in the detection window",
                })

    return findings


def hunt_log_file(
    log_file: str,
    failure_threshold: int = 10,
    window_seconds: int = 300,
) -> dict[str, Any]:
    """Analyze a log file and produce findings plus a suggested IP blocklist."""
    entries, skipped_lines = parse_log_file(log_file)
    findings = detect_threats(entries, failure_threshold, window_seconds)
    blocklist = sorted({
        finding["ip"] for finding in findings if "ip" in finding
    }, key=lambda value: ipaddress.ip_address(value))
    return {
        "kind": "log_hunt",
        "source": log_file,
        "entries_analyzed": len(entries),
        "skipped_lines": skipped_lines,
        "findings": findings,
        "blocklist": blocklist,
        "summary": {
            "finding_count": len(findings),
            "blocklist_ip_count": len(blocklist),
        },
    }
