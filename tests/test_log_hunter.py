from datetime import datetime, timedelta, timezone

from secaudit.log_hunter import LogEntry, detect_threats, parse_log_line


def test_parse_combined_access_log_line() -> None:
    entry = parse_log_line(
        '203.0.113.5 - - [29/Nov/2026:09:00:01 +0000] '
        '"GET /health HTTP/1.1" 200 12 "-" "ExampleAgent/1.0"'
    )

    assert entry is not None
    assert entry.ip == "203.0.113.5"
    assert entry.method == "GET"
    assert entry.path == "/health"
    assert entry.status == 200
    assert entry.user_agent == "ExampleAgent/1.0"


def test_malformed_log_line_is_skipped() -> None:
    assert parse_log_line("not an access log") is None


def test_detects_sqli_and_encoded_directory_traversal() -> None:
    timestamp = datetime(2026, 11, 29, tzinfo=timezone.utc)
    entries = [
        LogEntry("192.0.2.1", timestamp, "GET", "/?q=UNION%20SELECT", 400, "Mozilla"),
        LogEntry("192.0.2.2", timestamp, "GET", "/download/%2e%2e/etc/passwd", 403, "curl"),
    ]

    findings = detect_threats(entries)

    assert {finding["category"] for finding in findings} == {
        "sql_injection",
        "path_traversal",
    }
    assert all(finding["mitre_technique"] == "T1190" for finding in findings)


def test_detects_sqlmap_user_agent() -> None:
    entry = LogEntry(
        "192.0.2.3",
        datetime(2026, 11, 29, tzinfo=timezone.utc),
        "GET",
        "/",
        200,
        "sqlmap/1.8",
    )

    findings = detect_threats([entry])

    assert len(findings) == 1
    assert findings[0]["category"] == "sql_injection"


def test_brute_force_requires_more_than_threshold_in_window() -> None:
    start = datetime(2026, 11, 29, tzinfo=timezone.utc)
    entries = [
        LogEntry(
            "198.51.100.8",
            start + timedelta(seconds=index * 10),
            "POST",
            "/login",
            401,
            "ExampleAgent",
        )
        for index in range(11)
    ]

    findings = detect_threats(entries, failure_threshold=10, window_seconds=300)

    brute_force = [finding for finding in findings if finding["category"] == "brute_force"]
    assert len(brute_force) == 1
    assert brute_force[0]["mitre_technique"] == "T1110"
    assert brute_force[0]["ip"] == "198.51.100.8"


def test_auth_failures_outside_window_do_not_trigger() -> None:
    start = datetime(2026, 11, 29, tzinfo=timezone.utc)
    entries = [
        LogEntry(
            "198.51.100.8",
            start + timedelta(minutes=index),
            "POST",
            "/login",
            401,
            "ExampleAgent",
        )
        for index in range(11)
    ]

    assert detect_threats(entries, failure_threshold=10, window_seconds=300) == []
