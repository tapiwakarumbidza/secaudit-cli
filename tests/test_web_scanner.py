import pytest
from unittest.mock import MagicMock, patch

from secaudit.web_scanner import _check_tls, analyze_headers, scan_url


def test_analyze_headers_reports_missing_headers_and_wildcard_cors() -> None:
    checks, findings = analyze_headers({
        "Content-Security-Policy": "default-src 'self'",
        "Access-Control-Allow-Origin": "*",
    })

    assert checks["Content-Security-Policy"] == "default-src 'self'"
    assert checks["cors_allow_origin"] == "*"
    assert {finding["category"] for finding in findings} == {
        "security_header",
        "cors",
    }
    assert sum(finding["category"] == "security_header" for finding in findings) == 4
    header_findings = [
        finding for finding in findings if finding["category"] == "security_header"
    ]
    assert {finding["severity_score"] for finding in header_findings} == {1, 2}


def test_missing_csp_has_high_severity_score() -> None:
    _, findings = analyze_headers({})

    csp_finding = next(
        finding for finding in findings
        if finding["title"] == "Missing Content-Security-Policy"
    )
    assert csp_finding["severity"] == "high"
    assert csp_finding["severity_score"] == 3


def test_tls_context_uses_certifi_bundle() -> None:
    certificate_path = "C:/certs/cacert.pem"
    connection = MagicMock()
    tls_socket = MagicMock()
    tls_socket.getpeercert.return_value = {"notAfter": "Dec  1 00:00:00 2030 GMT"}
    connection.__enter__.return_value = connection
    tls_socket.__enter__.return_value = tls_socket
    context = MagicMock()
    context.wrap_socket.return_value = tls_socket

    with (
        patch("secaudit.web_scanner.certifi.where", return_value=certificate_path),
        patch("secaudit.web_scanner.ssl.create_default_context", return_value=context) as make_context,
        patch("secaudit.web_scanner.socket.create_connection", return_value=connection),
    ):
        result = _check_tls("example.test", 443, 1.0)

    make_context.assert_called_once_with(cafile=certificate_path)
    assert result["valid"] is True
    assert result["days_remaining"] > 0


@pytest.mark.parametrize("url", ["example.com", "ftp://example.com", "https:///missing-host"])
def test_rejects_non_absolute_http_urls(url: str) -> None:
    with pytest.raises(ValueError):
        scan_url(url)
