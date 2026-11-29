"""Non-intrusive checks for HTTP security headers and TLS configuration."""

from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import certifi


_SECURITY_HEADERS = (
    ("Content-Security-Policy", "high"),
    ("Strict-Transport-Security", "medium"),
    ("X-Frame-Options", "medium"),
    ("X-Content-Type-Options", "medium"),
    ("Referrer-Policy", "low"),
)
_SEVERITY_SCORES = {"high": 3, "medium": 2, "low": 1}


def analyze_headers(headers: Mapping[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Normalize and assess a single HTTP response's security headers."""
    normalized = {name.lower(): value.strip() for name, value in headers.items()}
    checks = {
        name: normalized.get(name.lower()) for name, _ in _SECURITY_HEADERS
    }
    checks["cors_allow_origin"] = normalized.get("access-control-allow-origin")

    findings: list[dict[str, Any]] = []
    for header, severity in _SECURITY_HEADERS:
        if not normalized.get(header.lower()):
            findings.append({
                "category": "security_header",
                "title": f"Missing {header}",
                "severity": severity,
                "severity_score": _SEVERITY_SCORES[severity],
                "description": f"The root response does not set {header}.",
                "evidence": header,
            })

    if checks["cors_allow_origin"] == "*":
        findings.append({
            "category": "cors",
            "title": "Wildcard CORS origin",
            "severity": "medium",
            "description": "The root response allows cross-origin requests from any origin.",
            "evidence": "Access-Control-Allow-Origin: *",
        })
    return checks, findings


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> None:
        return None


def _check_tls(hostname: str, port: int, timeout: float) -> dict[str, Any]:
    context = ssl.create_default_context(cafile=certifi.where())
    with socket.create_connection((hostname, port), timeout=timeout) as connection:
        with context.wrap_socket(connection, server_hostname=hostname) as tls_socket:
            certificate = tls_socket.getpeercert()

    expiry_timestamp = ssl.cert_time_to_seconds(certificate["notAfter"])
    expiry_date = datetime.fromtimestamp(expiry_timestamp, timezone.utc)
    days_remaining = int((expiry_timestamp - time.time()) // 86400)
    return {
        "valid": True,
        "expires_at": expiry_date.isoformat(),
        "days_remaining": days_remaining,
    }


def scan_url(url: str, timeout: float = 5.0) -> dict[str, Any]:
    """Fetch only the target's root URL and inspect its response and TLS certificate."""
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must be an absolute http:// or https:// URL")

    target = url
    findings: list[dict[str, Any]] = []
    checks: dict[str, Any] = {}
    tls_validation_failed = False

    if parsed.scheme == "https":
        port = parsed.port or 443
        try:
            tls_info = _check_tls(parsed.hostname, port, timeout)
        except ssl.SSLCertVerificationError as error:
            tls_validation_failed = True
            tls_info = {"valid": False, "error": str(error)}
            findings.append({
                "category": "tls",
                "title": "TLS certificate validation failed",
                "severity": "high",
                "description": "The certificate chain or hostname could not be validated.",
                "evidence": str(error),
            })
        else:
            if tls_info["days_remaining"] < 0:
                findings.append({
                    "category": "tls",
                    "title": "TLS certificate has expired",
                    "severity": "high",
                    "description": "The server presented an expired TLS certificate.",
                    "evidence": tls_info["expires_at"],
                })
            elif tls_info["days_remaining"] <= 30:
                findings.append({
                    "category": "tls",
                    "title": "TLS certificate expires soon",
                    "severity": "medium",
                    "description": "Renew the certificate before it expires.",
                    "evidence": f'{tls_info["days_remaining"]} days remaining',
                })
        checks["tls"] = tls_info
    else:
        checks["tls"] = {"valid": False, "error": "HTTPS was not used"}
        findings.append({
            "category": "tls",
            "title": "HTTPS is not enabled",
            "severity": "high",
            "description": "The supplied URL uses HTTP, so traffic is not protected by TLS.",
            "evidence": url,
        })

    if tls_validation_failed:
        checks["http_status"] = None
        checks["headers"] = {}
        checks["request_note"] = "Skipped because TLS certificate validation failed"
    else:
        request = Request(
            url,
            headers={"User-Agent": "SecAudit-CLI/0.1 (authorized defensive audit)"},
            method="GET",
        )
        opener = build_opener(_NoRedirectHandler())
        try:
            response = opener.open(request, timeout=timeout)
        except HTTPError as error:
            response = error

        with response:
            response_headers = dict(response.headers.items())
            checks["http_status"] = response.code

        header_checks, header_findings = analyze_headers(response_headers)
        checks["headers"] = {
            header: header_checks[header] for header, _ in _SECURITY_HEADERS
        }
        checks["cors_allow_origin"] = header_checks["cors_allow_origin"]
        findings.extend(header_findings)

    return {
        "kind": "web_audit",
        "target": target,
        "checks": checks,
        "findings": findings,
        "summary": {"finding_count": len(findings)},
    }
