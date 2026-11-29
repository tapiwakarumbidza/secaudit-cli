# SecAudit-CLI Web Security Audit

- Generated: 2026-11-29T12:02:55.358503+00:00
- Source: `https://example.com`
- Findings: 1

## Findings

### [HIGH] TLS certificate validation failed

The certificate chain or hostname could not be validated.

- Category: `tls`
- Evidence: `[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1147)`

## Checks

- **tls**: `{"error": "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1147)", "valid": false}`
- **http_status**: `null`
- **headers**: `{}`
- **request_note**: `"Skipped because TLS certificate validation failed"`
