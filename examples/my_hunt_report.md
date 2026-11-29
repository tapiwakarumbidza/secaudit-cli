# SecAudit-CLI Log Threat Hunt

- Generated: 2026-11-29T12:42:24.807566+00:00
- Source: `samples/access.log`
- Findings: 3

## Findings

### [HIGH] Authentication failure spike

More than 10 HTTP 401/403 responses from this IP occurred within 300 seconds.

- Category: `brute_force`
- Source IP: `198.51.100.45`
- MITRE ATT&CK: `T1110`
- Evidence: `11 authentication failures in the detection window`

### [HIGH] SQL injection pattern detected

A request contains a common SQL injection indicator.

- Category: `sql_injection`
- Source IP: `192.0.2.77`
- MITRE ATT&CK: `T1190`
- Evidence: `GET /search?q=%27%20UNION%20SELECT%20username,password%20FROM%20users; user-agent=Mozilla/5.0`

### [HIGH] Path traversal pattern detected

A request attempts to traverse directories or access /etc/passwd.

- Category: `path_traversal`
- Source IP: `192.0.2.78`
- MITRE ATT&CK: `T1190`
- Evidence: `GET /download?file=../../../../etc/passwd`

## Suggested IP blocklist

- `192.0.2.77`
- `192.0.2.78`
- `198.51.100.45`

This is a review-only suggestion; no firewall rules were changed.
- Parsed entries: 22
- Skipped lines: 0
