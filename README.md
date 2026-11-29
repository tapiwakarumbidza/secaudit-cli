# SecAudit-CLI

**Passive web security posture auditing and blue-team access-log threat hunting.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-pytest-informational.svg)](https://pytest.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

SecAudit-CLI combines low-impact HTTP security posture checks with defensive Nginx/Apache access-log analysis. It produces terminal summaries and JSON/Markdown reports, including ATT&CK-tagged indicators and a suggested (review-only) source-IP blocklist.

## Security design philosophy

- **Non-intrusive by design:** The web scanner makes one request to the supplied URL, does not follow redirects, and checks only the returned headers. It does not brute-force directories or probe sensitive paths such as `/.env`, `/.git/config`, `/robots.txt`, or `/admin`.
- **Fail-closed TLS:** HTTPS certificate chain and hostname verification are required. The scanner uses the CA bundle supplied by `certifi`; it never disables verification or silently retries insecurely. An invalid certificate is reported and the HTTP request is skipped.
- **Defensive response only:** Log findings and the generated blocklist are recommendations. The tool does not alter firewalls or production systems.
- **Authorized use:** Run only against systems and log data you own or have permission to assess. Detection matches are heuristic indicators, not proof of compromise.

## Architecture

```text
  Target URL                         Web server access logs
      |                                        |
      v                                        v
 +-------------------+                 +------------------+
 | web_scanner.py    |                 | log_hunter.py    |
 | Headers, CORS, TLS|                 | Parse + detections|
 +---------+---------+                 +--------+---------+
           |                                     |
           |                           MITRE ATT&CK mapping
           |                           T1110 / T1190 / T1083
           +-------------------+-----------------+
                               |
                               v
                       +---------------+
                       | reporter.py   |
                       +-------+-------+
                               |
                     +---------+---------+
                     v                   v
               Markdown report      JSON report
```

## Features

### Web posture checks

- Reviews `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.
- Scores missing headers: high (3), medium (2), and low (1).
- Validates the server TLS certificate and reports its expiration days.
- Flags `Access-Control-Allow-Origin: *`.
- Makes one root-URL request only; it does not enumerate paths.

### Blue-team log hunting

- Parses common Nginx/Apache combined access-log lines.
- Detects bursts of more than 10 HTTP `401`/`403` responses per source IP in a configurable five-minute window.
- Identifies common SQL injection indicators, including `UNION SELECT`, `' OR 1=1`, and `sqlmap` user agents.
- Detects `../` and `/etc/passwd` traversal indicators, including URL-encoded paths.
- Includes a suggested blocklist in the report; no blocking action is performed.

### MITRE ATT&CK mapping

| Log detection | Detection rule | Technique |
|---|---|---|
| Brute Force | More than 10 `401`/`403` responses from one IP within the configured window | [T1110 - Brute Force](https://attack.mitre.org/techniques/T1110/) |
| SQL Injection | Request path or user agent matches common SQLi indicators | [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Directory Traversal | Request path contains traversal or sensitive file path indicators | [T1083 - File and Directory Discovery](https://attack.mitre.org/techniques/T1083/) |

ATT&CK mappings are context dependent. A traversal attempt may also be associated with exploitation of a public-facing application (T1190); validate the surrounding behavior before assigning an incident technique.

## Quickstart

Python 3.11 or newer is recommended.

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -v
python -m secaudit.cli web --url https://example.org --output reports\web-audit
python -m secaudit.cli hunt --log-file samples\access.log --output reports\sample-hunt
```

If PowerShell prevents environment activation, invoke the environment's Python directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
```

### Linux / macOS

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -v
python -m secaudit.cli web --url https://example.org --output reports/web-audit
python -m secaudit.cli hunt --log-file samples/access.log --output reports/sample-hunt
```

Replace `https://example.org` with a target you are authorized to assess. Each `--output` basename produces both `.json` and `.md` files.

## Sample reports

Preview output generated from the included simulated access log:

- [Sample incident report (Markdown)](examples/sample_incident_report.md)
- [Sample incident report (JSON)](examples/sample_incident_report.json)
- [Sample web audit (Markdown)](examples/sample_web_audit.md)
- [Sample web audit (JSON)](examples/sample_web_audit.json)

## Docker

```bash
docker build -t secaudit-cli .
docker run --rm \
  -v "$PWD/samples:/data:ro" \
  -v "$PWD/reports:/reports" \
  secaudit-cli hunt --log-file /data/access.log --output /reports/sample-hunt
```

## License

Released under the [MIT License](LICENSE).
