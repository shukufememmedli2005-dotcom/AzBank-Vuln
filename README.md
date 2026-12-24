# AzBank-Vuln 🏦

A **deliberately vulnerable** banking web application (Flask REST API + a small
web UI), built as a security-training lab and portfolio piece. It ships with 10
planted, real-world vulnerabilities, working proof-of-concept exploits, an
instructor key, and a pentest-report template.

> ⚠️ **For local, authorised lab use only.** "AzBank" is a fictitious brand and
> all data is fake. This app is intentionally insecure — **never deploy it on a
> public or production network**, and only attack your own instance.

## Why this exists
It demonstrates the full defensive-minded workflow a bank's AppSec team expects:
**find → exploit → explain impact → fix → retest**, including a `vulnerable` and
a `fixed` branch so the remediation is diffable.

## Quick start

### Docker (recommended — Postgres makes the race condition reliable)
```bash
docker compose up --build
# open http://localhost:5000
```

### Local (SQLite, zero config)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python wsgi.py
# open http://localhost:5000
```

### Seeded accounts
| Username | Password | Role |
| --- | --- | --- |
| `admin` | `Sup3rS3cret!` | admin |
| `aysel` | `aysel123` | user |
| `rashad` | `rashad123` | user |
| `victim` | `Password1` | user |

## Features
JWT auth · accounts & balances · money transfers · transaction history ·
printable statements · loan applications · an admin area.

## Planted vulnerabilities
| ID | Vulnerability | OWASP 2021 |
| --- | --- | --- |
| V1 | Weak JWT signing secret | A02 |
| V2 | IDOR / broken object-level auth | A01 |
| V3 | SQL injection (auth bypass) | A03 |
| V4 | Transfer race condition (TOCTOU) | A04 |
| V5 | Mass assignment → privilege escalation | A08 |
| V6 | No rate limiting / lockout | A07 |
| V7 | SSRF (statement import) | A10 |
| V8 | Stored XSS (transaction memo) | A03 |
| — | Weak unsalted password hashing | A02 |
| — | Broken admin access control | A01 |

Full details, exploitation and fixes: [`docs/VULNERABILITIES.md`](docs/VULNERABILITIES.md).
Proof-of-concept scripts: [`exploits/`](exploits/).

## How to use this lab
1. Run the app. Explore it as a normal user.
2. Hunt for the flaws yourself (don't read the key first). Capture requests in Burp.
3. Write them up in [`docs/pentest-report-template.md`](docs/pentest-report-template.md) — CVSS, impact, steps, evidence.
4. Switch to the `fixed` branch, diff the patches, and **retest** to confirm each is closed.

## Branches
- **`vulnerable`** (default) — the insecure app.
- **`fixed`** — the same app with every issue remediated; use `git diff vulnerable fixed` to see the patches.

## Author
**Shukufe Mammadli** — Cybersecurity student, Holberton School Azerbaijan.

## License / disclaimer
Provided for education only. The author is not responsible for misuse. Do not
test against systems you do not own or lack written permission to assess.
