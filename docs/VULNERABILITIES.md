# Vulnerability Key (instructor / author reference)

The planted vulnerabilities, where they live, how to exploit them, and the fix.
If you are using this lab to practise, try `exploits/` first and come back here.

| ID | Vulnerability | OWASP 2021 | CWE | Location |
| --- | --- | --- | --- | --- |
| V1 | Weak JWT signing secret | A02 Cryptographic Failures | CWE-321 | `app/config.py` |
| V2 | IDOR / broken object-level auth | A01 Broken Access Control | CWE-639 | `app/api.py`, `app/web.py` |
| V3 | SQL injection (auth bypass) | A03 Injection | CWE-89 | `app/auth.py` `login()` |
| V4 | Transfer race condition (TOCTOU) | A04 Insecure Design | CWE-362 | `app/api.py` `transfer()` |
| V5 | Mass assignment → privesc | A08 Integrity Failures | CWE-915 | `app/auth.py` `register()` |
| V6 | No rate limiting / lockout | A07 Auth Failures | CWE-307 | `app/auth.py` `login()` |
| V7 | SSRF (statement import) | A10 SSRF | CWE-918 | `app/api.py` `import_statement()` |
| V8 | Stored XSS (transaction memo) | A03 Injection | CWE-79 | `app/templates/statement.html` |
| — | Weak unsalted password hashing | A02 Cryptographic Failures | CWE-916 | `app/auth.py` `hash_password()` |
| — | Broken access control on admin | A01 Broken Access Control | CWE-284 | `app/api.py` `admin_users()` |

---

### V1 — Weak JWT secret
- **Exploit:** the token is signed with `secret123` (HS256). Recover it offline
  (`hashcat -m 16500`) or guess it, then forge a token for any user/role —
  see `exploits/jwt_forge.py`.
- **Impact:** full account takeover and privilege escalation.
- **Fix:** load a long, random secret from the environment/secret manager;
  rotate on compromise; consider short-lived tokens + asymmetric signing (RS256).

### V2 — IDOR / broken object-level authorization
- **Exploit:** `GET /api/accounts/<id>`, `GET /api/users/<id>`, and
  `GET /statement/<id>` return other users' data because ownership is never
  checked.
- **Impact:** read any balance, PII and API key; enumerate all customers.
- **Fix:** enforce `resource.user_id == current_user.id` (or a role check) on
  every object access; the statement page must require authentication.

### V3 — SQL injection (authentication bypass)
- **Exploit:** `username = admin'--` logs in as admin with no password.
- **Impact:** authentication bypass; full data exfiltration via UNION/blind.
- **Fix:** use parameterised queries / the ORM; never format user input into SQL.

### V4 — Transfer race condition (TOCTOU double-spend)
- **Exploit:** fire many concurrent transfers of the full balance; all pass the
  stale balance check and the account is overdrawn — see
  `exploits/race_condition.py`.
- **Impact:** customers can spend money they do not have (direct financial loss).
- **Fix:** make check-and-debit atomic: `SELECT ... FOR UPDATE` (row lock) inside
  a transaction, or a conditional update
  `UPDATE accounts SET balance = balance - :a WHERE id = :i AND balance >= :a`
  and verify the affected row count.

### V5 — Mass assignment → privilege escalation
- **Exploit:** `POST /api/register` with `{"role":"admin"}` creates an admin.
- **Impact:** anyone can self-grant admin.
- **Fix:** bind only an explicit allow-list of fields; never set `role`,
  `balance` or `api_key` from client input.

### V6 — No rate limiting / account lockout
- **Exploit:** unlimited `POST /api/login` attempts → brute force / credential
  stuffing.
- **Impact:** password guessing at scale.
- **Fix:** rate-limit by IP and account, add lockout/backoff and CAPTCHA, alert
  on spikes.

### V7 — SSRF (server-side request forgery)
- **Exploit:** `POST /api/loans/import-statement` with
  `{"url":"http://169.254.169.254/latest/meta-data/"}` makes the server fetch
  internal resources.
- **Impact:** reach internal services and cloud metadata (credential theft).
- **Fix:** allow-list hosts/schemes, resolve and block private/link-local ranges,
  disable redirects, no raw response passthrough.

### V8 — Stored XSS (transaction memo)
- **Exploit:** transfer with `memo = <script>…</script>`; it executes when the
  statement page is viewed (`exploits/README.md`).
- **Impact:** session/token theft, actions as the victim (incl. staff viewing
  statements).
- **Fix:** contextual output encoding (don't use Jinja `|safe`), input
  validation, and a strict `Content-Security-Policy`.
