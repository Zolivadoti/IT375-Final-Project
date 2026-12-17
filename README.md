# Northgate Secure Billing
IT375 Final Project | Track A: Build Secure From the Start

A fictional, local-only invoice portal. Customers submit and view their own invoices. Administrators see and review all invoices. No real financial data or payment processing is involved.

## Quick start (Windows PowerShell)
Requires Python 3.10+ (tested on Python 3.13) and internet access to install the pinned dependencies. Open PowerShell in this repository folder:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py --init-demo
```

Open **http://127.0.0.1:8000** in a browser. Stop with Ctrl+C. On later runs, use `.\.venv\Scripts\python.exe app.py` (the database persists). If port 8000 is occupied, add `--port 8001` and use that port in the browser.

On macOS/Linux: use `python3 -m venv .venv`, `.venv/bin/python -m pip install -r requirements.txt`, and `.venv/bin/python app.py --init-demo`.

| Role | Username | Fictional password |
|---|---|---|
| Customer | alice | AliceDemo!2026 |
| Customer | bob | BobDemo!2026 |
| Administrator | admin | AdminDemo!2026 |

Bob has a seeded pending invoice (#1); Alice starts with none. These credentials are public demo fixtures, not production credentials. Do not expose this application to a network or enter real data.

## Demonstration
1. Log in as Alice and submit `125.00`, description `December landscaping service`. Note the invoice ID and Pending status. Try `-1.00` (server returns 400). Return to the dashboard.
2. While Alice is signed in, open `http://127.0.0.1:8000/invoice?id=1` (Bob's invoice). The app returns a generic 404. Sign out.
3. Log in as admin. Open Alice's invoice, select Approved, save. Both owners' invoices are visible to admin. Sign out and return as Alice to confirm approval is visible, not editable.
4. In a separate PowerShell window, run the checks below. They create a temporary database and do not alter the live demo data.

```powershell
.\.venv\Scripts\python.exe security_tests.py
.\.venv\Scripts\python.exe security_scan.py
```

The first command runs 11 automated HTTP/SQLite security test groups. The second performs a limited AST-based source scan, not Bandit or a complete vulnerability assessment. Actual recorded outputs are in `security_test_results.txt` and `security_scan_results.txt`. The dependencies were tested with the versions in requirements.txt; no package registry advisory or hash verification was completed. Optional independently installed Bandit: `bandit -r app.py` (review its actual output before citing it).

## Security design and limitations
- PBKDF2-HMAC-SHA256 (600,000 iterations), independent random 16-byte salts and constant-time comparison. Five failed attempts trigger a 60-second per-account lockout; unknown names share a bounded bucket.
- Opaque random server-side session IDs, rotated at sign-in, revoked at logout, fixed 30-minute expiry; HttpOnly and SameSite=Strict cookies, per-session CSRF tokens on every POST. Secure is enabled when HTTPS is configured.
- Server-side role and owner checks, parameterized SQLite queries, strict form fields, bounded integer-cent amounts, HTML escaping, CSP and no-store responses. One-way Pending → Approved/Rejected transition.
- Fernet authenticated encryption protects the amount and description in each stored invoice. IDs, owners, usernames, status remain plaintext metadata. Key generated once locally, separate from database, not in repository; both files must be backed up securely. Local OS permissions are attempted at creation; on Windows use a restricted user folder/ACLs. A host compromise or access to both key and DB defeats confidentiality; encryption does not bind invoice metadata to the ciphertext.
- Structured event logs go to the console without raw request data, passwords, invoice text or exception messages. No centralized alerts, MFA, or production provisioning. Sessions live in memory. The single-process built-in HTTP server is not a production server; local denial of service and distributed guessing remain risks. HTTP is intentionally loopback-only for easy demo; optional local HTTPS with an existing trusted certificate: `python app.py --cert cert.pem --key tls.key` (both flags required; use the HTTPS URL). Never expose the demo server.
- Dependency versions pinned, but no hash lock/advisory verification or signed release pipeline. No untrusted runtime downloads or deserialization. A real deployment should use a maintained framework/production server, HTTPS, secret manager, dependency auditing and alerting.

## Files
`app.py` application; `security_tests.py` automated regression checks; `security_scan.py` limited static scan; `requirements.txt` dependency pins; `security_*_results.txt` recorded results; `.gitignore` prevents local runtime data from being committed.

## Reset (optional, destructive)
Stop the server first. If you no longer need demo invoices, delete the entire `local_data` folder, including both database and encryption key, then run `app.py --init-demo` again. Never delete only the key. Do not upload the runtime folder or real data to GitHub.
