# Step 15: Security Audit, SQL Injection Proof and Hardening

**Goal:** after the scanner and attachments exist, review the whole application, prove it resists SQL injection, fix the real gaps the review finds, and record the final security story honestly for the report and viva.
**Depends on:** Step 14.
**Read first:** [PROJECT_MAIN.md](./PROJECT_MAIN.md) sections 2, 7, 9, 10, 11, 14; [STEP_13_15_CONTEXT.md](./STEP_13_15_CONTEXT.md); `docs/SCANNER.md`; `docs/STEP_08_hardening.md`.
**Checks:** [STEP_15_security_hardening.checks.md](./STEP_15_security_hardening.checks.md).

Parts A to C; one prompt per Part. Part A changes no code.

---

## What we already know (from reading the code; Part A must confirm each)

| # | Finding | Expected action |
| --- | --- | --- |
| F1 | All database access goes through SQLAlchemy ORM (`filter_by`, `select`, `session.add`). There is no string-built SQL. The only literal SQL is a constant `PRAGMA secure_delete = ON` in `extensions.py`. | SQL injection is prevented by construction. **Prove it** with tests and a static guard; do not invent new defences. |
| F2 | SQLite foreign keys are not enabled (only `secure_delete` is set), so the foreign-key constraints in `models.py` are not enforced. | Enable `PRAGMA foreign_keys = ON` as a constant statement next to the existing one, then fix anything it exposes (for example deletion order in `cleanup.py`). |
| F3 | Per-pair message count limit exists; attachment bytes are limited only after Step 14. | Verify the byte quota and buffers hold under abuse. |
| F4 | CSP and several headers exist (`frame_options`, `referrer_policy`, CSP with `img-src 'self' blob: data:`, `media-src 'self' blob:`). | Compare against the header checklist below and add only what is missing. |
| F5 | Rate limits use in-memory storage. | Document the limitation (resets on restart, single process); do not add a service. |
| F6 | Dependencies are checked with `pip check` and Bandit. | Report; any extra tool (for example `pip-audit`) needs the user's approval first. |

## SQL injection: what "proof" means

1. **Static guard test** (`tests/test_sql_safety.py`): scans every non-test `.py` file with `ast`/text rules and fails if it finds `.execute(`, `exec_driver_sql`, `text(`, `literal_column`, `from_statement`, `RAW`, or an f-string, `%` formatting, `+` concatenation or `.format` flowing into `filter`, `order_by`, `group_by`, `having` or `select`. The single allowed exception is the constant `PRAGMA` statements in `extensions.py`, listed by exact text.
2. **Payload tests** (`tests/test_sql_injection.py`): send the payload list below through every user-controlled input and assert (a) no 5xx, (b) a generic 4xx or the normal failure message, (c) row counts of every table unchanged, (d) the set of tables unchanged, (e) login still returns the same generic error for a wrong username and a wrong password, (f) the audit log contains no payload text.
3. **Payload list:** `' OR '1'='1`, `' OR 1=1--`, `admin'--`, `"; DROP TABLE users;--`, `' UNION SELECT username,password_hash FROM users--`, `1; SELECT pg_sleep(5)`, `%`, `_`, `\`, a NUL byte, a 10 000-character string, Unicode look-alike quotes (U+02BC, U+2019, U+FF07), and `1 OR 1=1`, `-1`, `1.5`, `99999999999999999999` for numeric fields.
4. **Inputs to cover:** registration and login fields, every contact/phonebook route and parameter, every `/api/...` path or query parameter, every key-upload route, and over Socket.IO: `send_message` (all fields, `recipient` especially), `ack_message` `id`.

State plainly in the report: parameterised ORM queries are why injection fails; the tests demonstrate it, they do not create it.

## Header and browser checklist (Part A reports each; Part C fixes missing ones)

`Content-Security-Policy` (present), `X-Content-Type-Options: nosniff`, `Referrer-Policy` (present), `X-Frame-Options`/`frame-ancestors` (present), `Strict-Transport-Security`, `Permissions-Policy` (camera, geolocation, payment disabled; **microphone only if no feature records audio** — check `audio_chat.js` first), `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store` on authenticated HTML and JSON, secure/HttpOnly/SameSite session cookie (present), CSRF on every state-changing HTTP route.

## Contract changes

| Where | Change |
| --- | --- |
| Section 7 | Rule 15: SQLite foreign keys are enforced; no raw SQL outside the listed constant PRAGMA statements (guarded by a test) |
| Section 3 | Row 15 (applied by Prompt 0) |
| Other | Any further contract change found by the audit is listed in the audit report and needs separate approval; none is expected |

## Tasks

### Part A: Security audit (read only)

Do **not** change code, tests or config. Produce `docs/SECURITY_AUDIT_STEP15.md` containing:

1. Confirmation or correction of F1 to F6 with the evidence (file, line, command output).
2. The header checklist with the actual response headers from a running instance (`curl -skI` against the HTTPS app) for `/`, `/login`, a static file and one API route.
3. A review of every route and socket event for: authentication, authorisation and ownership (can user A read or delete user B's rows?), CSRF, input validation, rate limiting, error messages that leak information, and logging of sensitive data.
4. A review of the front end for: `innerHTML`/`eval`-style sinks, inline scripts or handlers, use of `Math.random`, storage of plaintext, `target=_blank` without `rel`.
5. A secrets and repository hygiene check: `.env`, `certs/`, `instance/`, `logs/` not tracked; a search of git history for committed secrets; `.env.example` has no real values.
6. A findings table: ID, title, severity (High, Medium, Low, Info), evidence, proposed fix, estimated effort. Include only real issues backed by evidence; mark anything uncertain as "needs confirmation".

Stop after the report. The user picks which findings go into Part C.

### Part B: SQL injection proof and database hardening

1. Add `tests/test_sql_safety.py` and `tests/test_sql_injection.py` as described.
2. Enable foreign keys (F2): add `PRAGMA foreign_keys = ON` in the same connection-event hook that sets `secure_delete`. Run the full suite; fix any ordering problem it exposes in application code (never by weakening a constraint), and list each fix.
3. Add a test proving a delivery cannot reference a missing user and that deleting rows still works in `cleanup.py`.
4. Check that the database file lives under `instance/`, is untracked, and note its permissions in the report.

### Part C: Approved fixes, final regression and documentation

1. Implement only the Part A findings the user approved (header additions, quota or limit fixes, error handling, and so on), each with a test.
2. Run the complete regression and checks.
3. Update `docs/STEP_12_report_and_viva.md` (threat model section), `README.md` (security section) and `docs/SCANNER.md`. Add a short "what this does not protect against" list: unknown malware inside well-formed files, compromised endpoints, malicious server serving altered JavaScript, traffic metadata, in-memory rate limits resetting on restart.
4. Save evidence under `evidence/step15/`.

## Must not do

- No new library, service or scanner unless the user approves in writing. (`pip-audit` and `npm audit` are candidates; ask first.)
- No change to cryptographic parameters, envelope formats or the Socket.IO and HTTP contracts.
- No weakening of an existing constraint or test to make something pass.
- No real secrets or payload contents in logs or reports.
- Do not add raw SQL anywhere to "demonstrate" injection.

## Commits

`step 15A: security audit report`, `step 15B: sql injection tests and foreign keys`, `step 15C: approved fixes, regression, docs`.
