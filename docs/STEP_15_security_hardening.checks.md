# Step 15 Acceptance Checks: Security Audit, SQL Injection, Hardening

Report each as PASS or FAIL with the command, output or file reference.

## Part A: audit (no code changes)

- [ ] A1. `git status` shows only `docs/SECURITY_AUDIT_STEP15.md` as new or changed.
- [ ] A2. The report confirms or corrects F1 to F6 with evidence.
- [ ] A3. The report contains real response headers from `/`, `/login`, a static file and one API route, and marks each checklist header present or missing.
- [ ] A4. Every HTTP route and every Socket.IO event is listed with its authentication, ownership check, CSRF status, validation and rate-limit status.
- [ ] A5. The front-end sink review lists the exact command used (for example `rg -n "innerHTML|outerHTML|document.write|eval\(|Math.random" static/js templates`) and its result.
- [ ] A6. The repository hygiene check reports tracked files for `.env`, `certs/`, `instance/`, `logs/` (expected none) and the git-history secret search result.
- [ ] A7. Every finding has severity, evidence, proposed fix and effort. Nothing is listed without evidence.

## Part B: SQL injection and database hardening

- [ ] B1. `tests/test_sql_safety.py` passes on the current code and **fails** when a deliberate raw `session.execute(f"...")` line is temporarily added (show the failure, then remove the line).
- [ ] B2. `tests/test_sql_injection.py` runs every payload in the spec against every listed input; no 5xx, table set and row counts unchanged, generic errors only.
- [ ] B3. Login with a payload username and with a real username plus wrong password returns the same message and similar behaviour.
- [ ] B4. Payloads sent as `recipient`, as the `ack_message` `id` (including `1 OR 1=1`, `-1`, `1.5`, a huge integer) are rejected without touching other users' rows.
- [ ] B5. The audit log after the run contains reason names only, with no payload text.
- [ ] B6. `PRAGMA foreign_keys` returns 1 on a fresh connection from the app; the test shows an insert with a missing user id fails.
- [ ] B7. `cleanup.py` expiry still deletes old messages with foreign keys on; the existing queue and expiry tests pass.
- [ ] B8. Any application fix needed for B6 and B7 is listed with the reason; no constraint was removed.
- [ ] B9. The only raw SQL in the codebase is the constant PRAGMA statements (show the search).
- [ ] B10. All earlier tests pass; totals reported before and after.

## Part C: fixes, regression, documentation

- [ ] C1. A table maps each user-approved finding to its fix commit and test; unapproved findings are listed as deferred.
- [ ] C2. Re-running the header check shows the approved headers present, and the app still works (CSP console clean during login, text chat, all three stego modes and both attachment types).
- [ ] C3. All pytest and `node --test` suites pass; Bandit and `pip check` are clean.
- [ ] C4. `README.md`, `docs/STEP_12_report_and_viva.md` and `docs/SCANNER.md` are updated, including the "does not protect against" list.
- [ ] C5. `evidence/step15/` contains the outputs.
- [ ] C6. Steps 1 to 14 behaviour is unchanged: text, key-change warning, three stego modes, ordinary attachments, acknowledgement, expiry.
