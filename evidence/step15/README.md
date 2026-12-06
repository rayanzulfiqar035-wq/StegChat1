# Step 15 Evidence (Part C)

Only synthetic test outputs, header captures, and regression logs are stored here. No real accounts, private keys, session cookies, audit logs, filenames, or base64 payloads are included.

## Findings Mapping (Check C1)

| Finding ID | Status | Fix / Target | Test Coverage |
| --- | --- | --- | --- |
| **AUD-01** | **Fixed (Part C)** | `app.py` (`Cross-Origin-Opener-Policy: same-origin` in `@app.after_request`) | `tests/test_step15_fixes.py::test_aud01_aud02_coop_and_permissions_policy_headers` |
| **AUD-02** | **Fixed (Part C)** | `app.py` (`Talisman(..., permissions_policy=...)`: disables `camera`, `geolocation`, `payment`, `browsing-topics`; keeps `microphone=(self)` for audio stego) | `tests/test_step15_fixes.py::test_aud01_aud02_coop_and_permissions_policy_headers` |
| **AUD-03** | **Fixed (Part C)** | `app.py` (`Cache-Control: no-store` on `/api/*`, `/login`, `/register`, and authenticated HTML; `/static/` excluded) | `tests/test_step15_fixes.py::test_aud03_cache_control_no_store_on_sensitive_routes` |
| **AUD-04** | **Fixed (Part B, commit `191b943`)** | `extensions.py` (`PRAGMA foreign_keys = ON`) | `tests/test_sql_injection.py::test_sqlite_foreign_keys_enabled_and_enforced` |
| **AUD-05** | **Deferred** | Older git commit `dc6ce9c` `.env` history; local secret rotation / history rewrite is an operational repository step outside code changes | N/A (deferred) |
| **AUD-06** | **Fixed (Part C)** | `events.py` (`_HEAVY_KINDS = ("stego", "audio_stego", *_ATTACH_KINDS)` enforced under `MAX_PENDING_BYTES_PER_PAIR`) | `tests/test_step15_fixes.py::test_aud06_byte_quota_includes_stego_and_audio_stego` |
| **AUD-07** | **Fixed (Part C)** | `auth.py` (`_MAX_PASSWORD_LEN = 256` on `RegisterForm` and bounded dummy-hash check in `login()`) | `tests/test_step15_fixes.py::test_aud07_password_length_capped_on_register_and_login` |
| **AUD-08** | **Fixed (Part B, commit `191b943`)** | `auth.py` (`LoginForm.username` validation moved inside `login()` with dummy verify and generic error) | `tests/test_sql_injection.py::test_sql_injection_payloads_across_all_http_and_socket_inputs` |
| **AUD-09** | **Fixed (Part C)** | `api.py` (`@limiter.limit("60 per minute")` on `GET /api/me`) | `tests/test_step15_fixes.py::test_aud09_api_me_rate_limited` |
| **AUD-10** | **Fixed (Part C)** | `static/js/audio_chat.js` (`actionsEl.replaceChildren()`) | `tests/test_step15_fixes.py::test_aud10_no_innerhtml_in_frontend_source` |
| **AUD-11** | **Deferred** | Deployment-scope confirmation for `wsgi.py` / `prepare_vercel.py` periodic cleanup outside local SQLite scope | N/A (deferred) |
| **AUD-12** | **Deferred (documented + `pip-audit` run)** | In-memory rate-limit limitation documented in `README.md`, `docs/SCANNER.md`, and `docs/STEP_12_report_and_viva.md`; `pip-audit` run recorded in `bandit-and-pip-check.txt` | N/A (documented) |

## Regression & Verification Summary

| Suite / Check | Result | Evidence File |
| --- | --- | --- |
| `pytest` (full suite) | **225 passed, 19 skipped (`js_only` vectors), 0 failed** (Step 14 baseline: 215 passed; +4 in `test_sql_safety.py`/`test_sql_injection.py` in 15B, +6 in `test_step15_fixes.py` in 15C) | [`pytest.txt`](pytest.txt) |
| `node --test tests/test_*.mjs` | **52 passed, 0 failed** | [`node-test.txt`](node-test.txt) |
| Bandit static scan | **0 issues across 2148 lines, 0 `#nosec`** | [`bandit-and-pip-check.txt`](bandit-and-pip-check.txt) |
| `pip check` | **No broken requirements found (exit 0)** | [`bandit-and-pip-check.txt`](bandit-and-pip-check.txt) |
| `pip-audit` (approved extra check) | Flagged `filelock 4.2.10` (`CVE-2026-144333`–`405`); `pip show filelock` confirms `Required-by:` is empty (not required by StegChat runtime deps) | [`bandit-and-pip-check.txt`](bandit-and-pip-check.txt) |
| Live HTTPS `curl.exe -skI` headers | COOP, `Permissions-Policy`, `Cache-Control: no-store`, CSP, HSTS, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, and cookie flags verified | [`headers-after-fixes.txt`](headers-after-fixes.txt) |
| Chrome HTTPS/WSS browser checks | `browser_step13_partd.mjs` (15/15), `browser_step14_partc.mjs` (15/15), `browser_step14_partd.mjs` (7/7), and live CDP CSP/console check across `/register`, `/login`, `/chat`, `/stego`, `/stego/text`, `/stego/image`, `/stego/audio` (0 CSP violations, 0 console errors) | [`browser-checks.txt`](browser-checks.txt) |
| Front-end sink & template check | **0 `innerHTML` occurrences**, 0 inline scripts/styles/handlers | [`sink-and-template-check.txt`](sink-and-template-check.txt) |
