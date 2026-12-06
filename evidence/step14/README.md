# Step 14 Evidence (Part E)

Only synthetic test outputs and regression logs are stored here. No real accounts, private keys, session cookies, audit logs, filenames, or base64 payloads are included.

## Regression Totals (Before vs. After Step 14)

| Suite / Check | Baseline (After Step 13) | After Step 14 | Output File |
| --- | --- | --- | --- |
| `pytest` (all Python suites) | 206 passed, 0 failed | **215 passed, 19 skipped (js-only vectors), 0 failed** | [`pytest.txt`](pytest.txt) |
| `node --test` (all JS unit/parity suites) | 38 passed, 0 failed | **52 passed, 0 failed** | [`node-test.txt`](node-test.txt) |
| Bandit static analysis | Clean (exit 0) | **Clean (exit 0)** | [`bandit-and-pip-check.txt`](bandit-and-pip-check.txt) |
| `pip check` | Clean (exit 0) | **Clean (exit 0)** | [`bandit-and-pip-check.txt`](bandit-and-pip-check.txt) |
| Sink & template scan (Check E4) | — | **Pass** (only pre-existing `audio_chat.js:627` empty clear; 0 template violations) | [`sink-and-template-check.txt`](sink-and-template-check.txt) |
| Chrome HTTPS/WSS Step 14C suite (`browser_step14_partc.mjs`) | N/A (new in Step 14) | **15 passed, 0 failed** (0 CSP violations) | [`browser-checks.txt`](browser-checks.txt) |
| Chrome HTTPS/WSS Step 14D suite (`browser_step14_partd.mjs`) | N/A (new in Step 14) | **7 passed, 0 failed** (0 CSP violations) | [`browser-checks.txt`](browser-checks.txt) |

## Part E Acceptance Checks

- **E1 (pytest):** PASS — `215 passed, 19 skipped` (Step 13 baseline: `206 passed`; +9 tests in `tests/test_step14.py`; 19 skips are `js_only` JPEG vectors in `tests/scan_vectors.json`).
- **E2 (`node --test`):** PASS — `52 passed, 0 failed` across all 8 `tests/test_*.mjs` files (Step 13 baseline: `38 passed`; +4 JPEG/attachment cases in `test_scanner.mjs` and +10 cases in `test_attachments.mjs`).
- **E3 (Bandit & `pip check`):** PASS — Bandit exit code 0; `pip check` printed `No broken requirements found.` (exit 0).
- **E4 (DOM sinks & template rules):** PASS — `static/js` search matched only pre-existing `audio_chat.js:627` (`actionsEl.innerHTML = "";`); `templates/` had 0 inline scripts, inline handlers, or `style=` attributes.
- **E5 (CSP unchanged & zero violations):** PASS — `app.py` CSP rules unchanged since Step 13 (`git diff 5fcca71 -- app.py` modified only `max_http_buffer_size`); both Chrome E2E runs (`browser_step14_partc.mjs` and `browser_step14_partd.mjs`) reported 0 `securitypolicyviolation` events and 0 uncaught runtime errors.
- **E6 (`docs/SCANNER.md`):** PASS — Appended Section 8 (`## 8. Attachments (Step 14)`) explaining why the server is blind, why the receiver's browser is the enforcement point, JPEG rules, and 6 attachment viva questions.
- **E7 (`evidence/step14/`):** PASS — Evidence files saved under `evidence/step14/`.
