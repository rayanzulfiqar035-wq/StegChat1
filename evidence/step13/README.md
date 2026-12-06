# Step 13 Evidence (Part E)

Only synthetic test outputs and shared-vector parity metadata are stored here. No real accounts, private keys, session cookies, audit logs, filenames, or base64 carrier payloads are included.

## Regression Totals (Before vs. After Step 13)

| Suite / Check | Baseline (Before Step 13) | After Step 13 | Output File |
| --- | --- | --- | --- |
| `pytest` (all Python suites) | 144 passed (reported in `AUDIO_STEGO_COMPLETION_REPORT.md`: 120 core + 11 audio backend + 13 Node; 131 Python total) | **206 passed, 0 failed** | [`pytest.txt`](pytest.txt) |
| `node --test` (all JS unit/parity suites) | 13 passed (reported in `AUDIO_STEGO_COMPLETION_REPORT.md`) | **38 passed, 0 failed** | [`node-test.txt`](node-test.txt) |
| Bandit static analysis (including `scanner.py`) | Clean | **Clean (exit 0)** | [`bandit-and-pip-check.txt`](bandit-and-pip-check.txt) |
| `pip check` | Clean | **Clean (`No broken requirements found.`)** | [`bandit-and-pip-check.txt`](bandit-and-pip-check.txt) |
| Shared vector parity (`tests/scan_vectors.json`) | N/A (new in Step 13) | **51 / 51 match** (25 PNG, 26 WAV) | [`vectors-table.md`](vectors-table.md) |
| Chrome HTTPS/WSS Step 13D suite (`browser_step13_partd.mjs`) | N/A (new in Step 13) | **15 passed, 0 failed** | [`browser-checks.txt`](browser-checks.txt) |
| Chrome HTTPS/WSS Step 6–10 suite (`browser_step6.mjs`) | — | **95 passed, 1 failed** (pre-existing `/stego/audio` placeholder check fails because Audio Stego is implemented) | [`browser-checks.txt`](browser-checks.txt) |

## Files in `evidence/step13/`

- [`pytest.txt`](pytest.txt): Complete `pytest -q` run (`206 passed`).
- [`node-test.txt`](node-test.txt): Complete `node --test` run across `test_scanner.mjs`, `test_stego.mjs`, `test_text_stego.mjs`, `test_audio_stego.mjs`, `test_audio_stego_ui_flow.mjs`, and `test_recommender.mjs` (`38 passed`).
- [`bandit-and-pip-check.txt`](bandit-and-pip-check.txt): Bandit (`app.py`, `api.py`, `auth.py`, `config.py`, `events.py`, `extensions.py`, `models.py`, `cleanup.py`, `audit.py`, `scanner.py`) and `pip check` outputs.
- [`vectors-table.md`](vectors-table.md): Per-vector Python (`scanner.py`) and JavaScript (`static/js/scanner.js`) comparison across all 51 shared vectors in `tests/scan_vectors.json`.
- [`browser-checks.txt`](browser-checks.txt): Isolated Chrome HTTPS/WSS runs for `tests/browser_step13_partd.mjs` and `tests/browser_step6.mjs`.
