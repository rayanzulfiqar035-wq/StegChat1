# Step 15 Part A — Security Audit Report (`StegChat`)

**Scope & Method:** Read-only security audit of the `StegChat` codebase at commit `72fdea8` (Steps 1–14 complete). No application code, tests, or configuration files were modified. Every finding below is backed by direct file/line inspection, local HTTPS `curl.exe -skI` responses, or command output. No real secrets, payloads, or private keys appear in this report.

---

## 1. Confirmation of Baseline Findings (F1–F6)

| ID | Spec Summary | Status | Verified Evidence |
| --- | --- | --- | --- |
| **F1** | All database access uses SQLAlchemy ORM; only raw SQL is constant `PRAGMA secure_delete = ON` in `extensions.py`. | **Confirmed** | `git grep -n -E "PRAGMA\|execute\(\|exec_driver_sql\|\btext\(\|literal_column\|from_statement\|RAW" -- "*.py" ":!tests/*"` returned only `extensions.py:28` (`cursor.execute("PRAGMA secure_delete = ON")`) and two `MAX_RAW_IMAGE_BYTES` matches in `scanner.py:29,166`. All queries in `app.py`, `auth.py`, `api.py`, `contacts.py`, `events.py`, and `cleanup.py` use SQLAlchemy ORM (`query.filter_by`, `query.filter`, `db.session.get`, `db.session.add`, `select`). |
| **F2** | SQLite foreign keys are not enabled (`PRAGMA foreign_keys = ON` missing). | **Confirmed** | `extensions.py:20-30` (`enable_secure_delete`) executes only `cursor.execute("PRAGMA secure_delete = ON")`. Foreign keys defined in `models.py:61-62` (`pending_messages`) and `models.py:102-104` (`phonebook_contacts`) are therefore not enforced at the SQLite engine level. (`cleanup.py:10-16` only deletes from `PendingMessage`, a child table, so enabling FKs should not break expiry; to be proven in Part B.) |
| **F3** | Per-pair message count limit exists; attachment byte quota added in Step 14. | **Confirmed with gap (see `AUD-06`)** | `events.py:303-306` enforces `MAX_PENDING_PER_PAIR` (`100`, `config.py:93`) under `_connections_lock` (`contact_lock`). `events.py:307-322` enforces `MAX_PENDING_BYTES_PER_PAIR` (`20971520` / 20 MiB base64 length, `config.py:102`) for `_ATTACH_KINDS` (`attach_image`, `attach_audio`), and `app.py:85-93` / `config.py:123-131` cap transport buffer sizes (~14 MiB). **Gap:** `events.py:317` filters `PendingMessage.kind.in_(_ATTACH_KINDS)`, so `stego` (up to 3 MiB PNG) and `audio_stego` (up to 10 MiB WAV) are not counted against `MAX_PENDING_BYTES_PER_PAIR`. |
| **F4** | CSP and several security headers exist via Flask-Talisman. | **Confirmed with gaps (see `AUD-01`, `AUD-02`, `AUD-03`)** | `app.py:41-50` configures `Talisman` with `force_https=True`, `strict_transport_security_max_age=3600`, `frame_options="DENY"`, `referrer_policy="strict-origin"`, and CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' wss://localhost:5000 wss://127.0.0.1:5000; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`). Missing/partial headers confirmed by live `curl.exe -skI`: `Cross-Origin-Opener-Policy`, strict `Permissions-Policy`, and `Cache-Control: no-store` on authenticated HTML and most API routes. |
| **F5** | Rate limits use in-memory storage. | **Confirmed** | `extensions.py:44` and `config.py:110` configure `Flask-Limiter` with `storage_uri="memory://"`, and `events.py:44-61` (`_send_rate_allowed`) tracks per-user Socket.IO sliding-minute deques in `current_app.extensions`. Limits reset on restart and are local to a single process. |
| **F6** | Dependencies checked with `pip check` and Bandit; extra tools require approval. | **Confirmed** | `.\venv\Scripts\python.exe -m pip check` exited `0`: `No broken requirements found.` `.\venv\Scripts\bandit.exe -r app.py api.py audit.py auth.py cleanup.py config.py contacts.py events.py extensions.py models.py scanner.py wsgi.py prepare_vercel.py tools` scanned `2115` lines with `0` issues and `0` `#nosec` suppressions. Note `pip_audit==2.10.1` is listed in `requirements.txt:40`, but was not run pending user approval. |

---

## 2. Live Response Headers & Checklist

Captured against a local HTTPS instance (`app.py` bound to `https://127.0.0.1:5000` using a temporary `$env:TEMP` SQLite database and non-secret placeholder `SECRET_KEY` so `instance/chat.db` was untouched):

### Raw `curl.exe -skI` Output

```text
=== GET / ===
HTTP/1.1 302 FOUND
Server: Werkzeug/3.1.9 Python/3.14.7
Date: Sun, 06 Dec 2026 09:38:21 GMT
Content-Type: text/html; charset=utf-8
Content-Length: 199
Location: /login
Permissions-Policy: browsing-topics=()
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' wss://localhost:5000 wss://127.0.0.1:5000; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
Strict-Transport-Security: max-age=3600
Referrer-Policy: strict-origin
Vary: Cookie
Connection: close

=== GET /login ===
HTTP/1.1 200 OK
Server: Werkzeug/3.1.9 Python/3.14.7
Date: Sun, 06 Dec 2026 09:38:22 GMT
Content-Type: text/html; charset=utf-8
Content-Length: 3521
Permissions-Policy: browsing-topics=()
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' wss://localhost:5000 wss://127.0.0.1:5000; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
Strict-Transport-Security: max-age=3600
Referrer-Policy: strict-origin
Vary: Cookie
Set-Cookie: session=<redacted>; Secure; HttpOnly; Path=/; SameSite=Lax
Connection: close

=== GET /static/css/style.css ===
HTTP/1.1 200 OK
Server: Werkzeug/3.1.9 Python/3.14.7
Date: Sun, 06 Dec 2026 09:38:22 GMT
Content-Disposition: inline; filename=style.css
Content-Type: text/css; charset=utf-8
Content-Length: 12172
Last-Modified: Sun, 06 Dec 2026 07:51:02 GMT
Cache-Control: no-cache
ETag: "1796543462.254191-12172-549852246"
Date: Sun, 06 Dec 2026 09:38:22 GMT
Accept-Ranges: bytes
Permissions-Policy: browsing-topics=()
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' wss://localhost:5000 wss://127.0.0.1:5000; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
Strict-Transport-Security: max-age=3600
Referrer-Policy: strict-origin
Vary: Cookie
Connection: close

=== GET /api/me ===
HTTP/1.1 401 UNAUTHORIZED
Server: Werkzeug/3.1.9 Python/3.14.7
Date: Sun, 06 Dec 2026 09:38:23 GMT
Content-Type: application/json
Content-Length: 36
Permissions-Policy: browsing-topics=()
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' wss://localhost:5000 wss://127.0.0.1:5000; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
Strict-Transport-Security: max-age=3600
Referrer-Policy: strict-origin
Vary: Cookie
Connection: close
```

### Header Checklist Evaluation

| Checklist Item | Status | Notes / Evidence |
| --- | --- | --- |
| `Content-Security-Policy` | **Present** | Strict `'self'` policy with no `'unsafe-inline'`, no `'unsafe-eval'`, and no wildcards (`app.py:46-50`). |
| `X-Content-Type-Options: nosniff` | **Present** | Returned on all 4 tested responses. |
| `Referrer-Policy` | **Present** | `strict-origin` returned on all 4 tested responses (`app.py:45`). |
| `X-Frame-Options` / `frame-ancestors` | **Present** | Both `X-Frame-Options: DENY` and `frame-ancestors 'none'` present. |
| `Strict-Transport-Security` | **Present** | `max-age=3600` (short dev value per Step 8, `app.py:41`). |
| `Permissions-Policy` | **Missing required directives** | Only Talisman's default `browsing-topics=()` is emitted. `camera`, `geolocation`, and `payment` are not disabled. **Microphone check:** `static/js/audio_chat.js:247` calls `navigator.mediaDevices.getUserMedia({ audio: true })`, so `microphone` must remain `microphone=(self)`, not `microphone=()`. |
| `Cross-Origin-Opener-Policy: same-origin` | **Missing** | Absent on all 4 responses (`app.py` does not set it). |
| `Cache-Control: no-store` on authenticated HTML & JSON | **Missing (partial)** | Present only on `GET /api/contacts` (`api.py:72`). Absent on `/login`, `/api/me`, and in source on `/chat`, `/stego*`, `/api/keys`, `/api/users/<username>/keys`. (`/static/css/style.css` emits Werkzeug's `Cache-Control: no-cache`, which is acceptable for static assets.) |
| Session cookie (`Secure`, `HttpOnly`, `SameSite`) | **Present** | `/login` sets `Secure; HttpOnly; Path=/; SameSite=Lax` (`config.py:116-119`). |
| CSRF on every state-changing HTTP route | **Present** | `CSRFProtect` initialized in `app.py:54`; all HTML `<form method="post">` use `{{ form.hidden_tag() }}` or `<input type="hidden" name="csrf_token">`, and JS `fetch` POST/PUT/DELETE requests send `X-CSRFToken`. (Note: `templates/_phonebook.html:4` omits hidden `csrf_token` because `static/js/phonebook.js` intercepts submit via `fetch` with `X-CSRFToken`; native non-JS submit hits a GET-only page and returns 400/405.) |

---

## 3. HTTP Route & Socket.IO Event Audit

### HTTP Routes (`app.py`, `auth.py`, `api.py`)

| Method & Path | Source | Auth | Ownership / Authz | CSRF | Input Validation | Rate Limit | Errors & Logging |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /` | `app.py:155` | Public | Redirects to `/login`. | N/A | None needed. | None | No sensitive logs. |
| `GET /register` | `auth.py:155` | Public (redirects if authed) | N/A | Form embeds `csrf_token` (`register.html:17`). | N/A | None on GET | No `Cache-Control: no-store`. |
| `POST /register` | `auth.py:156` | Public (redirects if authed) | Creates new `User` row. | `CSRFProtect` + `RegisterForm`. | `username` `[A-Za-z0-9_]{3,32}` normalized lowercase; `password` `min=12` (**no max**, see `AUD-07`); `confirm` match; duplicate check reveals taken username (`auth.py:138`). | `10 per hour` (IP) | Generic 500 on race `IntegrityError`; logs `registration` (`username`, `ip`). |
| `GET /login` | `auth.py:186` | Public (redirects if authed) | N/A | Form embeds `csrf_token` (`login.html:17`). | N/A | None on GET | No `Cache-Control: no-store`. |
| `POST /login` | `auth.py:187` | Public | Authenticates & calls `login_user`. | `CSRFProtect` + `LoginForm`. | `username` `Regexp` rejects invalid chars before `authenticate()` (see `AUD-08`); `password` **no max** (`AUD-07`); `next` open-redirect validated (`auth.py:211-219`). | `5 per minute` (IP) + 5-fail/15m DB lockout (`auth.py:60-68`) | Generic `"Invalid username or password."` on auth failure; logs `login_success`, `login_failure`, `lockout` (`username`, `ip`); never logs password. |
| `POST /logout` | `auth.py:228` | `@login_required` | Ends `current_user` session & disconnects `current_user.id` sockets (`auth.py:239`). | `CSRFProtect` + hidden `csrf_token` in `base.html:25` & `workspace.html:26`. | No body params. | None | Logs `logout` (`username`, `ip`). |
| `GET /chat` | `auth.py:246` | `@login_required` | Renders page for `current_user`. | N/A | None. | None | Missing `Cache-Control: no-store` (`AUD-03`). |
| `GET /stego`, `/stego/image`, `/stego/audio`, `/stego/text`, `/stego-lab` (if `STEGO_LAB=1`) | `app.py:160-191` | `@login_required` | Renders template for `current_user`. | N/A | None. | None | Missing `Cache-Control: no-store` (`AUD-03`). |
| `GET /api/me` | `api.py:198` | `@login_required` | Reads `current_user` only. | N/A | None. | **None** (`AUD-09`) | Missing `Cache-Control: no-store` (`AUD-03`). |
| `POST /api/keys` | `api.py:209` | `@login_required` | Writes `current_user` only; 409 if already set. | `CSRFProtect` (`X-CSRFToken`). | `_validate_ec_public_jwk` (`api.py:151-195`): strict `{kty, crv, x, y}`, `EC`/`P-256`, rejects `d`, canonical 32-byte base64url. | `10 per hour` shared (`key_management`) | Safe static/length error JSON; logs `keys_uploaded`. |
| `PUT /api/keys` | `api.py:241` | `@login_required` | Replaces `current_user` keys only. | `CSRFProtect` (`X-CSRFToken`). | Same strict `_validate_ec_public_jwk`. | `10 per hour` shared (`key_management`) | Safe error JSON; logs `keys_reset`. |
| `GET /api/users/<username>/keys` | `api.py:267` | `@login_required` | Public keys readable by any logged-in user (per §10). | N/A | `[a-z0-9_]{3,32}` regex; 404 if unknown or no keys. | `30 per minute` (IP) | Returns `404` (`user not found` vs `user has no public keys`); missing `Cache-Control: no-store` (`AUD-03`). |
| `GET /api/contacts` | `api.py:56` | `@login_required` | Filters `user_a_id == current_user.id` OR `user_b_id == current_user.id`. | N/A | None. | `60 per minute` (IP) | Sets `Cache-Control: no-store` (`api.py:72`). |
| `POST /api/contacts` | `api.py:76` | `@login_required` | Creates row with `requested_by_id = current_user.id`; blocks self (`400`) & duplicates (`409`). | `CSRFProtect` (`X-CSRFToken`). | Exact dict key `{"username"}`, `[a-z0-9_]{3,32}`. | `30 per hour` shared (`phonebook_write`) | Logs `contact_requested`; emits `contacts_changed` only to `user:<id>` rooms. |
| `POST /api/contacts/<username>/accept` | `api.py:101` | `@login_required` | Verifies `contact_between(current_user.id, peer.id)` and `requested_by_id != current_user.id` (`403` otherwise). | `CSRFProtect` (`X-CSRFToken`). | `[a-z0-9_]{3,32}`. | `30 per hour` shared (`phonebook_write`) | Logs `contact_accepted`; emits `contacts_changed` to pair only. |
| `DELETE /api/contacts/<username>` | `api.py:125` | `@login_required` | Deletes only `contact_between(current_user.id, peer.id)` (membership enforced). | `CSRFProtect` (`X-CSRFToken`). | `[a-z0-9_]{3,32}`. | `30 per hour` shared (`phonebook_write`) | Logs `contact_removed`; emits `contacts_changed` to pair only. |

### Socket.IO Events (`events.py`, `app.py:82-94`)

*Transport & Origin Controls:* `cors_allowed_origins=["https://localhost:5000", "https://127.0.0.1:5000"]` (`app.py:84`, `config.py:86`) restricts browser WebSocket/polling connections to exact app origins. `max_http_buffer_size` is bounded (~14 MiB). `handle_socket_error` (`events.py:372-377`) rolls back the DB session, logs only `audit_event("server_error")`, and returns `{"ok": False, "error": "server error"}`.

| Event | Direction | Auth & Session Revocation | Ownership / Authz | Validation & Quotas | Rate Limit | Logging |
| --- | --- | --- | --- | --- | --- | --- |
| `connect` | client -> server | Refuses (`return False`) if `not current_user.is_authenticated` (`events.py:217-219`). | Joins `user:<current_user.id>`; replays max 200 rows where `recipient_id == current_user.id` AND `sender_id IN approved_peer_ids(current_user.id)` (`events.py:226-230`). | N/A | None | No payload logged. |
| `disconnect` | client -> server | Checks `current_user.is_authenticated` (`events.py:237`). | Removes only `request.sid` from `_connected_users[current_user.id]`. | N/A | None | None. |
| `send_message` | client -> server | Checks `current_user.is_authenticated` AND `request.sid in _connected_users[current_user.id]` (`events.py:268,296`) to block post-logout sockets. | `sender` must equal `current_user.username`; `is_approved(current_user.id, recipient.id)` required (`events.py:301`); self-messaging blocked (`contacts.py:15`). | `_validate_envelope`: exact keys per `kind`, `v==1`, `ts` integer bounds, exact `eph`/`sig`/`iv` lengths, strict canonical base64, size caps, read-only `scan_png`/`scan_wav` for stego carriers. `MAX_PENDING_PER_PAIR=100`; `MAX_PENDING_BYTES_PER_PAIR` checked for `_ATTACH_KINDS` only (gap `AUD-06`). | 30/min general + 5/min for `stego`, `audio_stego`, `attach_image`, `attach_audio` (`events.py:271-281`). | `reject_message` logs allowlisted reason only; `SQLAlchemyError` caught with no traceback/payload logged. |
| `ack_message` | client -> server | Checks `current_user.is_authenticated` AND `request.sid in _connected_users[current_user.id]` (`events.py:349,354`). | `PendingMessage.query.filter_by(id=data["id"], recipient_id=current_user.id).delete()` (`events.py:357-358`): user A cannot delete user B's rows. | `set(data) == {"id"}`, `type(data["id"]) is int` (rejects `bool`), `0 < id <= 2^53 - 1`. | None | No payload logged. |
| `message` / `contacts_changed` | server -> client | Emitted only to `request.sid` or `user:<id>` room (`events.py:231,342`, `api.py:53`). | Never broadcast globally. | N/A | N/A | None. |

---

## 4. Front-End Sink & Storage Review

### Exact Commands Used & Results

1. **DOM sinks, `Math.random`, `target=`, `localStorage`, `sessionStorage`:**
   ```powershell
   git grep -n -E "innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\(|new Function|Math\.random|target\s*=|localStorage|sessionStorage" -- "static/js/*" "templates/*" ":!static/js/vendor/*"
   ```
   **Result:**
   - `static/js/attachments.js:10`: comment only (`never persisted to IndexedDB/localStorage/sessionStorage`).
   - `static/js/audio_chat.js:627`: `actionsEl.innerHTML = "";` (empty-string reset; tracked as Info finding `AUD-10`).
   - `static/js/navigation.js:9,20,26`: `localStorage` stores only `"stegchat.sidebar.collapsed"` (`"true"`/`"false"`), never plaintext or keys.
   - Zero matches for `outerHTML`, `document.write`, `insertAdjacentHTML`, `eval(`, `new Function`, `Math.random`, `target=`, or `sessionStorage`.

2. **Inline scripts, inline styles, and inline `on*=` handlers:**
   ```powershell
   git grep -n -E "<script|style=|on(click|load|error|submit|change|input|keyup|keydown|focus|blur|mouseover)\s*=" -- "templates/*" "static/js/*" ":!static/js/vendor/*"
   ```
   **Result:**
   - Templates load only external scripts (`<script src="...">` / `<script type="module" src="...">`) in `audio_stego.html:153-154`, `chat.html:64-65`, `stego.html:30`, `stego_lab.html:51`, `workspace.html:38`. Zero inline `<script>` blocks, zero `style=` attributes, and zero inline HTML `on*=` attributes.
   - `static/js/keystore.js:40,43,57` uses standard IndexedDB DOM event properties (`db.onversionchange`, `request.onerror`, `tx.onerror`).

3. **IndexedDB & download links check:**
   ```powershell
   git grep -n -E "indexedDB|localStorage|sessionStorage|createObjectURL" -- "static/js/*" ":!static/js/vendor/*"
   git grep -n -E "target=|rel=" -- "templates/*" "static/js/*" ":!static/js/vendor/*"
   ```
   **Result:**
   - `static/js/keystore.js` opens IndexedDB `e2ee-chat` with stores `identity` (non-extractable keys), `contacts` (TOFU fingerprints), and `seen` (SHA-256 of accepted signatures). No plaintext messages or attachments are persisted.
   - No `target="_blank"` links exist in `templates/` or `static/js/`.

---

## 5. Repository Hygiene & Git History Secret Check

1. **Currently tracked sensitive paths check:**
   ```powershell
   git ls-files .env certs instance logs "*.db" "*.pem" "*.key" "*.log"
   ```
   **Result:** 0 tracked files (empty output). `.gitignore` excludes `.env`, `certs/`, `*.pem`, `*.key`, `*.p12`, `instance/`, `public/`, `*.db`, `*.sqlite`, `*.sqlite3`, `logs/`, and `*.log`.

2. **`.env.example` check:**
   ```powershell
   git grep -n -E "password|secret|token|key" -- ".env.example" "pyproject.toml" "wsgi.py"
   ```
   **Result:** `.env.example` contains only `SECRET_KEY=replace-with-a-long-random-hex-string` and example config paths (`SSL_KEY=certs/localhost-key.pem`). No real secrets.

3. **Git history secret & sensitive-path scan:**
   ```powershell
   git log --all -m --full-history --name-status --oneline -- .env certs instance logs "*.db" "*.pem" "*.key" "*.p12" "*.log"
   git log --all -G 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|SECRET_KEY\s*=\s*[0-9a-fA-F]{16,}' --oneline
   ```
   **Result:**
   - `dc6ce9c Add files via upload` added `.env` (`A .env`), which contained a hex `SECRET_KEY` (value intentionally omitted).
   - `521c010 (from dc6ce9c) Reconcile uploaded main with project history` deleted `.env` (`D .env`).
   - Zero commits in history contain `certs/`, `instance/`, `logs/`, `*.db`, `*.pem`, `*.key`, `*.p12`, `*.log`, or PEM private keys.
   - Tracked as finding `AUD-05`.

---

## 6. Findings Table

| ID | Title | Severity | Evidence | Proposed Fix | Effort |
| --- | --- | --- | --- | --- | --- |
| **AUD-01** | Missing `Cross-Origin-Opener-Policy: same-origin` header | **Medium** | Absent in `curl.exe -skI` output for `/`, `/login`, `/static/css/style.css`, `/api/me`; not configured in `app.py:41-50`. | Add `Cross-Origin-Opener-Policy: same-origin` via `@app.after_request` in `app.py`. | Low |
| **AUD-02** | `Permissions-Policy` does not disable `camera`, `geolocation`, `payment` | **Medium** | Live headers show only `Permissions-Policy: browsing-topics=()`. `static/js/audio_chat.js:247` calls `getUserMedia({ audio: true })`, so `microphone` is used by the app. | Set `Permissions-Policy: camera=(), geolocation=(), payment=(), microphone=(self)` in `app.py` (keeps audio stego recording functional). | Low |
| **AUD-03** | Missing `Cache-Control: no-store` on authenticated HTML and most `/api/*` JSON routes | **Medium** | Absent in live `curl.exe -skI` for `/login` and `/api/me`; in source only `GET /api/contacts` (`api.py:72`) sets it (`GET /chat`, `/stego*`, `/api/me`, `/api/keys`, `/api/users/<username>/keys` omit it). | Add `@app.after_request` in `app.py` setting `Cache-Control: no-store` on `/api/*` and authenticated HTML responses (excluding `/static/`). | Low |
| **AUD-04** | SQLite foreign keys are not enforced (`PRAGMA foreign_keys = ON` missing) [F2] | **Medium** | `extensions.py:20-30` sets only `PRAGMA secure_delete = ON`; `models.py:61-62,102-104` foreign keys are unenforced. | Add `cursor.execute("PRAGMA foreign_keys = ON")` in `extensions.py` and verify `cleanup.py` and full test suite (Part B). | Low |
| **AUD-05** | `.env` with `SECRET_KEY` present in git history (`dc6ce9c`) | **Medium** | `git log --all -m --full-history --name-status` shows `A .env` in `dc6ce9c` (`D .env` in `521c010`). Untracked in `HEAD`, but reachable in git history. | Rotate `SECRET_KEY` in local/deployed `.env` if derived from `dc6ce9c`; rewrite git history (`git filter-repo`) before sharing/publishing the repo. | Low–Medium |
| **AUD-06** | `MAX_PENDING_BYTES_PER_PAIR` quota excludes `stego` and `audio_stego` carriers [F3] | **Medium** | `events.py:307-322` sums `PendingMessage.ciphertext` only for `_ATTACH_KINDS` (`attach_image`, `attach_audio`), letting an approved peer queue 100 `audio_stego` rows (~1.4 GB base64). | Include `stego` and `audio_stego` in a per-pair queued byte quota (or add a documented cap covering all heavy kinds) after checking existing tests. | Low |
| **AUD-07** | Unbounded password length with global `_login_lock` during Argon2id hashing | **Low** | `auth.py:118-124,146` have no `max` length on `password`; `config.py:123-131` allows ~14 MiB bodies; `auth.py:73-82` holds global `_login_lock` while hashing. | Cap password length (e.g., `max=256` on `RegisterForm` and `LoginForm`) and consider per-username locking. | Low |
| **AUD-08** | `LoginForm.username` regex fails before generic auth error | **Low** | `auth.py:144-145` + `templates/login.html:22-24` render field validation errors (`Invalid input.`) instead of `"Invalid username or password."` and skip `_DUMMY_HASH` when non-`[A-Za-z0-9_]{3,32}` input is submitted (relevant to Part B check B3). | Validate username format silently inside `login()` (running `_DUMMY_HASH` and flashing `"Invalid username or password."`) while keeping `RegisterForm` strict. | Low |
| **AUD-09** | `GET /api/me` lacks an explicit rate limit | **Low** | `api.py:198-206` has `@login_required` without `@limiter.limit(...)`. | Add `@limiter.limit("60 per minute")` (consistent with `GET /api/contacts`). | Low |
| **AUD-10** | `actionsEl.innerHTML = ""` in `static/js/audio_chat.js:627` | **Info** | `git grep` caught `innerHTML = ""` at `static/js/audio_chat.js:627` (constant empty clear, non-exploitable, but violates strict Rule 7 wording). | Replace with `actionsEl.replaceChildren();`. | Trivial |
| **AUD-11** | `wsgi.py` / `prepare_vercel.py` deployment config outside local SQLite scope (*needs confirmation*) | **Info** | `wsgi.py:10-33` sets `ENABLE_BACKGROUND_CLEANUP = False` and requires `postgresql+psycopg://`; expired messages would not auto-delete without external cron. | *Needs confirmation:* confirm whether `wsgi.py`/`prepare_vercel.py` are used; if Vercel is used, schedule periodic `delete_expired_messages()`. | Low |
| **AUD-12** | In-memory rate limits reset on restart [F5]; `pip-audit` pending approval [F6] | **Info** | `extensions.py:44` (`memory://`), `events.py:49`; `pip_audit==2.10.1` in `requirements.txt:40`. | Document in-memory limiter limits in Step 15C docs (per spec); request approval to run `pip-audit` in Part C if desired. | Low |
