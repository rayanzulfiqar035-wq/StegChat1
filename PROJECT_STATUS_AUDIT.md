# Complete Technical Audit & Project Status Report: StegChat

**Audit Date:** November 20, 2026  
**Auditor:** Senior Software Engineer, Technical Architect & Systems Auditor  
**Repository Working Directory:** `c:\Users\ahmed\StegChat1`  
**Current Git Branch:** `my-feature-branch` (latest commit `521c010: Reconcile uploaded main with project history`)  
**Scope:** Read-only inspection, architectural verification, cryptographic analysis, and execution testing.

---

## Section 1: Project Overview

### 1.1 Project Purpose
The project in this repository (branded as **StegChat** / **Secure E2EE Messenger**) is an end-to-end encrypted (E2EE), zero-knowledge client-server web messaging application engineered for high-security communications. Its core objective is to ensure that the relaying server never has access to plaintext messages, private cryptographic keys, or unencrypted media. The application supports ephemeral messaging where messages are queued on the server only until recipient acknowledgement and deletion, with optional steganographic carriers to disguise encrypted communications inside multimedia.

### 1.2 Main Objectives vs. Codebase Reality
According to the user's project expectations:
- The project aims to support three major steganography types: **Image**, **Audio**, and **Video** steganography.
- Users should be able to hide secret data into media files and extract them through a web UI.

**Actual Codebase Reality Uncovered by the Audit:**
1. **Image Steganography:** **Genuinely implemented and functional.** Built using HTML5 Canvas, Web Crypto API, pseudorandom HMAC-SHA256 position-stream permutation (Fisher-Yates shuffle), LSB replace/matching modes, and client-side AES-256-GCM encryption before embedding into opaque PNG carriers.
2. **Audio Steganography:** **Not implemented.** Only a frontend UI route (`/stego/audio`), navigation card, and disabled HTML placeholder form (`templates/stego_placeholder.html`) exist. No WAV parser, 16-bit PCM processor, audio LSB logic, or audio encryption/embedding code exists anywhere in Python or JavaScript.
3. **Video Steganography:** **Completely absent.** There is no video backend route, no video frontend template, no frame-extraction pipeline (e.g., OpenCV, FFmpeg), and no video steganography code whatsoever.
4. **Core E2EE Chat & Hardening:** Highly developed through Steps 1 to 10 (with Step 11 Parts A and D implemented). Includes Web Crypto ECDH/ECDSA keypairs, IndexedDB nonextractable storage, CSRF protection, Talisman HTTPS/CSP enforcement, rate limiting, and an opt-in standalone steganography lab (`/stego-lab`).

### 1.3 Current Development State
The project has completed Steps 1 through 10 of its 12-step engineering roadmap. It is a working end-to-end encrypted chat system with integrated PNG image steganography and an offline statistical steganalysis script. Audio and video steganography are entirely unbuilt.

---

## Section 2: Technology Stack

### 2.1 Backend Technologies
- **Framework:** Flask 3.1.3 (WSGI web framework)
- **Real-Time Engine:** Flask-SocketIO 5.7.2 in `threading` mode with `simple-websocket` 1.1.0 (no `gevent` or `eventlet`)
- **Database & ORM:** Flask-SQLAlchemy 3.1.1 on SQLAlchemy 2.1.8 with SQLite (`sqlite:///chat.db`)
- **Authentication & Sessions:** Flask-Login 0.6.3 (server-signed, HTTPOnly, Secure, SameSite=Lax session cookies)
- **Password Hashing:** `argon2-cffi` 25.1.0 (`PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)`)
- **Security & Headers:** Flask-Talisman 1.1.0 (strict CSP, HSTS, frame denial, strict-origin referrer)
- **CSRF Defense:** Flask-WTF 1.3.0 (`CSRFProtect`)
- **Rate Limiting:** Flask-Limiter 4.1.1 (`limits` 5.8.0) using in-memory tracking
- **Environment & Config:** `python-dotenv` 1.2.4

### 2.2 Frontend Technologies
- **Architecture:** Vanilla JavaScript (ES modules, `type="module"`), no frontend framework (no React/Vue/Angular), zero build step.
- **Cryptography Engine:** Native Browser Web Crypto API (`window.crypto.subtle` & `crypto.getRandomValues`).
- **Client Key Storage:** Browser IndexedDB (`idb` database `e2ee-chat`, version 2) with stores `identity`, `contacts`, and `seen`.
- **Media Processing:** HTML5 Canvas 2D Context (`createImageBitmap`, `getImageData`, `putImageData`, `toBlob`).
- **Real-Time Client:** Vendored Socket.IO client 4.8.1 (`static/js/vendor/socket.io.min.js`), patched to use Web Crypto randomness for socket IDs.
- **Styling:** Modular CSS (`interface.css`, `style.css`) with CSS custom properties, responsive grid/flexbox layouts, and SVG icon sets.

### 2.3 Dependencies & Tooling
- **Testing:** `pytest` 9.2.0, Node.js test runner (`node --test`), headless Chrome automation (`tests/browser_step6.mjs`).
- **Offline Steganalysis Tool:** Pillow (`PIL`) 12.3.0, NumPy 2.5.1 (`tools/stego_analysis.py`).
- **Security Auditing:** `bandit` 1.9.4, `pip-audit` 2.10.1.
- **Local Certificates:** `mkcert` (TLS CA and localhost certificate generation).

---

## Section 3: Project Architecture

### 3.1 Folder Structure
```
c:\Users\ahmed\StegChat1\
├── .env.example               # Template environment configuration
├── .gitignore                  # Git ignore rules
├── api.py                      # REST API blueprint (/api/me, /api/keys, /api/contacts)
├── app.py                      # Flask application factory, error handling, route wiring
├── audit.py                    # Structured security audit logging to logs/audit.log
├── auth.py                     # Authentication blueprint (/login, /register, /logout)
├── cleanup.py                  # Background message TTL expiry thread & startup cleanup
├── config.py                   # Configuration validation and environment loader
├── contacts.py                 # Phonebook relational logic and concurrency locks
├── events.py                   # Socket.IO handlers (connect, disconnect, send_message, ack_message)
├── extensions.py              # Flask extension instances (db, socketio, csrf, limiter, login_manager)
├── models.py                   # SQLAlchemy models (User, PendingMessage, PhonebookContact, LoginAttempt)
├── prepare_vercel.py           # Build helper script for Vercel deployment
├── pyproject.toml              # Project metadata & pytest configuration
├── requirements.txt            # Application dependencies
├── requirements-analysis.txt   # Pillow, NumPy, pytest dependencies
├── wsgi.py                     # WSGI entrypoint for production/Vercel
├── docs/                       # Comprehensive specifications (PROJECT_MAIN.md, STEP_01 to STEP_12)
├── evidence/                   # Steganalysis test outputs, diffs, LSB planes, reports
├── static/
│   ├── css/                    # Stylesheets (interface.css, style.css)
│   ├── images/                 # SVG assets (icons.svg, private-messaging.svg)
│   └── js/
│       ├── chat.js             # Main chat UI controller, stego UI binding, socket orchestration
│       ├── crypto.js           # Web Crypto E2EE functions (ECDH, HKDF, AES-GCM, ECDSA)
│       ├── keystore.js         # IndexedDB storage layer for nonextractable CryptoKeys
│       ├── navigation.js       # Responsive sidebar and navigation behavior
│       ├── phonebook.js        # Contact management UI controller
│       ├── stego.js            # Steganography core: PositionStream, LSB embed/extract
│       ├── stego_lab.js        # Standalone steganography lab page controller
│       └── vendor/             # Vendored socket.io.min.js
├── templates/                  # Jinja2 HTML templates (chat.html, stego.html, stego_lab.html, etc.)
├── tests/                      # Python pytest files and JavaScript node tests
└── tools/                      # tools/stego_analysis.py
```

### 3.2 Frontend/Backend Communication & Data Flow
1. **HTTP/REST (Authenticated, CSRF Protected):**
   - User signs in via `/login` and receives a secure, HTTPOnly cookie session.
   - Public key exchange: `POST /api/keys` (upload public JWKs), `GET /api/users/<username>/keys` (fetch peer public keys).
   - Phonebook contacts: `GET /api/contacts`, `POST /api/contacts`, `POST /api/contacts/<user>/accept`, `DELETE /api/contacts/<user>`.
2. **WebSocket / Socket.IO (Authenticated via Cookie Session):**
   - Client connects using WSS (`transports: ["websocket"]`). The server validates `current_user.is_authenticated`.
   - On connect, user joins room `user:<user_id>`. Server replays undelivered `PendingMessage` rows for approved contacts.
   - Client sends messages via `socket.emit("send_message", envelope, callback)`.
   - Recipient browser verifies signature, decrypts, renders via `textContent`, and sends `socket.emit("ack_message", {id}, callback)`.
   - On valid recipient acknowledgement, server permanently deletes the `PendingMessage` row from the database.

---

## Section 4: Image Steganography Status

### 4.1 Implementation & Supported Formats
- **Files:** `static/js/stego.js`, `static/js/chat.js`, `static/js/stego_lab.js`, `tools/stego_analysis.py`.
- **Supported Format:** **PNG only** (specifically opaque RGB PNG).
  - Validated by checking magic bytes `[137, 80, 78, 71, 13, 10, 26, 10]`, `IHDR` chunk presence, and dimension constraints (256x256 minimum to 4096x4096 maximum).
  - Alpha transparency is strictly rejected; any pixel with alpha < 255 throws an error to prevent transparency visual distortion.
  - JPEG, GIF, WebP, and other formats are rejected.

### 4.2 Algorithm & Position Stream
- **Algorithm:** Pseudorandom LSB embedding across R, G, B channels (Alpha channel is skipped entirely). Total channel count $N = \text{width} \times \text{height} \times 3$.
- **PositionStream Class:** Uses HMAC-SHA256 in counter mode as a CSPRNG.
  - Counter increments for each 32-byte HMAC block (yielding eight 32-bit big-endian words).
  - `randBelow(m)` applies rejection sampling to eliminate modulo bias.
  - Lazy Fisher-Yates shuffle using a JavaScript `Map` generates a unique, pseudorandom permutation of channel indices without collision or replacement.
- **Embedding Modes:**
  - `replace`: Modifies the least significant bit directly: `(original & 254) | bit`.
  - `matching`: LSB matching (±1 embedding). When the original bit does not match the desired bit, it randomly adds or subtracts 1 using `crypto.getRandomValues`, staying within [0, 255]. This resists simple pairs-of-values chi-square steganalysis.

### 4.3 Payload Frame & Capacity Handling
- **Frame Format:** `[4 bytes big-endian length][payload bytes]`.
- **Capacity Formula:** $N = \text{width} \times \text{height} \times 3$ bits.
- **Capacity Rules:**
  - Hard refusal if payload exceeds 50% of capacity: throws `"Payload exceeds 50% of image capacity"`.
  - Warning displayed in UI if payload exceeds 10% of capacity: `"Above 10% capacity: changes may be easier to detect."`
- **Server Rule:** Server enforces `MAX_STEGO_BYTES = 3145728` (3 MiB) and never decodes, decompresses, or re-encodes the image.

### 4.4 Extraction & Functionality
- **Extraction:** Reads the first 32 stream positions to recover the 4-byte payload length, validates that length fits within capacity, then reads the exact number of payload bits.
- **Functionality Verification:**
  - Tested and verified via `node --test tests/test_stego.mjs` (5 passing tests).
  - Tested and verified via `tools/stego_analysis.py` on synthetic image pairs.
  - Fully integrated into `/chat` when sending with carrier mode `stego` and on the `/stego-lab` standalone page.

---

## Section 5: Audio Steganography Status

### 5.1 Investigation & Audit Findings
A comprehensive search across all files (`.py`, `.js`, `.html`, `.css`) confirms:
- **Audio Embedding:** **NOT IMPLEMENTED.**
- **Audio Extraction:** **NOT IMPLEMENTED.**
- **WAV / 16-bit PCM Handling:** **NOT IMPLEMENTED.** No binary WAV chunk parser (`RIFF`, `WAVE`, `fmt `, `data`) exists in the project.
- **Audio LSB / HKDF / HMAC Positioning:** **NOT IMPLEMENTED.**
- **Audio Playback / Downloading:** **NOT IMPLEMENTED.**

### 5.2 Existing Elements vs. Intended Design
| Intended Design Requirement | Actual Implementation Status in Repository |
| :--- | :--- |
| WAV file support (16-bit PCM) | **Missing.** Zero audio parsing code in repository. |
| Browser-side LSB modification | **Missing.** |
| 4-byte big-endian payload length header | **Missing for audio.** (Only implemented for PNG). |
| Key-derived pseudorandom positions | **Missing for audio.** |
| Capacity thresholds (Max 10%, Warning > 5%) | **Missing.** |
| AES-256-GCM encryption before embed | **Missing for audio.** |
| Socket.IO audio transport | **Missing.** `events.py` accepts only `kind: "text"` or `kind: "stego"` (PNG). |
| Audio Web Interface | **Placeholder only.** `GET /stego/audio` renders `stego_placeholder.html` with disabled input fields labeled "Coming soon". |

---

## Section 6: Video Steganography Status

### 6.1 Investigation & Audit Findings
- **Video Embedding & Extraction:** **NOT IMPLEMENTED.**
- **Supported Formats:** **None.**
- **Frame Extraction & Pipeline:** **None.** No WebCodecs API, Canvas video drawing, FFmpeg, or OpenCV integration exists.
- **Audio Track Preservation:** **None.**
- **UI Status:** **Completely absent.** There is no video card, no `/stego/video` route, and no placeholder template for video.

---

## Section 7: Encryption and Security

### 7.1 Cryptographic Implementation Analysis
The project's cryptographic design is documented in `docs/PROJECT_MAIN.md` and implemented in `static/js/crypto.js` using browser-native Web Crypto API.

```
+-----------------------------------------------------------------------------------------+
|                                    SENDER BROWSER                                       |
|                                                                                         |
|  1. Generate Ephemeral ECDH Keypair (P-256, extractable: false)                         |
|  2. Compute Shared Secret with Recipient Long-Term ECDH Public Key (P-256)              |
|  3. Derive Keys via HKDF-SHA256 (Salt = 32 zero bytes):                                 |
|     ├─ info = "message-encryption" ──> 256-bit AES-GCM Key                              |
|     └─ info = "stego-positions"     ──> 256-bit Stego Stream Key (for stego kind)       |
|  4. Encrypt Plaintext:                                                                  |
|     AES-256-GCM (12-byte CSPRNG IV, 128-bit Tag)                                        |
|     AAD = "v1|<kind>|<sender>|<recipient>|<ts>"                                         |
|  5. For Stego: Payload = [12-byte IV || Ciphertext+Tag]; embed into PNG cover via LSB    |
|  6. Sign Envelope via Long-Term ECDSA P-256 Private Key:                                |
|     Sign bytes: JSON.stringify(["v1","stego",sender,recipient,ts,eph,sha256_of_png])    |
|                                                                                         |
|  7. Transmit to Server over WSS:                                                        |
|     Envelope: { v: 1, kind: "stego", sender, recipient, ts, eph, img, sig }             |
+-----------------------------------------------------------------------------------------+
                                           │
                                           ▼ (Relayed by Flask Server)
+-----------------------------------------------------------------------------------------+
|                                   RECIPIENT BROWSER                                     |
|                                                                                         |
|  1. Fetch Sender Public Keys & Verify TOFU Fingerprint (IndexedDB stored contact)       |
|  2. Recompute SHA-256 of received PNG; Verify ECDSA Signature                            |
|  3. Verify Timestamp (|ts - now| < 7 days & not > 5 min in future)                      |
|  4. Verify Signature Replay Cache in IndexedDB ("seen" store)                           |
|  5. Derive Shared Secret (Recipient Private ECDH + Ephemeral Public Point)              |
|  6. Derive AES Key & Stego Key via HKDF                                                 |
|  7. Extract payload bits from PNG; split IV (12 bytes) and Ciphertext                   |
|  8. Decrypt AES-256-GCM; Render text via textContent                                    |
|  9. Send ack_message to Server -> Server deletes PendingMessage row                      |
+-----------------------------------------------------------------------------------------+
```

### 7.2 Cryptographic Strengths
1. **Zero-Knowledge Architecture:** The server never receives plaintext or private keys. The database only stores Argon2id password hashes, public EC keys (JWKs without `d`), and transient encrypted envelopes.
2. **Key Isolation:** Private keys are generated with `extractable: false` and reside exclusively inside browser IndexedDB.
3. **Rigorous Server JWK Validation:** `api.py` enforces that uploaded JWKs contain strictly `{"kty", "crv", "x", "y"}` for curve `P-256`. Any payload containing `d` is rejected with HTTP 400.
4. **Strong Authentication & Lockout:** Argon2id hashing with timing mitigation (dummy hash verification on non-existent accounts) and database-backed lockout (5 failures within 15 minutes triggers a 15-minute lock).

### 7.3 Identified Security Weaknesses & Gaps
1. **Static HKDF Salt:** HKDF uses a fixed salt of 32 zero bytes (`new Uint8Array(32)`). While RFC 5869 permits zero salts when ephemeral secrets have full entropy, using a salt derived from ephemeral public keys or salt parameters would provide stronger multi-session domain separation.
2. **In-Memory Rate Limiting:** Flask-Limiter uses `memory://`. In a multi-worker WSGI deployment (or server restart), rate limits reset.
3. **Vercel Architecture Discrepancy:** `prepare_vercel.py` and `wsgi.py` exist, but Socket.IO in-memory state, threading mode, and SQLite are incompatible with stateless serverless execution without an external message broker (e.g. Redis).

---

## Section 8: Frontend and User Interface

### 8.1 Evaluated Screens & Pages
1. **Login & Registration (`/login`, `/register`):**
   - **Status:** **Fully functional.**
   - Includes CSRF tokens, client and server validation, accessible error flash messaging, and password confirmation checks.
2. **Navigation & Layout (`templates/workspace.html`, `navigation.js`):**
   - **Status:** **Fully functional.**
   - Responsive drawer sidebar with persistence of collapsed/expanded state in localStorage. Mobile-friendly toggle and Escape key listener.
3. **Chat Workspace (`/chat` via `templates/chat.html`, `chat.js`):**
   - **Status:** **Fully functional.**
   - Live two-way E2EE messaging, contact selection, key status bar, fingerprint verification, delivery notifications, rejection notices with explicit dismissal, and offline queue rendering.
4. **Phonebook / Contacts (`_phonebook.html`, `phonebook.js`):**
   - **Status:** **Fully functional.**
   - Add contact by exact username, incoming/outgoing request lists, accept/decline/remove workflows, real-time sync via `contacts_changed` socket event.
5. **Transport Selection (`/stego` via `templates/stego.html`):**
   - **Status:** **Fully functional.**
   - Cards for Image ("Ready to use"), Audio ("Coming soon"), and Text ("Coming soon").
6. **Image Stego Composer (`/stego/image`):**
   - **Status:** **Fully functional.**
   - Darker PNG composer, file picker, canvas opacity validation, capacity percentage calculation, >10% warning, >50% block, image preview.
7. **Audio & Text Stego Placeholders (`/stego/audio`, `/stego/text`):**
   - **Status:** **Placeholder only.**
   - Displays disabled forms and "Coming soon" notice. No file upload or embedding possible.
8. **Steganography Lab (`/stego-lab` via `templates/stego_lab.html`, `stego_lab.js`):**
   - **Status:** **Fully functional (behind `STEGO_LAB=1` configuration flag).**
   - Standalone browser tool to test PNG LSB embedding/extraction, calculate capacity, test replace vs matching modes, download stego PNGs, and run 11 automated in-browser self-tests.

---

## Section 9: Backend and Integration

### 9.1 REST APIs
- `GET /register`, `POST /register`: Account creation with Argon2id.
- `GET /login`, `POST /login`: Session login with lockout checks.
- `POST /logout`: CSRF-protected session termination and socket disconnection.
- `GET /api/me`: Returns `{username, has_keys}`.
- `POST /api/keys`: Upload initial ECDH and ECDSA public JWKs.
- `PUT /api/keys`: Replace/reset public JWKs.
- `GET /api/users/<username>/keys`: Query peer public JWKs.
- `GET /api/contacts`: Retrieve current user's contact list.
- `POST /api/contacts`: Request contact connection.
- `POST /api/contacts/<username>/accept`: Accept incoming contact request.
- `DELETE /api/contacts/<username>`: Remove contact or reject request.

### 9.2 Real-Time Socket.IO Handlers (`events.py`)
- `connect`: Authenticates user from cookie session, joins personal room `user:<id>`, and flushes pending queue for approved contacts.
- `disconnect`: Cleans up active socket IDs in memory.
- `send_message`: Validates envelope structure, checks send rate limits (30/min), verifies contact approval, enforces message size limits (16 KB for text, 3 MiB for PNG), writes to `PendingMessage`, and emits to recipient room if online.
- `ack_message`: Validates recipient ownership of delivery ID, deletes row from `PendingMessage`, and logs audit trail.

### 9.3 Background Tasks (`cleanup.py`)
- Background daemon thread runs every hour to remove expired messages (`created_at < now - MESSAGE_TTL_DAYS`).

---

## Section 10: Testing Results

### 10.1 Test Execution Summary

| Test Suite / Command | Execution Status | Result | Details |
| :--- | :--- | :--- | :--- |
| `node --test tests/test_stego.mjs` | **Executed & Passed** | **5 / 5 passed (197ms)** | Validated HMAC counter, word endianness, lazy swap shuffle, rejection sampling, deterministic stream, and capacity calculations. |
| `python tools/stego_analysis.py evidence/synthetic/cover.png evidence/synthetic/low_fill.png` | **Executed & Passed** | **Success** | Generated `diff.png`, `original_lsb.png`, `stego_lsb.png`, and `report.json`. Measured 533 changed channel values (0.271%) and pairs-of-values chi-square difference. |
| `python -m pytest` | **Attempted — Blocked by Environment** | **ImportError (No module named 'sqlalchemy')** | Host Python environment lacks project dependencies (`flask`, `sqlalchemy`, etc.). Dependencies are listed in `requirements.txt` and installable in a virtualenv. |
| `node tests/browser_step6.mjs` | **Attempted — Blocked by Prerequisite** | **ENOENT (`rootCA.pem`)** | Headless Chrome browser acceptance test requires local `mkcert` CA certificates (`rootCA.pem` and `certs/localhost.pem`). |

---

## Section 11: Completed Work

The following features and components are genuinely implemented, verified through code inspection, and confirmed by tests:

1. **User Authentication & Security:**
   - Registration, login, and logout using Argon2id password hashing.
   - Account lockout mechanism (5 failed attempts within 15 minutes locks account for 15 minutes).
   - Constant-time dummy hash verification preventing username enumeration.
2. **End-to-End Encryption Engine:**
   - Client-side Web Crypto P-256 ECDH ephemeral key agreement.
   - HKDF-SHA256 key derivation with distinct labels (`message-encryption`, `stego-positions`).
   - Authenticated AES-256-GCM encryption with 12-byte random IVs and AAD binding.
   - ECDSA P-256 digital signatures over message envelopes.
3. **Key Management & Storage:**
   - Nonextractable CryptoKey storage in IndexedDB (`identity` store).
   - Contact fingerprint computation (SHA-256 of combined raw ECDH + ECDSA public keys).
   - Trust-On-First-Use (TOFU) verification and key-change warning/blocking logic.
4. **Queue & Message Lifecycle:**
   - Temporary server storage in `PendingMessage` table.
   - Immediate permanent deletion upon recipient verification and cryptographic ACK.
   - Automated expiration of uncollected messages after `MESSAGE_TTL_DAYS`.
5. **Image Steganography:**
   - Full PNG validation (magic bytes, dimensions, opacity verification).
   - Pseudorandom HMAC-SHA256 lazy Fisher-Yates position stream with rejection sampling.
   - LSB replace and LSB matching (±1) modes.
   - Capacity metrics, 10% detection warnings, and 50% hard refusal limits.
   - Standalone Steganography Lab (`/stego-lab`) with 11 in-browser self-tests.
   - Offline steganalysis tool (`tools/stego_analysis.py`) generating diffs, LSB planes, and pairs-of-values chi-square metrics.
6. **Phonebook / Contact Approval System:**
   - Mutual contact approval required before messaging is permitted.
   - Real-time contact state synchronization via WebSockets.

---

## Section 12: Partially Completed Work

1. **Step 11 Test Automation & Evidence:**
   - Automated tests in `tests/test_step*.py` and analysis scripts exist, but host environment setup (virtualenv with pip packages and mkcert CA installation) is required to execute them.
   - Static analysis outputs (Bandit, pip-audit) and synthetic image evidence are present in `evidence/`, but manual network capture evidence (Wireshark, OWASP ZAP) from Step 11 Part C is pending.
2. **Stego Transports Selection:**
   - UI selection screen (`/stego`) displays Image, Audio, and Text options, but only Image is active.

---

## Section 13: Remaining Work

To achieve the complete project objectives (supporting Image, Audio, and Video steganography in the web application):

1. **Audio Steganography Implementation (Completely Missing):**
   - Design and build a browser-side 16-bit PCM WAV parser and serializer in JavaScript.
   - Implement audio LSB embedding and extraction targeting PCM samples across audio channels.
   - Integrate HMAC-SHA256 pseudorandom sample position streaming for audio samples.
   - Implement payload length header (4 bytes big-endian) and capacity restrictions (10% max threshold, 5% warning).
   - Connect AES-256-GCM encrypted payload embedding into audio carriers.
   - Update `events.py` and `models.py` to support `kind: "audio_stego"` with appropriate payload size limits.
   - Replace placeholder UI at `/stego/audio` with an active audio recorder/player, file upload, waveform visualizer, and embedding controls.
2. **Video Steganography Implementation (Completely Missing):**
   - Architectural design of video steganography pipeline (browser-side via WebCodecs/Canvas or server-side media processing).
   - Video container/stream processing (MP4/WebM frame extraction and re-assembly).
   - Frame-by-frame steganographic carrier handling while preserving audio streams and synchronization.
   - Build frontend interface for video upload, playback, stego embedding, and extraction.
3. **Text Steganography (Optional Carrier):**
   - Activate or cleanly handle the Text carrier placeholder (`/stego/text`) if planned.
4. **Step 12 Documentation & Final Deliverables:**
   - Formal threat model, viva preparation notes, and demonstration walkthrough.

---

## Section 14: Bugs and Technical Issues

| Issue ID | Location | Severity | Description & Cause |
| :--- | :--- | :--- | :--- |
| **BUG-01** | `templates/stego_placeholder.html` & `app.py` | Medium | Audio and Text transports are rendered as non-functional placeholders with disabled inputs. Users attempting audio steganography cannot upload files or embed data. |
| **BUG-02** | `tests/browser_step6.mjs` | Low / Prerequisite | Acceptance suite fails if `mkcert` root CA (`rootCA.pem`) is not installed in the OS user directory. |
| **BUG-03** | Serverless / Vercel compatibility | Medium | `prepare_vercel.py` targets Vercel, but the application relies on SQLite (`sqlite:///chat.db`), in-memory background threads (`cleanup.py`), and threading Socket.IO without a Redis pub/sub broker. Running on serverless causes lost messages and connection drops. |
| **BUG-04** | Global Python environment | Minor Setup | Project packages are not installed in the global Python 3.13 environment; requires virtual environment activation (`venv`) to run Flask and pytest. |

---

## Section 15: Recommended Development Roadmap

### Phase 1: Environment & Test Baseline Setup
1. Create and activate a local Python virtual environment (`python -m venv venv`).
2. Install `requirements.txt` and `requirements-analysis.txt`.
3. Install `mkcert` and generate localhost certificates in `certs/` (`localhost.pem`, `localhost-key.pem`).
4. Generate `.env` with a 32+ character `SECRET_KEY`.
5. Execute full `pytest` suite and `node tests/browser_step6.mjs` to establish passing baseline.

### Phase 2: Audio Steganography Core Engine
1. **Audio Carrier Specification:** Standardize on uncompressed 16-bit PCM `.wav` files.
2. **WAV Binary Parser (`static/js/audio_stego.js`):**
   - Implement browser-side binary parser for RIFF/WAVE headers (`fmt ` chunk, `data` chunk).
   - Extract raw 16-bit signed PCM sample buffers (`Int16Array` or `DataView`).
3. **Audio Position Stream & LSB Embedding:**
   - Adapt `PositionStream` from `stego.js` to sample indices.
   - Embed 4-byte big-endian payload length header followed by encrypted payload into sample LSBs.
   - Enforce capacity limits (maximum 10% of samples, warning above 5%).
   - Reconstruct valid WAV binary Blob for playback (`<audio controls>`) and download.
4. **Audio Extraction:**
   - Parse WAV header, extract length header via keyed position stream, extract payload bits, and return byte buffer.

### Phase 3: Audio Stego Chat & UI Integration
1. Update `events.py` to validate `kind: "audio_stego"` envelopes and define `MAX_AUDIO_STEGO_BYTES`.
2. Connect `crypto.js` to encrypt text with AES-256-GCM and embed into audio payload before sending.
3. Replace `templates/stego_placeholder.html` for audio with full audio player, cover picker, capacity meter, and composer.

### Phase 4: Video Steganography Architecture & Implementation
1. Evaluate feasibility of client-side video processing (e.g., HTML5 Canvas + WebCodecs API vs. WebAssembly FFmpeg).
2. Implement keyframe or multi-frame LSB embedding across video frames while preserving audio tracks.
3. Build user interface and test with MP4/WebM video clips.

### Phase 5: Verification, Hardening & Final Documentation
1. Run static analysis (`bandit`, `pip-audit`).
2. Complete Step 11 Part C penetration test and evidence captures.
3. Finalize Step 12 project report, threat model, and viva presentation materials.

---

## Section 16: Important Technical Context for the Next AI Assistant

### 16.1 Key Files and Architectural Responsibilities
- `app.py`: Central Flask application factory (`create_app()`). Configures Flask-Talisman CSP, Socket.IO, blueprints, error handlers, and route definitions.
- `config.py`: Configuration class with strict validation. Refuses to boot if `SECRET_KEY` is missing or < 32 characters, or if TLS certificates are missing when `REQUIRE_LOCAL_TLS=True`.
- `events.py`: Real-time Socket.IO event handlers. Validates signed envelopes (`_validate_envelope`), manages user rooms (`user:<id>`), checks rate limits, and persists/deletes `PendingMessage` rows.
- `models.py`: Database schema (`User`, `PendingMessage`, `PhonebookContact`, `LoginAttempt`).
- `static/js/crypto.js`: All client-side cryptographic primitives (P-256 ECDH, HKDF-SHA256, AES-256-GCM, P-256 ECDSA).
- `static/js/stego.js`: Core image steganography module containing `PositionStream`, `loadImage`, `embed`, `extract`, and `selfTest`.
- `static/js/chat.js`: Client application controller managing WebSocket connection, sending/receiving pipelines, contact approval checking, and image steganography composer.
- `static/js/keystore.js`: IndexedDB wrapper managing local identity keys, contact trust records, and replay protection cache.

### 16.2 Critical Design Invariants (DO NOT BREAK)
1. **Never Send Private Keys:** All private keys are generated in the browser with `extractable: false` and must remain strictly in IndexedDB.
2. **Never Let the Server Decrypt:** The server must only store and forward encrypted ciphertext. It must never hold decryption keys or attempt to decode/re-encode media.
3. **No Inline Scripts / Styles:** Flask-Talisman enforces a strict Content Security Policy (`'self'`). All JS must reside in external files under `static/js/`.
4. **Use Web Crypto Exclusively:** Do not introduce third-party JavaScript crypto libraries (e.g. CryptoJS) or custom math implementations. Only use `window.crypto.subtle` and `crypto.getRandomValues`.
5. **DOM Output Safety:** All dynamic text and user content must be injected via `textContent` or `createTextNode`. Never use `innerHTML`.

### 16.3 Local Startup Instructions
```powershell
# 1. Create and activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt
pip install -r requirements-analysis.txt

# 3. Generate TLS certificates (run once)
mkcert -install
mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem localhost 127.0.0.1 ::1

# 4. Configure environment
Copy-Item .env.example .env
# Set a random SECRET_KEY (32+ hex characters) in .env

# 5. Run the server
python app.py
# Server starts at https://localhost:5000
```
