# Steps 13 to 15: Program Context

Read this file at the start of every session for Steps 13, 14 and 15, after `PROJECT_MAIN.md` and before the step file you were given. It explains where the project stands, what we are adding, why the work is ordered this way, and what the agent must and must not do.

---

## 1. Where the project stands

StegChat is a Flask + Flask-SocketIO + SQLAlchemy (SQLite) chat application with a vanilla JavaScript front end that uses the Web Crypto API.

Already built and committed (Steps 1 to 12):

- Accounts (Argon2id), HTTPS, sessions, CSRF, CSP and security headers, rate limits, audit log.
- End-to-end encryption: ephemeral ECDH P-256, HKDF-SHA256, AES-256-GCM, ECDSA signatures. Private keys never leave the browser.
- A pending-message queue: the server stores ciphertext until the recipient acknowledges, then deletes it.
- Three steganography modes: text (zero-width characters inside a normal text message), image (LSB in a PNG, envelope kind `stego`, field `img`), and audio (LSB in a 16-bit PCM WAV, envelope kind `audio_stego`, field `audio`).
- Tests, stego analysis tooling, and a report/viva document.

What does **not** exist yet:

- Any scanning of the files users upload.
- Sending a picture or an audio clip in an ordinary (non-stego) message. Today the only files in the app are stego cover files.
- A dedicated security review after the stego features were added.

## 2. What Steps 13 to 15 add

| Step | File | Adds | Depends on |
| --- | --- | --- | --- |
| 13 | [STEP_13_file_scanning.md](./STEP_13_file_scanning.md) | Upload scanner: strict structural checks of stego carriers (PNG, WAV) and text, a WAV cover sanitizer, a server gate for carriers, browser hooks | 12 |
| 14 | [STEP_14_chat_attachments.md](./STEP_14_chat_attachments.md) | Pictures and audio in ordinary chat, end-to-end encrypted, cleaned by the sender and re-scanned by the receiver | 13 |
| 15 | [STEP_15_security_hardening.md](./STEP_15_security_hardening.md) | Security audit, SQL injection proof and database hardening, remaining fixes, final report | 14 |

Order matters: Step 14 reuses the scanner built in Step 13, and Step 15 reviews the finished system.

## 3. Facts that drive the design (do not contradict these)

1. **The server never sees plaintext.** Ordinary text and, from Step 14, ordinary attachments are encrypted in the sender's browser. The server cannot scan them. For attachments, scanning happens in the browsers only, and the **receiver's browser is the authoritative check**.
2. **The server does see stego carriers.** In stego messages the PNG or WAV travels as a visible file (the secret inside is encrypted). So the server can run read-only structural checks on carriers. It may accept or reject, never repair: the sender's signature covers the SHA-256 of the exact bytes.
3. **Never trust the sender's code.** A malicious sender can skip the browser and send raw bytes over the socket. Every client-side check is repeated where it matters (server for carriers, receiver for everything).
4. **Clean by rebuilding, not by trusting.** For files that carry no hidden payload (ordinary attachments, WAV covers), the sender's browser re-encodes the file from decoded pixels or samples, which drops metadata (such as GPS in photos), trailing bytes and smuggled chunks. The receiver then accepts only the exact canonical shapes.
5. **This is a content-validation gate, not an antivirus.** It cannot find unknown malware inside a well-formed file and cannot inspect the encrypted secret inside a stego file. Documents must say so.
6. **Database access is ORM-only today.** There is no string-built SQL. Step 15 proves this instead of adding more code.

## 4. How the agent must work (adds to PROJECT_MAIN section 2)

1. You are given one Part of one step per session. Implement only that Part. Do not read ahead or start the next Part.
2. Start by stating, in two lines, which Step and Part you are on and what is already done, so the user can confirm you have the right context.
3. Reply with a short plan (files to create or change, and anything you are unsure about). Wait for approval before editing.
4. Ask instead of guessing. If a detail is missing from the spec, ask.
5. No new libraries or external services. Browser: Web Crypto, Canvas, Web Audio only. If you think one is needed, stop and ask.
6. Never weaken or delete an existing test. A test may be changed only where the spec explicitly says so, and each change must be listed.
7. Comment security decisions with `# SECURITY:` (Python) or `// SECURITY:` (JavaScript). Mark integration points in existing front-end files with `// SCAN HOOK` or `// ATTACH HOOK`.
8. Finish by running the Part's acceptance checks, reporting each as pass or fail with the evidence, listing files changed, and stopping.
9. Never put real secrets, file contents, base64 payloads or filenames in code, logs, tests output or commits.

## 5. Contract changes across Steps 13 to 15

Each step file has its own "Contract changes" section. Prompt 0 applies all of them to `PROJECT_MAIN.md` in one approved pass. Summary:

| Area | Change | Step |
| --- | --- | --- |
| Step index (section 3) | Rows 13, 14, 15 | 13 to 15 |
| Security rules (section 7) | Rule 13: every file is validated (sender, server for carriers, receiver). Rule 14: attachments are cleaned by the sender and re-validated by the receiver before any decode or display. | 13, 14 |
| Step 10 task 10 wording | "Never decode, resize or re-encode" stays true; read-only chunk-structure checks are allowed on the server | 13 |
| Envelope kinds (section 12) | New kinds `attach_image` and `attach_audio`, same fields as `text` (`iv`, `ct`) | 14 |
| Cryptography (section 8) | Signed bytes and AES-GCM additional data for `attach_*` use the same construction as `text` with the kind string substituted | 14 |
| Configuration (section 14) | `SCAN_MAX_IMAGE_DIM`, `SCAN_MAX_IMAGE_PIXELS`, `MAX_ATTACH_IMAGE_BYTES`, `MAX_ATTACH_AUDIO_BYTES`, `MAX_PENDING_BYTES_PER_PAIR` | 13, 14 |
| Data model (section 9) | No new columns. `PendingMessage.envelope()` gains explicit handling of the new kinds | 14 |
| Socket.IO and HTTP contract | Unchanged | none |

## 6. Definition of done for the whole program

- All earlier tests and all new tests pass; no earlier test weakened.
- Every acceptance check in the three `.checks.md` files has a reported pass.
- `docs/SCANNER.md` and the security report are written and honest about limits.
- Bandit and `pip check` are clean.
- Steps 1 to 12 behaviour is unchanged (text chat, key change warnings, all three stego modes, acknowledgements, expiry).
