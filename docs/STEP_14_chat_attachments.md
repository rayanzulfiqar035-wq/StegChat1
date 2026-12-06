# Step 14: Pictures and Audio in Ordinary Chat

**Goal:** a user can attach a picture or an audio clip to an ordinary (non-stego) message. The attachment is end-to-end encrypted, cleaned by the sender's browser, delivered through the existing queue, and re-validated by the receiver's browser before anything is decoded or shown.
**Depends on:** Step 13 (scanner, `static/js/scanner.js`, canonical WAV rules).
**Read first:** [PROJECT_MAIN.md](./PROJECT_MAIN.md) sections 2, 7, 8, 9, 11, 12, 14; [STEP_13_15_CONTEXT.md](./STEP_13_15_CONTEXT.md); [STEP_13_file_scanning.md](./STEP_13_file_scanning.md).
**Checks:** [STEP_14_chat_attachments.checks.md](./STEP_14_chat_attachments.checks.md).

Parts A to E; one prompt per Part. Do not implement a later Part.

---

## Why this design

The attachment is encrypted before it leaves the sender's browser, exactly like text. So **the server cannot scan it** and must not try: it can only enforce size limits, quotas and rates on an opaque blob. Safety therefore comes from two browser-side layers:

1. **Sender cleans.** The honest client decodes the picture or audio and rebuilds a fresh file from pixels or samples. This drops EXIF (including GPS location), comments, appended data and smuggled chunks, and shrinks the file.
2. **Receiver verifies.** After verifying the signature and decrypting, the receiver's browser accepts only the exact shapes the cleaner produces (strict PNG, JPEG or canonical WAV rules). A malicious sender who bypasses the cleaner is caught here, before any decode, `blob:` URL, `<img>`, `<audio>` or download.

Put this in the report: the server is blind by design, and the receiver is the enforcement point.

## Scope decisions (approved by the team)

1. Images: PNG and JPEG inputs only. GIF, WebP, SVG, BMP, HEIC and everything else are refused (SVG can carry script). Format is decided from the file's bytes, never from the extension or the browser-reported MIME type.
2. Audio: any file the browser can decode (`decodeAudioData`) is accepted as input, up to 25 MiB. The output is always a canonical 16-bit PCM WAV, mono, 16000 Hz, at most 120 seconds. Receivers never parse MP3, M4A or OGG.
3. No filename and no caption travel with an attachment. The receiver names downloads itself.
4. Decrypted attachments live only in memory while the page is open. Do not store them in IndexedDB, localStorage or anywhere on disk (security rule 3). Reloading the page loses them, as with text today.
5. One attachment per message.
6. Stego modes are unchanged and separate.

## Contract changes

| Where | Change |
| --- | --- |
| Section 12 | New kinds `attach_image` and `attach_audio`. Fields: `v, kind, sender, recipient, ts, eph, iv, ct, sig` (the same set as `text`). `ct` is the AES-256-GCM output (ciphertext plus 16-byte tag) of the cleaned file bytes. The plaintext is the file bytes only: no header, name or caption. |
| Section 8 | Signed bytes for `attach_*`: `JSON.stringify(["v1",<kind>,sender,recipient,ts,eph,iv,ct])`. Additional data: `v1|<kind>|<sender>|<recipient>|<ts>`. Same KDF label `message-encryption` and a fresh ephemeral key per message, as for text. |
| Section 7 | Rule 14: attachments are cleaned by the sender and re-validated by the receiver before any decode or display. |
| Section 14 | `MAX_ATTACH_IMAGE_BYTES` = `3145728` (3 MiB of plaintext), `MAX_ATTACH_AUDIO_BYTES` = `4194304` (4 MiB), `MAX_PENDING_BYTES_PER_PAIR` = `20971520` (20 MiB of queued attachment ciphertext per sender-to-recipient pair) |
| Section 9 | No new column. `PendingMessage.envelope()` currently treats every kind that is not `text` or `stego` as audio stego; it must map kinds explicitly and raise on an unknown kind. |
| `audit.py` | New allowlisted reason `attachment too large` (the existing `queue_full` is reused for the byte quota) |
| Step 6 crypto functions | The existing encrypt, decrypt, sign and verify helpers are generalised to take the kind and raw bytes. Behaviour for `text` must be byte-for-byte unchanged and its tests must pass untouched. No new cryptographic primitive. |

The Socket.IO events, HTTP API and acknowledgement shapes do not change.

## Browser constants (mirror of server limits)

Defined once in `static/js/scanner.js` and exported: `ATTACH_IMAGE_MAX_EDGE = 1600`, `ATTACH_IMAGE_JPEG_QUALITY = 0.85`, `ATTACH_INPUT_MAX_BYTES = 26214400`, `ATTACH_AUDIO_MAX_SECONDS = 120`, `ATTACH_AUDIO_RATE = 16000`. A test must assert the largest possible cleaned output stays under the server limits.

## JPEG rules (`blocked`; JavaScript only, since the server cannot see attachments)

| Code | Rule |
| --- | --- |
| `jpg_bad_signature` | Does not start with `FF D8 FF` |
| `jpg_truncated` | A segment length runs past the end, or the file ends before EOI |
| `jpg_marker_not_allowed` | Any marker other than `SOI APP0 DQT SOF0 SOF1 SOF2 DHT DRI SOS RSTn EOI`, plus at most one `APP2` segment before `SOS` whose payload starts with `ICC_PROFILE\0`. This rejects `COM`, `APP1` (EXIF, XMP), non-ICC `APP2`, `APP3` to `APP15`, arithmetic-coded, lossless and hierarchical frames |
| `jpg_bad_segment` | A segment length below 2, an `APP0` segment above 64 bytes, an `APP2` ICC segment above 4096 bytes / truncated / `seq != 1` or `total != 1` / invalid ICC header (`size != profile length` or missing `acsp` at profile offset 36), or a malformed `SOF`, `SOS`, `DQT`, `DHT` or `DRI` |
| `jpg_bad_order` | `SOF` after `SOS`, more than one `SOF`, `APP2` ICC after `SOS` or more than one `APP2`, or `SOS` before any `SOF`, `DQT` or `DHT` |
| `jpg_missing_sof` / `jpg_missing_sos` | Required segment absent |
| `jpg_dimensions` | Width or height 0 or above `SCAN_MAX_IMAGE_DIM`, or area above `SCAN_MAX_IMAGE_PIXELS` |
| `jpg_trailing_data` | Any byte after the final EOI |

The agent must find out empirically what Chrome's `canvas.toBlob("image/jpeg")` emits and widen the allowlist only for something an honest cleaned file really contains (for example an ICC profile in `APP2`). Report the change and ask before applying it.

`scanAttachment(bytes, kind)` returns `{verdict, codes, mime}`: for `attach_image` it detects PNG or JPEG by magic bytes and calls `scanPng` or `scanJpeg`; for `attach_audio` it calls `scanWav`. `mime` is derived from what the scan found (`image/png`, `image/jpeg`, `audio/wav`), never from the sender.

## Server rules for the new kinds (Part B)

- Field set equals the `text` field set; `eph` and `sig` lengths as today; `iv` is exactly 16 base64 characters (12 bytes).
- `ct` is strict base64; check the encoded length against the limit **before** decoding; the decoded length must be at least 17 bytes and at most the kind's limit plus 16.
- Oversize returns `attachment too large`.
- The server does **not** try to inspect `ct`.
- Byte quota: before storing, sum the `ciphertext` lengths of this pair's queued `attach_*` rows; if adding the new one exceeds `MAX_PENDING_BYTES_PER_PAIR`, reject with `queue_full`. Keep the existing per-pair message count limit.
- Rate limit: `attach_*` kinds use the same strict bucket as stego kinds.
- Raise the Socket.IO `max_http_buffer_size` (in `app.py`) and `MAX_CONTENT_LENGTH` (in `config.py`) so they cover the largest attachment, base64-expanded, plus overhead.
- `PendingMessage.envelope()` rebuilds `iv` and `ct` for the new kinds.

## Sender pipeline (Part C images, Part D audio)

Images:

1. Read the chosen file as bytes (`File.arrayBuffer()`), refuse above `ATTACH_INPUT_MAX_BYTES`.
2. Detect PNG or JPEG by magic bytes. Run `scanPng` or `scanJpeg` on the **raw input before any decode**. Blocked means refuse with the code shown. (Reading dimensions from the header means a decompression bomb is refused before `createImageBitmap` runs.)
3. Decode with `createImageBitmap(blob, {imageOrientation: "from-image"})` so camera rotation is applied before metadata is dropped.
4. Downscale so the longest edge is at most `ATTACH_IMAGE_MAX_EDGE`. Draw to a canvas.
5. Re-encode with `canvas.toBlob`: JPEG at `ATTACH_IMAGE_JPEG_QUALITY`, or PNG when the source is PNG and has any transparent pixel. If the result is above `MAX_ATTACH_IMAGE_BYTES`, shrink by 25 percent and retry, at most 3 times, then refuse.
6. Run `scanAttachment` on the output (self-test). It must be clean.
7. Show a preview with Remove and Send. Encrypt with the generalised crypto helpers and send as `attach_image`.

Audio:

1. Read bytes, refuse above `ATTACH_INPUT_MAX_BYTES`.
2. Decode with `AudioContext.decodeAudioData` inside try/catch. Refuse on failure or when the duration exceeds `ATTACH_AUDIO_MAX_SECONDS`.
3. Mix to mono and resample to `ATTACH_AUDIO_RATE` with an `OfflineAudioContext`; convert to 16-bit PCM with clipping.
4. Build a canonical WAV with a new `buildCanonicalWav(samples, rate)` in `scanner.js` (the same 44-byte layout `sanitizeWav` produces).
5. Run `scanWav` on the output; it must be clean. Preview with a native `<audio controls>`, Remove and Send. Encrypt and send as `attach_audio`.

The decode in steps above runs on the sender's own file in the sender's own browser. That is why the receiver never has to parse a complex codec.

## Receiver pipeline (Parts C and D)

1. Existing receive order is unchanged through signature verification, timestamp, replay check and decryption (AES-GCM authenticates the bytes).
2. `// ATTACH HOOK`: run `scanAttachment(bytes, kind)` on the decrypted bytes **before** creating any `blob:` URL, `<img>`, `<audio>` or download link.
3. `blocked`: use the existing rejected-delivery path with the reason "unsafe file". Render nothing.
4. `clean`: create a `Blob` with the `mime` from the scan, create an object URL, set it as `img.src` or `audio.src` with DOM APIs (never `innerHTML`), add a Download button that saves as `image-<ts>.png|jpg` or `audio-<ts>.wav` (the receiver generates the name), and call `URL.revokeObjectURL` when the item is removed. Audio never autoplays.
5. Do not persist the decrypted bytes anywhere.

## Code layout

| File | Change |
| --- | --- |
| `static/js/scanner.js` | Add `scanJpeg`, `scanAttachment`, `buildCanonicalWav`, attach constants |
| `static/js/crypto.js` | Generalise helpers to kind plus raw bytes (text unchanged) |
| `static/js/chat.js`, `static/js/attachments.js` (new) | Attach button, preview, sender and receiver pipelines. Keep `chat.js` hooks small; put logic in `attachments.js` |
| `templates/chat.html`, `static/css/*` | Paperclip control, preview area, attachment bubbles (no inline scripts or styles; follow the CSP) |
| `events.py`, `models.py`, `app.py`, `config.py`, `audit.py`, `.env.example` | Part B items above |
| `tests/test_step14.py`, `tests/test_scanner.mjs`, `tests/test_attachments.mjs`, `tests/scan_vectors.json` | Server, scanner and pipeline tests |

---

## Tasks

### Part A: Spec, config and JPEG scanner

1. Apply this step's contract changes to `PROJECT_MAIN.md` only if Prompt 0 has not already (check first).
2. Add the three server config variables with validation and `.env.example` names.
3. Add `scanJpeg`, `scanAttachment`, `buildCanonicalWav` and the constants to `scanner.js`. Extend `tests/scan_vectors.json` with JPEG vectors (marked JavaScript-only so the Python test skips them) and add `tests/test_scanner.mjs` cases. No UI and no server code in this Part.

### Part B: Server support

Implement the "Server rules" section, add the audit reason, update `PendingMessage.envelope()`, buffer sizes and tests in `tests/test_step14.py`. Raw-socket tests send valid-looking opaque `ct` blobs (random bytes of the right length), since the server never inspects them.

### Part C: Image attachments end to end

Generalise the crypto helpers (text tests untouched), build the image sender and receiver pipelines, the attach control, preview and message bubble, and the receiver hook.

### Part D: Audio attachments end to end

Build the audio sender and receiver pipelines and UI on top of Part C.

### Part E: Tests, evidence, documentation

Browser end-to-end checks, full regression, evidence under `evidence/step14/`, and an "Attachments" section appended to `docs/SCANNER.md`.

## Must not do

- No server-side inspection or decryption attempt of attachments.
- No new library, no external service, no use of the sender's declared filename or MIME type.
- No `innerHTML`, inline script, inline handler or inline style; no `<a>` or media element created from message text; no object URL before the scan is clean.
- No plaintext attachment bytes in storage, logs or the audit log.
- Do not change stego code, `embedAudio`, text-kind behaviour or any crypto parameter.

## Security checklist

- [ ] Server accepts opaque attachments within limits and rejects everything else, without looking inside.
- [ ] The receiver scans after decryption and before any decode or display.
- [ ] A hostile sender that skips the cleaner is stopped at the receiver.
- [ ] Photo location metadata does not survive a send.
- [ ] Byte quota, rate limit and size limits hold.
- [ ] A scanner error or exception means `blocked`.

## Commits

`step 14A: jpeg scanner and attach config`, `step 14B: server attachment support`, `step 14C: image attachments`, `step 14D: audio attachments`, `step 14E: tests, evidence, docs`.
