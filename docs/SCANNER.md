# Upload Scanner & Content-Validation Gate (Step 13)

## 1. Purpose and Scope

StegChat validates steganography carrier files (`PNG` images and `WAV` audio) and chat text using strict, read-only structural and spoofing checks implemented identically in Python ([`scanner.py`](../scanner.py)) and browser JavaScript ([`static/js/scanner.js`](../static/js/scanner.js)).

Every scan returns `{verdict, codes}` where:
- `verdict` is `"clean"`, `"suspicious"`, or `"blocked"`.
- `codes` is a list of fixed reason identifiers (never filenames, file contents, or base64 payloads).

All structural parsers **fail closed**: any unexpected error or malformed length returns `"blocked"`. Every declared length is checked against the remaining byte buffer *before* reading or slicing so inputs with lengths near $2^{32}$ cannot trigger large allocations.

---

## 2. Honest Security Limits

This module is a **strict content-validation gate**, **not an antivirus**:

1. **No antivirus / malware scanning:** It does not run malware signatures, YARA rules, ClamAV, or behavioral heuristics.
2. **Cannot scan encrypted secrets or ciphertext:** On the server, `text` envelopes are AES-256-GCM ciphertext and the hidden payload inside `stego` / `audio_stego` carriers is encrypted before embedding. The server holds no decryption keys and cannot inspect the secret message.
3. **Cannot detect unknown malware or zero-days inside well-formed files:** A file that satisfies all PNG chunk rules or canonical 16-bit PCM WAV layout rules is marked `"clean"`, even if its compressed `IDAT` stream targets a previously unknown decoder bug in a browser's image library or carries arbitrary audio noise.
4. **Server never repairs or re-encodes:** The server only accepts or rejects carriers; it never strips chunks, trims trailing bytes, or decodes pixels/samples.
5. **Advisory LSB statistic is heuristic only:** `cover_lsb_suspicious` uses a pairs-of-values $\chi^2$ check on the sender side. At low payload fill or with certain cover textures it cannot reliably distinguish clean covers from embedded ones, so it is advisory only and never blocks.

---

## 3. Why the Server Only Accepts or Rejects

In StegChat, the sender's ECDSA P-256 signature covers the UTF-8 JSON array containing the SHA-256 hex digest of the **exact carrier bytes** (`img` for PNG stego, `audio` for WAV stego), alongside `sender`, `recipient`, `ts`, and `eph`.

- If the server stripped metadata chunks, trimmed trailing bytes, or re-encoded pixels/samples, the carrier's SHA-256 hash would change and the recipient's signature verification would fail.
- Inflating PNG `IDAT` streams or decoding pixel/audio data on the server would also expose the server process to parser vulnerabilities and decompression bombs.

Therefore:
- **Cleaning happens before embedding and signing in the sender's browser** (`sanitizeWav` rebuilds a canonical 44-byte WAV header + `data` samples before `embedAudio` runs).
- **The server runs read-only structural checks only** (walking chunk headers, CRCs, ordering, and arithmetic bounds) and either stores/relays the exact submitted bytes or rejects the envelope (`unsafe image` / `unsafe audio`).

---

## 4. What Is Checked Where

| Layer | Target | Checks Performed | On Failure / Warning |
| --- | --- | --- | --- |
| **Sender browser** (`chat.js`) | Raw PNG cover (before `createImageBitmap`) | `scanPng()` structural, CRC, allowlist, dimension, and arithmetic pixel-bytes checks | `blocked` disables Send; image is never decoded or previewed |
| **Sender browser** (`chat.js`) | Decoded PNG RGBA cover pixels | `lsbAdvisory(..., { kind: "png" })` pairs-of-values check | `suspicious` (`cover_lsb_suspicious`); warns and requires explicit **Send anyway** confirmation |
| **Sender browser** (`chat.js`) | Generated stego PNG (after `encryptStego`) | `scanPng()` self-test before socket emit | Fail closed; refuses to emit if output fails canonical checks |
| **Sender browser** (`audio_chat.js`) | Raw WAV cover | `scanWav()` + `sanitizeWav()` (rebuilds canonical 44-byte header + `data` samples, dropping non-audio chunks/trailing data) + `scanWav()` + `lsbAdvisory(..., { kind: "wav" })` | Invalid WAV blocked; sanitized covers notify the user; `cover_lsb_suspicious` requires **Send anyway** |
| **Sender browser** (`audio_chat.js`) | Generated stego WAV (after `encryptAudioStego`) | `scanWav()` self-test before preview/emit | Fail closed; refuses to emit if output fails canonical checks |
| **Sender browser** (`chat.js`, `audio_chat.js`, `text_stego_chat.js`) | Outgoing text, cover text, and hidden secret | `scanText(..., { stegoCarriersExpected: false })` | `suspicious` warns with codes and requires **Send anyway** confirmation (never blocks) |
| **Server** (`events.py`, `scanner.py`, `audit.py`) | `stego` (`img`) & `audio_stego` (`audio`) envelopes | Size limits (`MAX_STEGO_BYTES`, `MAX_AUDIO_STEGO_BYTES`) and magic-byte checks run first, then read-only `scan_png()` (with `SCAN_MAX_IMAGE_DIM`, `SCAN_MAX_IMAGE_PIXELS`) or `scan_wav()` | Rejects with generic `unsafe image` or `unsafe audio`; logs only allowlisted `event=message_rejected reason=unsafe image\|audio`; nothing stored or modified |
| **Server** | `text` envelopes | Envelope schema, sizes, base64, and field validation only (ciphertext is E2EE) | Server cannot scan encrypted plaintext |
| **Receiver browser** (`chat.js`, `audio_chat.js`) | Incoming `stego` / `audio_stego` carrier bytes | **After** TOFU fingerprint check, ECDSA signature verification, timestamp window, and replay check; **before** any decode, extraction, `blob:` URL, `<img>`, `<audio>`, or download link: `scanPng()` / `scanWav()` | Rejects delivery with `"unsafe file"` and dismiss button; nothing rendered, not acknowledged (protects against compromised servers or pre-Step-13 queued rows) |
| **Receiver browser** (`audio_chat.js`) | Local offline WAV extraction file picker | `scanWav()` before `parseWav()` or `URL.createObjectURL` | Blocks file before parsing or audio preview |
| **Receiver browser** (`chat.js`, `audio_chat.js`, `text_stego_chat.js`) | Decrypted plaintext (and extracted text-stego secret) | `scanText()` (`stegoCarriersExpected: true` only on outer verified `text` stego cover; `false` on extracted secret and normal/PNG/WAV text) | Renders via `textContent` with `formatBidiText()` (`[U+XXXX]` markers), zero `<a>` auto-linking, and `.scan-warning-banner` listing codes |

---

## 5. Validation Rules and Reason Codes

### PNG Rules (`verdict: "blocked"`)

Implemented identically in `scanner.py` (`scan_png`) and `static/js/scanner.js` (`scanPng`), without inflating `IDAT` or decoding pixels:

| Code | Rule |
| --- | --- |
| `png_bad_signature` | Missing or non-matching 8-byte PNG signature (`89 50 4E 47 0D 0A 1A 0A`). |
| `png_truncated` | Chunk header incomplete (`< 12` bytes), declared chunk length exceeds remaining bytes, or file ends before `IEND`. |
| `png_bad_ihdr` | `IHDR` is not the first chunk, appears more than once, length $\ne 13$, invalid `(color_type, bit_depth)` pair, compression $\ne 0$, filter $\ne 0$, or interlace $\ne 0$. |
| `png_bad_crc` | Any chunk's CRC-32 does not match its type + data bytes. |
| `png_chunk_not_allowed` | Chunk type is not 4 ASCII letters or not in the allowlist: `IHDR PLTE IDAT IEND tRNS sRGB gAMA cHRM pHYs sBIT` (blocks `tEXt`, `zTXt`, `iTXt`, `eXIf`, `iCCP`, private chunks). |
| `png_animated` | Animated PNG chunk present (`acTL`, `fcTL`, or `fdAT`). |
| `png_chunk_order` | Non-contiguous `IDAT` chunks, `PLTE` appearing after `IDAT`, or valid PNG chunks appearing after `IEND`. |
| `png_missing_idat` | File reaches `IEND` without any `IDAT` chunk. |
| `png_trailing_data` | Raw non-chunk bytes present after `IEND` (e.g., an appended ZIP archive). |
| `png_dimensions` | Width or height is `0` or $> \text{SCAN\_MAX\_IMAGE\_DIM}$ (default `4096`), `width * height` $> \text{SCAN\_MAX\_IMAGE\_PIXELS}$ (default `16777216`), or arithmetically computed raw uncompressed scanline byte size $> 64\text{ MiB}$. |

*Note on `canvas.toBlob("image/png")` allowlist verification:* Checked in Chrome (`tests/test_scanner.mjs` vector/browser check B3); Chrome's `canvas.toBlob` output passes `scanPng` with the default allowlist above, so no widening was required.

### WAV Rules (`verdict: "blocked"`)

Implemented identically in `scanner.py` (`scan_wav`) and `static/js/scanner.js` (`scanWav`), enforcing the canonical 44-byte header + `data` layout produced by `sanitizeWav`:

| Code | Rule |
| --- | --- |
| `wav_bad_header` | Shorter than 44 bytes, missing `RIFF`...`WAVE` header, or truncated chunk header. |
| `wav_riff_size` | `8 + riff_size` does not equal the canonical file length (or end of `data` when trailing bytes are present). |
| `wav_chunk_not_allowed` | Any chunk other than `fmt ` and `data` (rejects `LIST`, `id3 `, `bext`, `JUNK`, custom chunks). |
| `wav_chunk_order` | `fmt ` is not first, `data` is not second, or duplicate `fmt ` / `data` chunks exist. |
| `wav_bad_fmt` | `fmt ` size $\ne 16$, channel count not `1` or `2`, `blockAlign != channels * 2`, or `byteRate != sampleRate * blockAlign`. |
| `wav_not_pcm16` | Audio format tag $\ne 1$ (rejects float format `3`, ADPCM `2`, `WAVE_FORMAT_EXTENSIBLE` `65534`) or bits per sample $\ne 16$. |
| `wav_sample_rate` | Sample rate outside `8000`–`192000` Hz. |
| `wav_data_size` | `data` chunk length is `0`, odd, exceeds remaining file bytes, or is not a multiple of `blockAlign`. |
| `wav_trailing_data` | Extra bytes present after the `data` chunk (e.g., an appended executable). |

### Text Rules (`verdict: "suspicious"`, never `blocked`)

Implemented in `static/js/scanner.js` (`scanText`). Because all text is rendered via `textContent`, XSS is already prevented; these rules warn against spoofing and phishing:

| Code | Rule |
| --- | --- |
| `text_bidi_control` | Unicode bidirectional control characters `U+202A`–`U+202E` or `U+2066`–`U+2069`. Displayed as visible `[U+XXXX]` markers by `formatBidiText()`. |
| `text_invisible_char` | `U+200B`, `U+2060`, `U+FEFF`, `U+180E`; also `U+200C` and `U+200D` **except** when `stegoCarriersExpected: true` (the verified outer cover of a `text` stego message). |
| `text_control_char` | C0/C1 control characters (`0x00`–`0x1F`, `0x7F`–`0x9F`) other than tab (`\t`), LF (`\n`), and CR (`\r`). |
| `text_url_dangerous_scheme` | `javascript:`, `data:`, `vbscript:`, or `file:` URI scheme present. |
| `text_url_ip_host` | `http(s)://` URL whose host is a raw IPv4, bracketed IPv6, or integer/hex IP address. |
| `text_url_punycode` | `http(s)://` URL host containing an `xn--` IDNA label. |
| `text_url_userinfo` | `http(s)://` URL authority containing `@` (`user@host` spoofing). |

### Advisory Rule (`verdict: "suspicious"`, sender side only)

| Code | Rule |
| --- | --- |
| `cover_lsb_suspicious` | Pairs-of-values $\chi^2$ statistic across PNG RGB values or WAV 16-bit sample low bytes shows $\ge 16$ active pairs with mean $\chi^2 \le 1.5$ (unusually equalized LSB pairs). Never blocks; requires **Send anyway** confirmation. |

---

## 6. Configuration

Defined in [`config.py`](../config.py) and [`.env.example`](../.env.example):

- `SCAN_MAX_IMAGE_DIM` (default `4096`): maximum image width or height in pixels; must be a positive integer (`ConfigError` on `0` or non-integer).
- `SCAN_MAX_IMAGE_PIXELS` (default `16777216`): maximum `width * height`; must be a positive integer.

---

## 7. Likely Viva Questions & Short Answers

1. **Why doesn't the server strip metadata chunks or repair malformed PNGs/WAVs before forwarding them?**
   Because the sender's ECDSA signature covers the SHA-256 digest of the exact transmitted carrier bytes. Any server-side modification would break signature verification on the recipient's device, and decoding untrusted files on the server would expand the server's attack surface.

2. **Why do both the sender, server, and receiver run the scanner?**
   The sender check protects the sender's browser before `createImageBitmap` and gives immediate code-level feedback. The server gate protects the queue from malformed carriers sent by a script bypassing the browser UI. The receiver check is authoritative in case the server is compromised or a queued message predates the server gate.

3. **How do you prevent decompression bombs in `scanner.py` without calling `zlib.decompress`?**
   `scan_png` reads only the 13-byte `IHDR` chunk, checks `width`, `height`, and `width * height` against `SCAN_MAX_IMAGE_DIM` and `SCAN_MAX_IMAGE_PIXELS`, and computes `height * ceil((width * channels * bit_depth) / 8)` with integer arithmetic against a 64 MiB cap—without ever inflating `IDAT`.

4. **Can the server scan the secret message inside a stego image or encrypted chat message?**
   No. Text messages are AES-256-GCM encrypted before leaving the browser, and the secret inside PNG/WAV stego carriers is also encrypted before LSB embedding. The server never holds decryption keys, so text scanning happens only in the sender and receiver browsers.

5. **Is this scanner an antivirus? Could malware still pass through?**
   No, it is a strict structural content-validation gate, not an antivirus. It rejects polyglots, trailing archives/executables, disallowed metadata chunks, and invalid formats, but it cannot detect unknown malware or zero-day decoder payloads hidden inside structurally valid `IDAT` pixels or PCM samples.

6. **Why does `sanitizeWav` rebuild the WAV cover instead of checking chunks and passing the original file through?**
   Legitimate WAV files from audio tools often include harmless extra chunks like `LIST`/`INFO` metadata. Rebuilding a fresh 44-byte canonical header plus the raw `data` sample bytes before `embedAudio` drops all metadata and trailing bytes cleanly, while preserving the exact PCM samples needed for embedding.

7. **Why does the server only return `"unsafe image"` or `"unsafe audio"` instead of the exact `png_*` or `wav_*` code?**
   Returning generic error strings on the server avoids leaking parser internals or helping an attacker probe server validation edge cases, while the honest sender's browser already runs the exact same rules locally and displays the detailed codes to the user.

8. **Why do `U+200C` and `U+200D` trigger `text_invisible_char` in normal chat, yet pass inside text stego?**
   In normal chat and inside extracted secrets, invisible zero-width joiners can be used for spoofing or hidden fingerprinting. In a verified `text` stego message (`kind === "text"`), `U+200C` and `U+200D` are the expected stego carrier characters in the outer cover, so `scanText` sets `stegoCarriersExpected: true` only for that outer layer after decryption and extraction—while still scanning the extracted secret with `stegoCarriersExpected: false`.
