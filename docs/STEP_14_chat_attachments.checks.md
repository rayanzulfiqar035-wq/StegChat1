# Step 14 Acceptance Checks: Pictures and Audio in Ordinary Chat

Report each as PASS or FAIL with the command or action used.

## Part A: config and JPEG scanner

- [ ] A1. `.env.example` lists `MAX_ATTACH_IMAGE_BYTES`, `MAX_ATTACH_AUDIO_BYTES`, `MAX_PENDING_BYTES_PER_PAIR`. A zero or non-numeric value stops startup with a clear `ConfigError`.
- [ ] A2. A baseline JPEG produced by Chrome `canvas.toBlob("image/jpeg")` is `clean`. Report the exact marker sequence observed.
- [ ] A3. Each of these JPEGs is `blocked` with the expected code: no SOI, truncated before EOI, an `APP1` EXIF segment, a `COM` comment, an `APP2` segment (unless widened and approved), two SOF markers, SOS before SOF, 100 bytes after EOI, a ZIP after EOI, width 5000, arithmetic-coded SOF9, segment length 1.
- [ ] A4. `scanAttachment` returns `mime` `image/png`, `image/jpeg` or `audio/wav` from content only. A PNG renamed or labelled as JPEG is still handled by its bytes; a JPEG passed as `attach_audio` is `blocked`.
- [ ] A5. `buildCanonicalWav` output is `clean` under `scanWav`, and its data bytes equal the supplied samples.
- [ ] A6. Python tests ignore JavaScript-only vectors; all Step 13 parity checks still pass.
- [ ] A7. `requirements.txt` unchanged; no file under `static/js/vendor` added.

## Part B: server support

- [ ] B1. An `attach_image` envelope with random `ct` bytes of valid size is accepted, queued, pushed to the recipient and deleted on acknowledgement.
- [ ] B2. The same for `attach_audio`.
- [ ] B3. Rejections, each with no row stored: wrong field set, extra field, `iv` not 16 base64 characters, `ct` invalid base64, `ct` decoded below 17 bytes, `ct` above the limit by one byte, unknown kind, `sender` not the session user, bad `eph` or `sig` length.
- [ ] B4. Oversize returns `attachment too large` and the audit line shows that reason only.
- [ ] B5. Byte quota: fill a pair up to `MAX_PENDING_BYTES_PER_PAIR`; the next attachment returns `queue_full`; after the recipient acknowledges one, sending works again.
- [ ] B6. The strict rate bucket applies to `attach_*` kinds (more than the allowed number in the window returns `rate_limited`).
- [ ] B7. `PendingMessage.envelope()` returns correct `iv`/`ct` for `attach_*`, still returns `img` for `stego` and `audio` for `audio_stego`, and raises for an unknown kind.
- [ ] B8. The largest allowed attachment (base64 expanded) is not rejected by the Socket.IO buffer or `MAX_CONTENT_LENGTH`; one just above is rejected cleanly (no server crash).
- [ ] B9. Stored `ciphertext` equals submitted `ct` byte for byte.
- [ ] B10. All earlier pytest suites pass unchanged.

## Part C: image attachments

Crypto:

- [ ] C1. Text messages still encrypt, sign, verify and decrypt exactly as before. The existing crypto and text tests pass without modification.
- [ ] C2. An `attach_image` envelope fails verification if its `kind` field is changed to `text` (kind is bound in the signature and the AES-GCM additional data).

Sender:

- [ ] C3. A JPEG with EXIF GPS data is sent; the received file contains no `APP1` segment and no GPS (inspect the received bytes).
- [ ] C4. A phone photo with rotation metadata arrives upright.
- [ ] C5. A 4000 x 3000 photo is downscaled to a longest edge of 1600 and stays under 3 MiB.
- [ ] C6. A PNG with transparency stays PNG and keeps its alpha.
- [ ] C7. Refused before decoding (verify `createImageBitmap` was not called): a PNG with a ZIP appended, a JPEG with `COM` or `APP1`-bomb size, a 20000 x 20000 PNG header, a GIF, a WebP, an SVG, a text file renamed `.png`.
- [ ] C8. Files above 25 MiB are refused with a clear message.

Receiver:

- [ ] C9. Alice sends an image; Bob sees it inline and can download `image-<ts>.png` or `.jpg`; the downloaded bytes equal what was displayed.
- [ ] C10. Hostile sender: using a console or script, Alice sends an `attach_image` whose plaintext is a valid JPEG with trailing data (properly encrypted and signed). Bob's browser shows "unsafe file" with Dismiss. In DevTools: no `blob:` URL, no `<img>` created.
- [ ] C11. Same for a PNG with a `tEXt` chunk and for an `.exe` payload.
- [ ] C12. Removing or dismissing an image revokes its object URL.
- [ ] C13. The decrypted bytes are not present in IndexedDB, localStorage or sessionStorage after receipt (inspect storage).
- [ ] C14. A message can be sent with the existing text field untouched, and stego messages still work.

## Part D: audio attachments

- [ ] D1. An MP3, an M4A, an OGG and a WAV of 30 seconds each are accepted and arrive as canonical 16 kHz mono 16-bit WAV that plays in Bob's `<audio controls>`.
- [ ] D2. A 150-second clip is refused with a clear message (limit 120 seconds).
- [ ] D3. A corrupt or non-audio file named `.mp3` fails decoding and is refused without freezing the page.
- [ ] D4. The largest allowed clip (120 s) produces a file below `MAX_ATTACH_AUDIO_BYTES`.
- [ ] D5. Hostile sender: an encrypted, signed `attach_audio` whose plaintext is a WAV with a `LIST` chunk, one with trailing bytes, and one MP3 file. Each is rejected by Bob's browser as "unsafe file", with no `<audio>` element and no `blob:` URL created.
- [ ] D6. Audio never autoplays. Download saves `audio-<ts>.wav`.
- [ ] D7. Stego audio flow is unchanged (`embedAudio`, `extractAudio` untouched, their tests pass).

## Part E: regression and evidence

- [ ] E1. All pytest suites pass; report totals before and after.
- [ ] E2. All `node --test` suites pass.
- [ ] E3. Bandit and `pip check` clean.
- [ ] E4. `rg -n "innerHTML|outerHTML|document.write|eval\(" static/js` shows nothing new. No inline `<script>`, `onclick=` or `style=` added in templates.
- [ ] E5. The CSP is unchanged and the app shows no CSP violation in the console during the flows above.
- [ ] E6. `docs/SCANNER.md` has an "Attachments" section explaining why the server is blind and the receiver is the enforcement point.
- [ ] E7. `evidence/step14/` holds the outputs of the checks above.
