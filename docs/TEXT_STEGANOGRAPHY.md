# Text steganography

`/stego/text` sends a visible cover with an independently encrypted secret hidden
in U+200C (bit 0) and U+200D (bit 1). The entire resulting string is then encrypted
and signed as an ordinary `kind: "text"` chat message. "Visible cover" means what
the recipient sees **after outer decryption**, not plaintext on the network.
There is no new message kind, server endpoint, shared conversation key, schema,
cryptographic implementation or dependency.

## UI and integration

Choose **Send with stego → Text**, select an approved contact, enter a cover and
secret, and press Send. The live counter measures UTF-8 bytes. Invalid inputs
disable Send and explain why. Covers containing either carrier are rejected:

> This cover contains special emoji characters that conflict with hidden data. Please use a different cover.

Ordinary emoji without those code points are allowed. Empty/whitespace-only
covers and empty secrets are refused; whitespace in a nonempty secret is retained.
Leading/trailing spaces, repeated spaces, tabs and newlines in a cover are not
trimmed or normalized. The cover is a textarea so multiline input is preserved.

`text_stego_chat.js` mounts only when `text-stego-fields` is present. The dedicated
template extends `chat.html`, retaining the same control IDs, identity setup,
phonebook, trust checks, Socket.IO transport and delivery acknowledgments.

Every `chat.js` integration block is marked `// TEXT-STEGO HOOK`:

1. Mount the optional composer and validate its inputs in Send button state.
2. Snapshot both inputs before asynchronous key lookup. `embedText()` calls the
   existing `encryptText()` on the secret; the ordinary outer `encryptText()`
   then receives the cover plus carriers. Check the complete envelope size
   before emitting through the existing `send_message` path.
3. On receipt, call `extractText()` only after outer structure, recipient,
   approval, fingerprint trust, signature, timestamp, replay and decryption checks.
4. `appendMessage()` uses `textContent` for the cover, a **Hidden secret** label,
   and a separate secret body. Then the existing seen-record/ACK sequence runs.
5. Clear the sent secret only after server acceptance, and on pagehide. No new
   persistence or logging path is introduced. The sender's bubble shows the cover.

The secret exists only in the composer, transient browser memory and recipient
DOM. Server queues contain the outer ciphertext; IndexedDB continues to hold
identities, contact trust and signature hashes, never message plaintext.

## Public functions

All are named ES-module exports from `static/js/text_stego.js`.

| Signature | Result |
| --- | --- |
| `embedText({cover, secret, ownIdentity, recipientEcdhJwk, sender, recipient}): Promise<string>` | Cover plus carriers; validation errors reject with controlled sender messages |
| `extractText({text, outerEnv, ownEcdhPrivateKey}): Promise<{hidden:boolean, cover:string, secret:string|null}>` | Recovered secret or normal-message result; never rejects on malformed input/crypto failure |
| `secretCapacity(cover, maxCharacters = 2000): number` | Maximum secret UTF-8 bytes under the character limit |
| `validateInputs(cover, secret, maxCharacters = 2000): number` | Secret byte count, or validation error |
| `stripCarriers(text): string` | Text without U+200C/U+200D; use only on known frames/covers |
| `bytesToCarriers(bytes: Uint8Array): string` | MSB-first carrier encoding |
| `carriersToBytes(text): Uint8Array` | Collect/decode carriers; rejects empty or partial-byte data |
| `distributeCarriers(cover, carriers): string` | Balanced chunks in inter-word whitespace, or append for a single word |
| `packEnvelope(env): Uint8Array` | Compact inner encrypted frame |
| `unpackEnvelope(frame, outerEnv): object` | Validated fields required by `decryptText()` |
| `assertEnvelopeSize(envelope, maxBytes): void` | Reject oversized compact JSON UTF-8 envelopes |

`outerEnv` must be the already-verified, decrypted outer text envelope. Its sender
and recipient supply the inner AAD identities; callers must not invoke extraction
on unauthenticated network data. These low-level helpers intentionally do not
perform UI work or duplicate the chat's outer trust/replay policy.

## Frame layout

Version 1; integers unsigned and big-endian; bytes encoded MSB first, eight
carrier characters per byte. The two-byte body length excludes the three-byte
header. Offsets below are zero-based.

| Offset | Bytes | Value |
| ---: | ---: | --- |
| 0 | 1 | Text frame version: `0x01` |
| 1 | 2 | Body length: `101 + S` |
| 3 | 8 | Inner `encryptText()` timestamp, Unix milliseconds |
| 11 | 65 | Raw uncompressed P-256 ephemeral public key (`0x04 || X || Y`) |
| 76 | 12 | Random AES-GCM IV |
| 88 | `S + 16` | Ciphertext followed by the 16-byte GCM authentication tag |

`S` is the secret's UTF-8 byte length. Total frame size is `104 + S` bytes.
Inner `v=1` and `kind="text"` are fixed. Sender/recipient come from the outer
envelope. The inner timestamp must be retained because `decryptText()` uses
`v1|text|sender|recipient|ts` as AES-GCM additional authenticated data.

The inner ECDSA signature returned by `encryptText()` is deliberately discarded:
`decryptText()` does not use it, and the verified outer signature already covers
the entire encrypted carrier. Each layer still uses fresh ephemeral keys and IVs.
`crypto.js` is completely unchanged.

## Capacity and failure behavior

The existing 2,000 UTF-16-code-unit send limit remains unchanged. Each carrier
uses one code unit and three UTF-8 bytes. For cover length `C`:

```text
C + 8 × (104 + S) <= 2000
maximum S = floor((2000 - C) / 8) - 104
```

A **40-character cover permits 141 secret UTF-8 bytes** (141 ASCII characters,
47 three-byte characters, or another combination). Empty secrets are rejected.
A cover too long to fit even one secret byte cannot be sent in this mode.

The existing server additionally limits compact serialized text envelopes to
`MAX_TEXT_BYTES` (default 16,384). The sender checks the final envelope, including
base64 expansion and all metadata. A smaller custom server limit can refuse a
message even when the character counter has room; the sender gets a clear error.
The limit is passed through an HTML data attribute, without a new API.

No-carrier messages and messages with too few carriers are returned unchanged.
Malformed/unsupported frames are normal messages with the original text, so
ordinary emoji and language joiners are not damaged, even in long messages.
Once framing is valid, a GCM failure returns the carrier-stripped cover and no
secret. No failure is displayed to the recipient and no exception escapes into
chat. Outer authentication failures retain the existing rejection behavior;
they never reach extraction or reveal a cover/secret.

## Design decisions

- Keep the outer `kind: "text"` protocol unchanged — compatibility with existing relay, queue, signature and ACK contracts takes priority.
- Call `encryptText()` separately for the inner secret — every layer gets independent ephemeral keys, HKDF-derived AES keys and random IVs.
- Leave `crypto.js` untouched — avoid duplicate cryptography and conflicts with the audio module.
- Omit the inner 64-byte signature — authenticated outer ciphertext protects the frame and `decryptText()` does not require a signature.
- Retain the inner timestamp as eight bytes — it is necessary to reconstruct the existing GCM AAD exactly.
- Use a one-byte version and two-byte body length — reliable bounded framing with less carrier overhead.
- Recover sender/recipient from the verified outer envelope — avoid redundant bytes while binding decryption to authenticated identities.
- Keep the existing 2,000-character limit — do not silently change another module's chat contract for capacity.
- Count secret UTF-8 bytes and cover UTF-16 units separately — this matches encryption and the existing browser limit respectively.
- Check actual serialized envelope bytes before transmission — respect custom server limits as well as character capacity.
- Reject covers containing either carrier with the requested message — stripping could damage emoji or meaningful language joiners.
- Preserve malformed non-frame text unchanged — automatic extraction must not damage ordinary joined emoji or language text.
- Strip carriers after a recognized frame fails GCM — display only its cover and suppress recipient errors.
- Distribute balanced chunks in existing whitespace — spread the frame while preserving the exact cover characters.
- Append for single-word covers — support a cover without inventing whitespace.
- Reject empty secrets but preserve nonempty whitespace secrets — avoid accidental empty sends without altering user data.
- Render the secret in a labelled `textContent` body — match existing styling and prevent markup execution.
- Keep the sender bubble cover-only — avoid an extra retained plaintext-secret copy in the sender's message list.
- Clear accepted/page-hidden composer secrets — minimize plaintext lifetime without losing input on a failed send.
- Snapshot both inputs before key lookup — edits during asynchronous sends cannot mix a new secret with an old cover.
- Extend the existing chat template and reuse its styles — minimize shared UI and stylesheet changes.
- Change only obsolete Text-placeholder tests — retain the independent Audio placeholder behavior on main.
- Use only existing pytest, Node and browser tooling — no new project dependency is needed.
- Keep all test accounts, keys, certificates and databases disposable — validation must not touch real chat data.
- Document unavailable browser prerequisites instead of weakening production TLS — missing Windows mkcert paths and headless Chrome launch failure are unrelated environment limitations.

## Validation and merge notes

Node tests cover the real two-layer crypto round trip, independent MSB encoding,
frame offsets, balanced distribution, exact visible text, single words, empty
inputs, Unicode byte capacity, long secrets, emoji conflicts, ordinary joined
emoji, wrong keys, GCM ciphertext/tag tampering, malformed headers and exact
server envelope limits. A pytest integration check holds disposable keys only in
Node memory while an actual Flask-SocketIO client queues the outer envelope,
reconnects the recipient, verifies/decrypts/extracts it, and acknowledges deletion.

The existing browser harness includes new composer, capacity, conflict, rendering,
plaintext-clearing and mobile assertions. Its Windows-specific TLS prerequisites
are unchanged. See the PR for executed results and environment limitations.

The other `AHMAD_SAIF` branch edits `app.py`, `chat.js` and `templates/stego.html`.
When merging, retain both audio and text route/card changes. In `chat.js`, retain
audio dispatch and pass the optional text-secret argument alongside audio media
arguments if its `appendMessage` signature has changed. The extraction hook must
remain restricted to `env.kind === "text"`, after outer verification/decryption,
and before the existing seen-record and ACK steps. No change to `crypto.js`,
`events.py`, `models.py`, `config.py`, keystore or shared styles is needed here.
