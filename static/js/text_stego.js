/** Zero-width text frames; encryption is delegated to the existing chat helper. */
import { encryptText, decryptText, fromB64, toB64 } from "./crypto.js";

const ZERO = "\u200c", ONE = "\u200d";
const VERSION = 1, HEADER_BYTES = 3, FIXED_BYTES = 104;
export const COVER_CONFLICT = "This cover contains special emoji characters that conflict with hidden data. Please use a different cover.";
export const MAX_TEXT_CHARACTERS = 2000;

/** Remove only the two carriers; do not trim or normalize the visible text. */
export function stripCarriers(text) { return text.replace(/[\u200c\u200d]/g, ""); }

/** Available UTF-8 secret bytes under the existing UTF-16 message limit. */
export function secretCapacity(cover, maxCharacters = MAX_TEXT_CHARACTERS) {
  return Math.max(0, Math.floor((maxCharacters - cover.length) / 8) - FIXED_BYTES);
}

/** Validate a cover and secret before allocating a frame or encrypting. */
export function validateInputs(cover, secret, maxCharacters = MAX_TEXT_CHARACTERS) {
  if (typeof cover !== "string" || !cover.trim()) throw new Error("Enter a non-empty cover text.");
  if (/[\u200c\u200d]/.test(cover)) throw new Error(COVER_CONFLICT);
  if (typeof secret !== "string" || !secret.length) throw new Error("Enter a non-empty secret message.");
  const size = new TextEncoder().encode(secret).length;
  if (cover.length + 8 * (FIXED_BYTES + size) > maxCharacters) {
    throw new Error(`Secret is too large for this cover. Maximum: ${secretCapacity(cover, maxCharacters)} UTF-8 bytes.`);
  }
  return size;
}

/** Convert bytes to carrier characters, most significant bit first. */
export function bytesToCarriers(bytes) {
  let text = "";
  for (const byte of bytes) for (let bit = 7; bit >= 0; bit--) text += (byte >>> bit) & 1 ? ONE : ZERO;
  return text;
}

/** Collect carriers in order and decode complete bytes; reject partial bytes. */
export function carriersToBytes(text) {
  const carriers = text.match(/[\u200c\u200d]/g) || [];
  if (!carriers.length || carriers.length % 8) throw new Error("invalid carrier length");
  const bytes = new Uint8Array(carriers.length / 8);
  carriers.forEach((char, i) => { bytes[i >>> 3] |= (char === ONE ? 1 : 0) << (7 - i % 8); });
  return bytes;
}

/** Spread balanced chunks into existing inter-word whitespace; preserve every character. */
export function distributeCarriers(cover, carriers) {
  const gaps = [...cover.matchAll(/\s+/gu)].filter((gap) => gap.index > 0 && gap.index + gap[0].length < cover.length);
  if (!gaps.length) return cover + carriers;
  let result = "", previous = 0, offset = 0;
  gaps.forEach((gap, i) => {
    const end = gap.index + gap[0].length;
    const next = Math.floor(carriers.length * (i + 1) / gaps.length);
    result += cover.slice(previous, end) + carriers.slice(offset, next);
    previous = end; offset = next;
  });
  return result + cover.slice(previous);
}

/** Pack an encryptText envelope into bytes; sender/recipient come from the outer envelope.
 * Layout: version:u8 | bodyLength:u16 BE | ts:u64 BE | eph:65 | IV:12 | ct+tag:N.
 * bodyLength excludes the 3-byte header; ct ends in the 16-byte GCM tag.
 * SECURITY: omit the inner ECDSA signature because the enclosing envelope is
 * verified, timestamped and replay-checked before extraction. decryptText needs
 * no signature. Keep the inner timestamp because it is part of the GCM AAD.
 */
export function packEnvelope(env) {
  const eph = fromB64(env.eph), iv = fromB64(env.iv), ct = fromB64(env.ct);
  const frame = new Uint8Array(HEADER_BYTES + 8 + eph.length + iv.length + ct.length);
  if (eph.length !== 65 || eph[0] !== 4 || iv.length !== 12 || ct.length < 17
    || !Number.isSafeInteger(env.ts) || env.ts <= 0 || frame.length - HEADER_BYTES > 65535) throw new Error("invalid hidden envelope");
  const view = new DataView(frame.buffer);
  view.setUint8(0, VERSION); view.setUint16(1, frame.length - HEADER_BYTES, false);
  view.setBigUint64(3, BigInt(env.ts), false);
  frame.set(eph, 11); frame.set(iv, 76); frame.set(ct, 88);
  return frame;
}

/** Rebuild only the fields decryptText needs, bound to authenticated outer identities. */
export function unpackEnvelope(frame, outerEnv) {
  if (frame.length < FIXED_BYTES + 1) throw new Error("invalid frame");
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const ts = Number(view.getBigUint64(3, false));
  if (frame[0] !== VERSION || view.getUint16(1, false) !== frame.length - HEADER_BYTES
    || frame[11] !== 4 || !Number.isSafeInteger(ts) || ts <= 0) throw new Error("invalid frame");
  return { v: 1, kind: "text", sender: outerEnv.sender, recipient: outerEnv.recipient,
    ts, eph: toB64(frame.slice(11, 76)), iv: toB64(frame.slice(76, 88)), ct: toB64(frame.slice(88)) };
}

/** Encrypt a secret with fresh message keys and return the cover with its hidden frame. */
export async function embedText({ cover, secret, ...params }) {
  validateInputs(cover, secret);
  const env = await encryptText({ ...params, text: secret });
  return distributeCarriers(cover, bytesToCarriers(packEnvelope(env)));
}

/** Extract only AFTER outer verification, replay checks and decryption.
 * Returns {hidden, cover, secret}; failures never escape into the recipient UI.
 */
export async function extractText({ text, outerEnv, ownEcdhPrivateKey }) {
  const normal = { hidden: false, cover: text, secret: null };
  if (typeof text !== "string" || text.length > MAX_TEXT_CHARACTERS) return normal;
  const count = (text.match(/[\u200c\u200d]/g) || []).length;
  // Ordinary emoji/joiners must survive; a short carrier sequence is not a frame.
  if (count < (FIXED_BYTES + 1) * 8) return normal;
  const fallback = { hidden: false, cover: stripCarriers(text), secret: null };
  let env;
  try { env = unpackEnvelope(carriersToBytes(text), outerEnv); }
  catch { return normal; }
  try {
    const secret = await decryptText({ ownEcdhPrivateKey, env });
    if (!secret.length) return fallback;
    return { hidden: true, cover: stripCarriers(text), secret };
  } catch { return fallback; }
}

/** Mirror the server's compact JSON UTF-8 envelope limit before transmission. */
export function assertEnvelopeSize(envelope, maxBytes) {
  if (new TextEncoder().encode(JSON.stringify(envelope)).length > maxBytes) {
    throw new Error("Hidden message exceeds the server's text envelope limit. Use a shorter cover or secret.");
  }
}
