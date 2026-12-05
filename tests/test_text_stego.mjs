/** Real Web Crypto round trips and independent framing/capacity checks. */
import test from "node:test";
import assert from "node:assert/strict";
import * as stego from "../static/js/text_stego.js";
import * as crypto from "../static/js/crypto.js";

globalThis.window = { crypto: globalThis.crypto };
const sender = await crypto.generateIdentity(), recipient = await crypto.generateIdentity();
const params = { ownIdentity: sender, recipientEcdhJwk: await crypto.exportPublicJwk(recipient.ecdh.publicKey), sender: "alice", recipient: "bob" };
const receive = (text, extra = {}) => stego.extractText({ text, outerEnv: params, ownEcdhPrivateKey: recipient.ecdh.privateKey, ...extra });

test("two layers use distinct ephemeral keys/IVs and preserve carriers exactly", async () => {
  const cover = "  Meet  me\tat noon.\n ", secret = "秘密 ✓ <script>";
  const text = await stego.embedText({ ...params, cover, secret });
  const outer = await crypto.encryptText({ ...params, text });
  await crypto.verifyTextSignature(outer, sender.ecdsa.publicKey);
  const decrypted = await crypto.decryptText({ env: outer, ownEcdhPrivateKey: recipient.ecdh.privateKey });
  assert.equal(decrypted, text);
  const inner = stego.unpackEnvelope(stego.carriersToBytes(text), outer);
  assert.notEqual(inner.eph, outer.eph); assert.notEqual(inner.iv, outer.iv);
  assert.deepEqual(await receive(decrypted), { hidden: true, cover, secret });
  assert.equal(stego.stripCarriers(text), cover);
});

test("single-word covers append the frame and round trip", async () => {
  const text = await stego.embedText({ ...params, cover: "Hello", secret: "one word" });
  assert(text.startsWith("Hello"));
  assert.equal((await receive(text)).secret, "one word");
});

test("independent byte reference confirms MSB order and all 256 byte values", () => {
  const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
  const expected = [...bytes].map(byte => byte.toString(2).padStart(8, "0").replace(/0/g, "\u200c").replace(/1/g, "\u200d")).join("");
  assert.equal(stego.bytesToCarriers(bytes), expected);
  assert.deepEqual(stego.carriersToBytes("ignore" + expected + "everything else"), bytes);
});

test("balanced chunks use word gaps and preserve whitespace", () => {
  const carriers = stego.bytesToCarriers(new Uint8Array(5));
  const cover = "  alpha  beta\tgamma \n";
  const result = stego.distributeCarriers(cover, carriers);
  assert.equal(stego.stripCarriers(result), cover);
  const chunks = result.match(/[\u200c\u200d]+/g);
  assert.deepEqual(chunks.map(x => x.length), [20, 20]);
  assert.equal(stego.distributeCarriers("word", carriers), "word" + carriers);
});

test("frame has the exact big-endian layout without an inner signature", async () => {
  const env = await crypto.encryptText({ ...params, text: "A" });
  const bytes = stego.packEnvelope(env), view = new DataView(bytes.buffer);
  assert.equal(bytes.length, 105); assert.equal(bytes[0], 1);
  assert.equal(view.getUint16(1), 102); assert.equal(view.getBigUint64(3), BigInt(env.ts));
  assert.deepEqual(bytes.slice(11, 76), crypto.fromB64(env.eph));
  assert.deepEqual(bytes.slice(76, 88), crypto.fromB64(env.iv));
  assert.deepEqual(bytes.slice(88), crypto.fromB64(env.ct));
  assert(!Object.hasOwn(stego.unpackEnvelope(bytes, params), "sig"));
});

test("wrong private key fails safely with the cover only", async () => {
  const text = await stego.embedText({ ...params, cover: "Meet tomorrow", secret: "private" });
  const wrong = await crypto.generateIdentity();
  assert.deepEqual(await receive(text, { ownEcdhPrivateKey: wrong.ecdh.privateKey }), { hidden: false, cover: "Meet tomorrow", secret: null });
});

test("tampered ciphertext and GCM tag both fail authentication safely", async () => {
  const cover = "Meet tomorrow", text = await stego.embedText({ ...params, cover, secret: "private" });
  for (const index of [88, stego.carriersToBytes(text).length - 1]) {
    const bytes = stego.carriersToBytes(text); bytes[index] ^= 1;
    const tampered = stego.distributeCarriers(cover, stego.bytesToCarriers(bytes));
    assert.deepEqual(await receive(tampered), { hidden: false, cover, secret: null });
  }
});

test("AAD binds the inner message to authenticated outer identities", async () => {
  const text = await stego.embedText({ ...params, cover: "Meet tomorrow", secret: "private" });
  assert.equal((await receive(text, { outerEnv: { sender: "mallory", recipient: "bob" } })).hidden, false);
});

test("plain messages and ordinary joined emoji survive unchanged", async () => {
  for (const text of ["", "normal message", "👩‍💻 family 👨‍👩‍👧", "Persian\u200cword", "👨‍👩‍👧".repeat(150)]) {
    assert.deepEqual(await receive(text), { hidden: false, cover: text, secret: null });
  }
});

test("bad version, length, timestamp, truncated and partial-byte frames fail safely", async () => {
  const text = await stego.embedText({ ...params, cover: "Cover text", secret: "private" });
  const original = stego.carriersToBytes(text);
  const versions = [];
  for (const index of [0, 1, 2, 11]) { const bytes = original.slice(); bytes[index] ^= 2; versions.push(bytes); }
  const timestamp = original.slice(); timestamp.fill(255, 3, 11); versions.push(timestamp);
  versions.push(original.slice(0, -1));
  for (const bytes of versions) assert.equal((await receive("Cover text" + stego.bytesToCarriers(bytes))).hidden, false);
  assert.equal((await receive(text + "\u200c")).hidden, false);
});

test("carrier covers are rejected with the exact required message", async () => {
  for (const cover of ["👩‍💻 work", "👨‍👩‍👧 family", "stray\u200c", "stray\u200d"]) {
    await assert.rejects(stego.embedText({ ...params, cover, secret: "secret" }), { message: stego.COVER_CONFLICT });
  }
});

test("empty inputs are rejected while whitespace in a nonempty secret is preserved", async () => {
  for (const [cover, secret] of [["", "secret"], [" \t\n", "secret"], ["cover", ""]]) {
    await assert.rejects(stego.embedText({ ...params, cover, secret }), /non-empty/);
  }
  const text = await stego.embedText({ ...params, cover: "cover", secret: "  " });
  assert.equal((await receive(text)).secret, "  ");
});

test("40-character cover accepts exactly 141 UTF-8 secret bytes", async () => {
  const cover = "x".repeat(40);
  assert.equal(stego.secretCapacity(cover), 141);
  const text = await stego.embedText({ ...params, cover, secret: "x".repeat(141) });
  assert.equal(text.length, 2000); assert.equal((await receive(text)).secret.length, 141);
  await assert.rejects(stego.embedText({ ...params, cover, secret: "x".repeat(142) }), /too large/);
  await assert.rejects(stego.embedText({ ...params, cover, secret: "界".repeat(48) }), /too large/);
  await assert.rejects(stego.embedText({ ...params, cover, secret: "x".repeat(100000) }), /too large/);
});

test("complete envelope byte limit includes base64 and metadata", async () => {
  const envelope = await crypto.encryptText({ ...params, text: "x\u200c\u200d" });
  const size = new TextEncoder().encode(JSON.stringify(envelope)).length;
  stego.assertEnvelopeSize(envelope, size);
  assert.throws(() => stego.assertEnvelopeSize(envelope, size - 1), /envelope limit/);
});
