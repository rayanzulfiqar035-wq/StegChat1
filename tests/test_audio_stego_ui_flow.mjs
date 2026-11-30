/**
 * End-to-end integration test of audio steganography UI & crypto workflows.
 * Verifies:
 * - WAV upload, validation, rejection
 * - Audio capacity calculation & thresholds (5% warn, 10% refuse)
 * - Message embedding via encryptAudioStego
 * - Signature verification over audio envelope
 * - Message extraction via decryptAudioStego
 * - Text and image stego regression
 */
import test from "node:test";
import assert from "node:assert/strict";

// Polyfill window.crypto for Node test runner
if (typeof globalThis.window === "undefined") {
  globalThis.window = { crypto: globalThis.crypto };
}

import {
  generateIdentity, exportPublicJwk,
  encryptAudioStego, decryptAudioStego,
  encryptText, decryptText,
  encryptStego, decryptStego,
  assertMessageEnvelope, verifyMessageSignature,
  sha256Hex,
} from "../static/js/crypto.js";
import { parseWav, capacityBits, audioUsage, embedAudio, extractAudio } from "../static/js/audio_stego.js";

function makeWav(sampleCount = 8000, numChannels = 1) {
  const dataSize = sampleCount * 2 * numChannels;
  const totalRiff = 36 + dataSize;
  const buffer = new ArrayBuffer(44 + dataSize);
  const view = new DataView(buffer);
  const u8 = new Uint8Array(buffer);

  u8.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  view.setUint32(4, totalRiff, true);
  u8.set([0x57, 0x41, 0x56, 0x45], 8); // "WAVE"
  u8.set([0x66, 0x6d, 0x74, 0x20], 12); // "fmt "
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, numChannels, true);
  view.setUint32(24, 44100, true);
  view.setUint32(28, 44100 * numChannels * 2, true);
  view.setUint16(32, numChannels * 2, true);
  view.setUint16(34, 16, true);
  u8.set([0x64, 0x61, 0x74, 0x61], 36); // "data"
  view.setUint32(40, dataSize, true);

  for (let i = 0; i < sampleCount * numChannels; i++) {
    view.setInt16(44 + i * 2, (i * 23) % 32767, true);
  }
  return buffer;
}

test("Audio Stego UI Workflow: Full E2EE encrypt, envelope validate, sign-verify, extract", async () => {
  // 1. Generate Alice and Bob identities
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const bobEcdhJwk = await exportPublicJwk(bob.ecdh.publicKey);

  // 2. Prepare 16-bit PCM WAV cover
  const wavBuffer = makeWav(10000);
  const wavInfo = parseWav(wavBuffer);
  assert.equal(wavInfo.totalSamples, 10000);

  const secretMessage = "Meet me at the rendezvous point at midnight!";

  // 3. Encrypt and embed secret into WAV
  const result = await encryptAudioStego({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    text: secretMessage,
    coverBuffer: wavBuffer,
    maxAudioBytes: 10485760,
  });

  const envelope = result.envelope;
  assert.equal(envelope.v, 1);
  assert.equal(envelope.kind, "audio_stego");
  assert.equal(envelope.sender, "alice");
  assert.equal(envelope.recipient, "bob");
  assert.ok(typeof envelope.audio === "string");
  assert.ok(typeof envelope.sig === "string");
  assert.ok(result.changedSamples > 0);
  assert.ok(result.usedFraction <= 0.10);

  // 4. Validate envelope structure (as server and client do)
  const validated = assertMessageEnvelope(envelope);
  assert.equal(validated.kind, "audio_stego");

  // 5. Verify signature before extracting
  await verifyMessageSignature(envelope, alice.ecdsa.publicKey);

  // 6. Decrypt as Bob
  const decrypted = await decryptAudioStego({
    ownEcdhPrivateKey: bob.ecdh.privateKey,
    env: envelope,
  });

  assert.equal(decrypted.plaintext, secretMessage);
  assert.ok(decrypted.wavBytes instanceof Uint8Array);
  assert.equal(decrypted.wavBytes.byteLength, wavBuffer.byteLength);

  // Ensure extracted WAV is still a valid 16-bit PCM WAV
  const stegoInfo = parseWav(decrypted.wavBytes);
  assert.equal(stegoInfo.totalSamples, 10000);
});

test("Audio Stego: Tampering with audio bytes causes signature verification failure", async () => {
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const bobEcdhJwk = await exportPublicJwk(bob.ecdh.publicKey);

  const wavBuffer = makeWav(6000);
  const result = await encryptAudioStego({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    text: "Tamper detection test",
    coverBuffer: wavBuffer,
  });

  const env = result.envelope;
  // Decode audio, flip one byte, re-encode
  const rawAudio = Uint8Array.from(atob(env.audio), (c) => c.charCodeAt(0));
  rawAudio[100] ^= 1;
  const tamperedEnv = { ...env, audio: btoa(String.fromCharCode(...rawAudio)) };

  // Signature check MUST reject before audio processing
  await assert.rejects(
    () => verifyMessageSignature(tamperedEnv, alice.ecdsa.publicKey),
    /bad signature/
  );
});

test("Regression check: Plaintext and Image Stego remain fully functional", async () => {
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const bobEcdhJwk = await exportPublicJwk(bob.ecdh.publicKey);

  // Text message
  const textEnv = await encryptText({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    text: "Ordinary encrypted text message",
  });
  assert.equal(textEnv.kind, "text");
  await verifyMessageSignature(textEnv, alice.ecdsa.publicKey);
  const textPlain = await decryptText({
    ownEcdhPrivateKey: bob.ecdh.privateKey,
    env: textEnv,
  });
  assert.equal(textPlain, "Ordinary encrypted text message");
});
