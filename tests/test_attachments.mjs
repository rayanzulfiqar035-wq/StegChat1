/**
 * Unit tests for Step 14 Part C generalised crypto and image attachment gate.
 * Run with: node --test tests/test_attachments.mjs
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

if (typeof globalThis.window === "undefined") {
  globalThis.window = { crypto: globalThis.crypto };
}

import * as crypto from "../static/js/crypto.js";
import {
  detectImageFormat,
  float32ToInt16Pcm,
  prepareAudioAttachment,
  prepareImageAttachment,
  validateReceivedAttachment,
} from "../static/js/attachments.js";
import {
  ATTACH_AUDIO_MAX_SECONDS,
  ATTACH_AUDIO_RATE,
  ATTACH_IMAGE_MAX_EDGE,
  ATTACH_INPUT_MAX_BYTES,
  DEFAULT_MAX_IMAGE_DIM,
  DEFAULT_MAX_IMAGE_PIXELS,
  buildCanonicalWav,
  scanAttachment,
  scanWav,
} from "../static/js/scanner.js";

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const vectorsDoc = JSON.parse(
  await fs.readFile(path.join(ROOT_DIR, "tests", "scan_vectors.json"), "utf8")
);
const VECTORS = new Map(vectorsDoc.vectors.map((v) => [v.name, new Uint8Array(Buffer.from(v.data_b64, "base64"))]));

const alice = await crypto.generateIdentity();
const bob = await crypto.generateIdentity();
const bobEcdhJwk = await crypto.exportPublicJwk(bob.ecdh.publicKey);

test("C1: selfTest and text encryption/signing/decryption work identically", async () => {
  const results = await crypto.selfTest();
  assert.ok(results.length >= 9);
  for (const r of results) {
    assert.equal(r.passed, true, `selfTest failed: ${r.case} (${r.got})`);
  }

  const msg = "Ordinary text ✓";
  const env = await crypto.encryptText({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    text: msg,
  });
  assert.equal(env.kind, "text");
  crypto.assertTextEnvelope(env);
  await crypto.verifyTextSignature(env, alice.ecdsa.publicKey);
  await crypto.verifyMessageSignature(env, alice.ecdsa.publicKey);
  const plain = await crypto.decryptText({ ownEcdhPrivateKey: bob.ecdh.privateKey, env });
  assert.equal(plain, msg);
});

test("C2: attach_image binds kind in both ECDSA signature and AES-GCM AAD", async () => {
  const pngBytes = VECTORS.get("png_valid_minimal");
  const env = await crypto.encryptPayload({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    kind: "attach_image",
    bytes: pngBytes,
  });

  assert.equal(env.kind, "attach_image");
  crypto.assertMessageEnvelope(env);
  await crypto.verifyMessageSignature(env, alice.ecdsa.publicKey);

  const decrypted = await crypto.decryptBytes({ ownEcdhPrivateKey: bob.ecdh.privateKey, env });
  assert.deepEqual(decrypted, pngBytes);

  // Mutate kind from attach_image to text -> both signature verification and AAD decryption must fail.
  const relabeled = { ...env, kind: "text" };
  await assert.rejects(
    crypto.verifyMessageSignature(relabeled, alice.ecdsa.publicKey),
    { message: "bad signature" }
  );
  await assert.rejects(
    crypto.decryptBytes({ ownEcdhPrivateKey: bob.ecdh.privateKey, env: relabeled })
  );

  // Mutate text envelope kind to attach_image -> signature verification and decryption must fail.
  const textEnv = await crypto.encryptText({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    text: "hello",
  });
  const textAsAttach = { ...textEnv, kind: "attach_image" };
  await assert.rejects(
    crypto.verifyMessageSignature(textAsAttach, alice.ecdsa.publicKey),
    { message: "bad signature" }
  );
  await assert.rejects(
    crypto.decryptBytes({ ownEcdhPrivateKey: bob.ecdh.privateKey, env: textAsAttach })
  );
});

test("Receiver attachment gate accepts clean PNG/JPEG and blocks hostile payloads with unsafe_file", () => {
  const cleanPng = VECTORS.get("png_valid_minimal");
  const cleanRes = validateReceivedAttachment(cleanPng, "attach_image");
  assert.equal(cleanRes.mime, "image/png");
  assert.equal(cleanRes.blob.type, "image/png");

  const cleanJpg = VECTORS.get("jpeg_valid_minimal");
  const cleanJpgRes = validateReceivedAttachment(cleanJpg, "attach_image");
  assert.equal(cleanJpgRes.mime, "image/jpeg");
  assert.equal(cleanJpgRes.blob.type, "image/jpeg");

  const hostileCases = [
    VECTORS.get("jpeg_trailing_100_bytes"),
    VECTORS.get("jpeg_marker_app1_exif"),
    VECTORS.get("png_chunk_not_allowed_text"),
    VECTORS.get("png_trailing_data_zip"),
    new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]), // MZ .exe header
    new Uint8Array([]),
  ];

  for (const payload of hostileCases) {
    assert.throws(
      () => validateReceivedAttachment(payload, "attach_image"),
      (err) => err.message === "unsafe file" && err.code === "unsafe_file"
    );
  }
});

test("detectImageFormat identifies PNG/JPEG by magic bytes only and rejects other formats", () => {
  assert.deepEqual(detectImageFormat(VECTORS.get("png_valid_minimal")), { mime: "image/png" });
  assert.deepEqual(detectImageFormat(VECTORS.get("jpeg_valid_minimal")), { mime: "image/jpeg" });
  assert.equal(detectImageFormat(new TextEncoder().encode("GIF89a\x01\x00")), null);
  assert.equal(detectImageFormat(new TextEncoder().encode("RIFF\x00\x00\x00\x00WEBP")), null);
  assert.equal(detectImageFormat(new TextEncoder().encode("<svg></svg>")), null);
  assert.equal(detectImageFormat(new TextEncoder().encode("not an image")), null);
});

test("D: attach_audio binds kind in both ECDSA signature and AES-GCM AAD", async () => {
  const wavBytes = buildCanonicalWav(new Int16Array(160), ATTACH_AUDIO_RATE);
  const env = await crypto.encryptPayload({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    kind: "attach_audio",
    bytes: wavBytes,
  });

  assert.equal(env.kind, "attach_audio");
  crypto.assertMessageEnvelope(env);
  await crypto.verifyMessageSignature(env, alice.ecdsa.publicKey);

  const decrypted = await crypto.decryptBytes({ ownEcdhPrivateKey: bob.ecdh.privateKey, env });
  assert.deepEqual(decrypted, wavBytes);

  for (const wrongKind of ["text", "attach_image"]) {
    const relabeled = { ...env, kind: wrongKind };
    await assert.rejects(
      crypto.verifyMessageSignature(relabeled, alice.ecdsa.publicKey),
      { message: "bad signature" }
    );
    await assert.rejects(
      crypto.decryptBytes({ ownEcdhPrivateKey: bob.ecdh.privateKey, env: relabeled })
    );
  }
});

test("D5: Receiver audio gate accepts canonical WAV and blocks LIST, trailing bytes, and MP3", () => {
  const canonical = buildCanonicalWav(new Int16Array([0, 1000, -1000, 32767, -32768]), ATTACH_AUDIO_RATE);
  const res = validateReceivedAttachment(canonical, "attach_audio");
  assert.equal(res.mime, "audio/wav");
  assert.equal(res.blob.type, "audio/wav");

  const mp3Header = new Uint8Array(512);
  mp3Header.set([0x49, 0x44, 0x33, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], 0); // ID3v2
  const mp3Sync = new Uint8Array(417);
  mp3Sync.set([0xff, 0xfb, 0x90, 0xc4], 0);

  const wavList = VECTORS.get("wav_chunk_not_allowed_list_before_data");
  const wavTrailing = VECTORS.get("wav_trailing_data_100");
  assert.ok(wavList instanceof Uint8Array && wavList.length > 0);
  assert.ok(wavTrailing instanceof Uint8Array && wavTrailing.length > 0);

  const hostileCases = [
    wavList,
    wavTrailing,
    mp3Header,
    mp3Sync,
    new Uint8Array([]),
  ];

  for (const payload of hostileCases) {
    assert.throws(
      () => validateReceivedAttachment(payload, "attach_audio"),
      (err) => err.message === "unsafe file" && err.code === "unsafe_file"
    );
  }
});

test("D4: float32ToInt16Pcm clips properly and 120s canonical WAV stays under MAX_ATTACH_AUDIO_BYTES", () => {
  const clipped = float32ToInt16Pcm(new Float32Array([-2.5, -1, 0, 1, 2.5, Number.NaN]));
  assert.deepEqual(Array.from(clipped), [-32768, -32768, 0, 32767, 32767, 0]);

  const maxSamples = new Int16Array(ATTACH_AUDIO_MAX_SECONDS * ATTACH_AUDIO_RATE);
  const maxWav = buildCanonicalWav(maxSamples, ATTACH_AUDIO_RATE);
  assert.equal(maxWav.byteLength, 44 + 120 * 16000 * 2);
  assert.ok(maxWav.byteLength < 4194304, `Expected ${maxWav.byteLength} < 4194304`);
  assert.equal(scanWav(maxWav).verdict, "clean");
});

test("C7/C8: prepareImageAttachment rejects oversize, unsupported, and unsafe inputs BEFORE createImageBitmap", async () => {
  let decodeCalls = 0;
  const origCreateImageBitmap = globalThis.createImageBitmap;
  globalThis.createImageBitmap = async () => {
    decodeCalls++;
    throw new Error("createImageBitmap must not be called on rejected inputs");
  };

  const makeMockFile = (bytes, declaredSize = bytes.byteLength, type = "image/png") => ({
    size: declaredSize,
    type,
    async arrayBuffer() {
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    },
  });

  try {
    await assert.rejects(
      prepareImageAttachment(null),
      /Choose a PNG or JPEG image file/
    );
    await assert.rejects(
      prepareImageAttachment(makeMockFile(new Uint8Array(0))),
      /empty/i
    );
    await assert.rejects(
      prepareImageAttachment(makeMockFile(new Uint8Array([0x89, 0x50]), ATTACH_INPUT_MAX_BYTES + 1)),
      /25 MiB/
    );

    const unsupported = [
      new TextEncoder().encode("GIF89a\x01\x00"),
      new TextEncoder().encode("RIFF\x00\x00\x00\x00WEBP"),
      new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
      new TextEncoder().encode("plain text disguised as png"),
    ];
    for (const raw of unsupported) {
      await assert.rejects(
        prepareImageAttachment(makeMockFile(raw)),
        /attach_unsupported_type/
      );
    }

    const unsafeVectors = [
      ["png_trailing_data_zip", /png_trailing_data/],
      ["png_dimensions_width_5000", /png_dimensions/],
      ["png_dimensions_bomb_raw_size", /png_dimensions/],
      ["png_animated_actl", /png_animated/],
      ["jpeg_marker_com", /jpg_marker_not_allowed/],
      ["jpeg_dimensions_width_5000", /jpg_dimensions/],
      ["jpeg_trailing_zip", /jpg_trailing_data/],
    ];
    for (const [vecName, pattern] of unsafeVectors) {
      await assert.rejects(
        prepareImageAttachment(makeMockFile(VECTORS.get(vecName))),
        pattern
      );
    }

    assert.equal(decodeCalls, 0);
  } finally {
    if (origCreateImageBitmap === undefined) delete globalThis.createImageBitmap;
    else globalThis.createImageBitmap = origCreateImageBitmap;
  }
});

test("D2/D3/D: prepareAudioAttachment enforces caps, handles decode failure, and produces canonical WAV", async () => {
  const origAudioContext = globalThis.window.AudioContext;
  const origOfflineCtx = globalThis.window.OfflineAudioContext;

  const makeMockFile = (bytes, declaredSize = bytes.byteLength, type = "audio/mpeg") => ({
    size: declaredSize,
    type,
    async arrayBuffer() {
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    },
  });

  let closedCount = 0;
  let decodeBehavior = "ok";
  let decodedDuration = 1.5;

  globalThis.window.AudioContext = class MockAudioContext {
    async decodeAudioData() {
      if (decodeBehavior === "throw") throw new Error("EncodingError");
      if (decodeBehavior === "empty") return { duration: 0 };
      return { duration: decodedDuration, sampleRate: 44100, numberOfChannels: 2 };
    }
    async close() {
      closedCount++;
    }
  };
  globalThis.window.OfflineAudioContext = class MockOfflineAudioContext {
    constructor(channels, length, sampleRate) {
      this.channels = channels;
      this.length = length;
      this.sampleRate = sampleRate;
      this.destination = {};
    }
    createBufferSource() {
      return { buffer: null, connect() {}, start() {} };
    }
    async startRendering() {
      const samples = new Float32Array(this.length);
      for (let i = 0; i < samples.length; i++) {
        samples[i] = i % 2 === 0 ? 0.5 : -1.5; // exercises [-1, 1] clipping
      }
      return { getChannelData: () => samples };
    }
  };

  try {
    await assert.rejects(prepareAudioAttachment(null), /Choose an audio file/);
    await assert.rejects(prepareAudioAttachment(makeMockFile(new Uint8Array(0))), /empty/i);
    await assert.rejects(
      prepareAudioAttachment(makeMockFile(new Uint8Array(16), ATTACH_INPUT_MAX_BYTES + 1)),
      /25 MiB/
    );

    decodeBehavior = "throw";
    await assert.rejects(
      prepareAudioAttachment(makeMockFile(new Uint8Array([1, 2, 3, 4]))),
      /Could not decode audio file/
    );

    decodeBehavior = "empty";
    await assert.rejects(
      prepareAudioAttachment(makeMockFile(new Uint8Array([1, 2, 3, 4]))),
      /no playable samples/
    );

    decodeBehavior = "ok";
    decodedDuration = 150;
    await assert.rejects(
      prepareAudioAttachment(makeMockFile(new Uint8Array([1, 2, 3, 4]))),
      /120-second duration limit/
    );

    decodedDuration = 0.25;
    const out = await prepareAudioAttachment(makeMockFile(new Uint8Array([1, 2, 3, 4])));
    assert.equal(out.kind, "attach_audio");
    assert.equal(out.mime, "audio/wav");
    assert.equal(out.sampleRate, ATTACH_AUDIO_RATE);
    assert.equal(scanWav(out.bytes).verdict, "clean");
    assert.equal(out.bytes.byteLength, 44 + Math.round(0.25 * ATTACH_AUDIO_RATE) * 2);
    assert.equal(closedCount, 4);
  } finally {
    if (origAudioContext === undefined) delete globalThis.window.AudioContext;
    else globalThis.window.AudioContext = origAudioContext;
    if (origOfflineCtx === undefined) delete globalThis.window.OfflineAudioContext;
    else globalThis.window.OfflineAudioContext = origOfflineCtx;
  }
});

test("Receiver gate fails closed on cross-kind mismatches, invalid kinds, and non-Uint8Array inputs", () => {
  const cleanPng = VECTORS.get("png_valid_minimal");
  const cleanJpg = VECTORS.get("jpeg_valid_minimal");
  const cleanWav = buildCanonicalWav(new Int16Array(160), ATTACH_AUDIO_RATE);

  assert.equal(scanAttachment(cleanWav, "attach_image").verdict, "blocked");
  assert.equal(scanAttachment(cleanPng, "attach_audio").verdict, "blocked");
  assert.equal(scanAttachment(cleanJpg, "attach_audio").verdict, "blocked");

  for (const [payload, kind] of [
    [cleanWav, "attach_image"],
    [cleanPng, "attach_audio"],
    [cleanJpg, "attach_audio"],
    [cleanPng, "text"],
    [cleanPng, "stego"],
    [cleanPng, "unknown_kind"],
    [null, "attach_image"],
    ["not-bytes", "attach_audio"],
  ]) {
    assert.throws(
      () => validateReceivedAttachment(payload, kind),
      (err) => err.message === "unsafe file" && err.code === "unsafe_file"
    );
  }

  assert.ok(ATTACH_IMAGE_MAX_EDGE <= DEFAULT_MAX_IMAGE_DIM);
  assert.ok(ATTACH_IMAGE_MAX_EDGE * ATTACH_IMAGE_MAX_EDGE <= DEFAULT_MAX_IMAGE_PIXELS);
});
