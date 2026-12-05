/**
 * Unit and boundary test suite for audio steganography (WAV 16-bit PCM).
 * Run with: node --test tests/test_audio_stego.mjs
 */
import test from "node:test";
import assert from "node:assert/strict";
import { parseWav, capacityBits, audioUsage, embedAudio, extractAudio } from "../static/js/audio_stego.js";
import { PositionStream } from "../static/js/stego.js";

/**
 * Helper to build synthetic valid or invalid WAV byte arrays with arbitrary chunks.
 */
function createWav({
  numChannels = 1,
  sampleRate = 44100,
  bitsPerSample = 16,
  audioFormat = 1,
  sampleCount = 1000,
  preDataChunks = [],
  postDataChunks = [],
  dataChunkSizeOverride = null,
} = {}) {
  const bytesPerSample = bitsPerSample / 8;
  const actualDataSize = sampleCount * bytesPerSample;
  const recordedDataSize = dataChunkSizeOverride !== null ? dataChunkSizeOverride : actualDataSize;
  const fmtChunkSize = 16;

  function calcChunksSize(chunks) {
    return chunks.reduce((acc, c) => acc + 8 + c.data.length + (c.data.length % 2), 0);
  }

  const preSize = calcChunksSize(preDataChunks);
  const postSize = calcChunksSize(postDataChunks);
  const totalRiffLength = 4 + (8 + fmtChunkSize) + preSize + (8 + recordedDataSize) + postSize;

  const buffer = new ArrayBuffer(8 + totalRiffLength);
  const view = new DataView(buffer);
  const u8 = new Uint8Array(buffer);

  // RIFF header
  u8.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  view.setUint32(4, totalRiffLength, true);
  u8.set([0x57, 0x41, 0x56, 0x45], 8); // "WAVE"

  let offset = 12;

  // fmt chunk
  u8.set([0x66, 0x6d, 0x74, 0x20], offset); // "fmt "
  view.setUint32(offset + 4, fmtChunkSize, true);
  view.setUint16(offset + 8, audioFormat, true);
  view.setUint16(offset + 10, numChannels, true);
  view.setUint32(offset + 12, sampleRate, true);
  view.setUint32(offset + 16, sampleRate * numChannels * bytesPerSample, true);
  view.setUint16(offset + 20, numChannels * bytesPerSample, true);
  view.setUint16(offset + 22, bitsPerSample, true);
  offset += 8 + fmtChunkSize;

  // Pre-data chunks (e.g. LIST)
  for (const chunk of preDataChunks) {
    u8.set(chunk.id, offset);
    view.setUint32(offset + 4, chunk.data.length, true);
    u8.set(chunk.data, offset + 8);
    offset += 8 + chunk.data.length + (chunk.data.length % 2);
  }

  // data chunk
  u8.set([0x64, 0x61, 0x74, 0x61], offset); // "data"
  view.setUint32(offset + 4, recordedDataSize, true);
  offset += 8;

  // Fill sample data
  for (let i = 0; i < sampleCount; i++) {
    if (bitsPerSample === 16) {
      view.setInt16(offset + i * 2, (i * 37) % 32767, true);
    } else if (bitsPerSample === 8) {
      view.setUint8(offset + i, (i * 13) % 256);
    } else if (bitsPerSample === 24) {
      u8[offset + i * 3] = (i * 7) & 0xff;
      u8[offset + i * 3 + 1] = (i * 13) & 0xff;
      u8[offset + i * 3 + 2] = (i * 19) & 0xff;
    } else if (bitsPerSample === 32) {
      view.setInt32(offset + i * 4, i * 1000, true);
    }
  }
  offset += actualDataSize;

  // Post-data chunks (e.g. LIST, metadata)
  for (const chunk of postDataChunks) {
    u8.set(chunk.id, offset);
    view.setUint32(offset + 4, chunk.data.length, true);
    u8.set(chunk.data, offset + 8);
    offset += 8 + chunk.data.length + (chunk.data.length % 2);
  }

  return u8;
}

const testKey = new Uint8Array(32).fill(42);
const wrongKey = new Uint8Array(32).fill(99);

// 1. stereo WAV roundtrip
test("1. stereo WAV roundtrip", async () => {
  const stereoWav = createWav({ numChannels: 2, sampleCount: 6000 });
  const parsed = parseWav(stereoWav);
  assert.equal(parsed.numChannels, 2);
  assert.equal(parsed.totalSamples, 6000);

  const payload = new TextEncoder().encode("Top-secret two-channel stereo message!");
  const { wavBytes: stegoWav, changedSamples } = await embedAudio(stereoWav, payload, testKey);
  assert.equal(stegoWav.byteLength, stereoWav.byteLength);
  assert.ok(changedSamples > 0);

  const extracted = await extractAudio(stegoWav, testKey);
  assert.deepEqual(extracted, payload);
  assert.equal(new TextDecoder().decode(extracted), "Top-secret two-channel stereo message!");
});

// 2. WAV with an extra LIST chunk before AND after data chunk, roundtrip + header/chunk bytes identical
test("2. WAV with an extra LIST chunk before AND after the data chunk, roundtrip + header/chunk bytes identical", async () => {
  const listId = new Uint8Array([0x4c, 0x49, 0x53, 0x54]); // "LIST"
  const preList = { id: listId, data: new TextEncoder().encode("INFOISFTLavf58.20.100") };
  const postList = { id: listId, data: new TextEncoder().encode("INFOCREDTeamStegChat") };

  const wavWithBothLists = createWav({
    numChannels: 1,
    sampleCount: 5000,
    preDataChunks: [preList],
    postDataChunks: [postList],
  });

  const parsed = parseWav(wavWithBothLists);
  const payload = new TextEncoder().encode("LIST chunk test: both pre and post preserved!");
  const { wavBytes: stegoWav } = await embedAudio(wavWithBothLists, payload, testKey);

  // Exact file size must match
  assert.equal(stegoWav.byteLength, wavWithBothLists.byteLength);

  // Bytes before data chunk must be 100% identical
  const preOriginal = wavWithBothLists.subarray(0, parsed.dataOffset);
  const preStego = stegoWav.subarray(0, parsed.dataOffset);
  assert.deepEqual(preStego, preOriginal);

  // Bytes after data chunk (post-data LIST) must be 100% identical
  const postOffset = parsed.dataOffset + parsed.dataLength;
  const postOriginal = wavWithBothLists.subarray(postOffset);
  const postStego = stegoWav.subarray(postOffset);
  assert.deepEqual(postStego, postOriginal);

  // Extraction must succeed
  const extracted = await extractAudio(stegoWav, testKey);
  assert.deepEqual(extracted, payload);
});

// 3. Separate rejection tests: 8-bit, 24-bit, float (format 3), compressed (format 2), non-RIFF, truncated data chunk
test("3. separate rejection tests: 8-bit, 24-bit, float (format 3), compressed (format 2), non-RIFF, truncated data chunk", () => {
  // 8-bit
  const wav8 = createWav({ bitsPerSample: 8, sampleCount: 1000 });
  assert.throws(() => parseWav(wav8), /Unsupported bit depth: expected 16-bit PCM, got 8-bit/);

  // 24-bit
  const wav24 = createWav({ bitsPerSample: 24, sampleCount: 1000 });
  assert.throws(() => parseWav(wav24), /Unsupported bit depth: expected 16-bit PCM, got 24-bit/);

  // float (format 3)
  const wavFloat = createWav({ audioFormat: 3, bitsPerSample: 16, sampleCount: 1000 });
  assert.throws(() => parseWav(wavFloat), /Unsupported audio format: expected 16-bit linear PCM \(format 1\), got format 3/);

  // compressed (format 2, Microsoft ADPCM)
  const wavCompressed = createWav({ audioFormat: 2, bitsPerSample: 16, sampleCount: 1000 });
  assert.throws(() => parseWav(wavCompressed), /Unsupported audio format: expected 16-bit linear PCM \(format 1\), got format 2/);

  // non-RIFF
  const nonRiff = createWav({ sampleCount: 1000 });
  nonRiff.set([0x46, 0x4c, 0x41, 0x43], 0); // "fLaC"
  assert.throws(() => parseWav(nonRiff), /not a RIFF file/);

  // truncated data chunk (buffer is sliced short so data chunk claims 2000 bytes, but buffer has only 100 bytes of data)
  const baseWav = createWav({ sampleCount: 1000 });
  const parsedBase = parseWav(baseWav);
  const truncated = baseWav.slice(0, parsedBase.dataOffset + 100);
  assert.throws(() => parseWav(truncated), /data chunk extends beyond file length/);
});

// 4. Tamper test: flip one LSB in the stego WAV, extraction must fail cleanly
test("4. tamper test: flip one LSB in the stego WAV, extraction must fail cleanly", async () => {
  const wav = createWav({ numChannels: 1, sampleCount: 5000 });
  const payload = new Uint8Array(50).fill(0x55);

  const { wavBytes: stegoWav } = await embedAudio(wav, payload, testKey);

  // Extract from pristine stego WAV works
  const pristine = await extractAudio(stegoWav, testKey);
  assert.deepEqual(pristine, payload);

  // Locate the exact sample corresponding to the very first bit of the 4-byte length header
  const parsed = parseWav(stegoWav);
  const stream = new PositionStream(testKey, parsed.totalSamples);
  const firstSampleIndex = await stream.next();

  // Flip that exact sample's LSB in a tampered copy
  const tamperedWav = stegoWav.slice();
  const tamperedView = new DataView(tamperedWav.buffer, tamperedWav.byteOffset, tamperedWav.byteLength);
  const byteOffset = parsed.dataOffset + firstSampleIndex * 2;
  const currentVal = tamperedView.getInt16(byteOffset, true);
  tamperedView.setInt16(byteOffset, currentVal ^ 1, true);

  // Flipping the length header's MSB changes length from 50 (0x00000032) to 2147483698 (0x80000032)
  // This exceeds the 10% capacity, so extraction cleanly throws "no message or wrong key"
  await assert.rejects(
    () => extractAudio(tamperedWav, testKey),
    /no message or wrong key/
  );
});

// 5. Exact boundary: payload at exactly 10% passes, one byte over throws; just above 5% warns, at 5% does not
test("5. exact boundary: payload at exactly 10% passes, one byte over throws; just above 5% warns, at 5% does not", () => {
  // Let totalSamples = 10,000 samples.
  // 10% of 10,000 = 1,000 bits.
  // Total bits = (payloadLength + 4) * 8.
  // (payloadLength + 4) * 8 = 1000 => payloadLength + 4 = 125 => payloadLength = 121 bytes.
  const totalSamples = 10000;

  // Exactly 10%: 121 bytes payload -> 125 * 8 = 1000 bits (0.10000)
  const usageExact10 = audioUsage(121, totalSamples);
  assert.equal(usageExact10.usedFraction, 0.10);
  assert.equal(usageExact10.warning, true);

  // One byte over 10%: 122 bytes payload -> 126 * 8 = 1008 bits (> 10%) -> throws
  assert.throws(
    () => audioUsage(122, totalSamples),
    /Payload exceeds 10% of audio capacity/
  );

  // Let totalSamples = 8,000 samples:
  // 5% of 8,000 = 400 bits.
  // 400 bits / 8 = 50 bytes total => payloadLength = 50 - 4 = 46 bytes.
  const samples8k = 8000;

  // At exactly 5.0%: 46 bytes payload -> (46 + 4) * 8 = 400 bits => 400 / 8000 = 0.05 (5.0%)
  const usageExact5 = audioUsage(46, samples8k);
  assert.equal(usageExact5.usedFraction, 0.05);
  assert.equal(usageExact5.warning, false); // "Warn if > 5%", so <= 5% must NOT warn

  // Just above 5%: 47 bytes payload -> (47 + 4) * 8 = 408 bits => 408 / 8000 = 0.051 (5.1%)
  const usageJustAbove5 = audioUsage(47, samples8k);
  assert.equal(usageJustAbove5.usedFraction, 0.051);
  assert.equal(usageJustAbove5.warning, true);
});
