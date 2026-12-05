/**
 * Audio steganography module for 16-bit PCM WAV carriers.
 * Specification & design:
 * - WAV only, 16-bit linear PCM (format tag 1).
 * - Big-endian 4-byte payload length header: [length: 4 bytes BE][payload bytes].
 * - Length indicates the byte count of the payload following the header.
 * - Key-derived pseudorandom sample positions reusing PositionStream from stego.js.
 * - LSB replace mode on selected 16-bit samples: (sample & ~1) | bit.
 * - RIFF parser preserves all headers and non-data chunks (e.g. LIST) verbatim.
 * - Capacity: total samples = dataBytes / 2.
 * - Refuses embedding if payload bits > 10% of samples.
 * - Warns if payload bits > 5% of samples.
 */

import { PositionStream } from "./stego.js";

const RIFF_MAGIC = 0x46464952; // "RIFF" in Little-Endian
const WAVE_MAGIC = 0x45564157; // "WAVE" in Little-Endian
const FMT_MAGIC  = 0x20746d66; // "fmt " in Little-Endian
const DATA_MAGIC = 0x61746164; // "data" in Little-Endian

function bytes(value, name) {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
  return value;
}

/**
 * Parses and validates a WAV file buffer.
 * Enforces:
 * - Valid RIFF and WAVE signatures.
 * - Exactly format tag 1 (WAVE_FORMAT_PCM).
 * - Exactly 16 bits per sample.
 * - Valid data chunk with even byte length.
 *
 * @param {ArrayBuffer | Uint8Array} buffer - Raw audio file bytes.
 * @returns {{
 *   rawBytes: Uint8Array,
 *   numChannels: number,
 *   sampleRate: number,
 *   bitsPerSample: number,
 *   dataOffset: number,
 *   dataLength: number,
 *   totalSamples: number
 * }}
 */
export function parseWav(buffer) {
  const u8 = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (u8.byteLength < 44) {
    throw new Error("File is too small to be a valid WAV file");
  }

  const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);

  if (view.getUint32(0, true) !== RIFF_MAGIC) {
    throw new Error("Invalid audio format: not a RIFF file");
  }

  if (view.getUint32(8, true) !== WAVE_MAGIC) {
    throw new Error("Invalid audio format: not a WAVE file");
  }

  let offset = 12;
  let fmtParsed = false;
  let audioFormat = 0;
  let numChannels = 0;
  let sampleRate = 0;
  let bitsPerSample = 0;
  let dataOffset = -1;
  let dataLength = 0;

  while (offset + 8 <= u8.byteLength) {
    const chunkId = view.getUint32(offset, true);
    const chunkSize = view.getUint32(offset + 4, true);
    const chunkDataOffset = offset + 8;

    if (chunkId === FMT_MAGIC) {
      if (chunkSize < 16) {
        throw new Error("Corrupt WAV: fmt chunk too small");
      }
      if (chunkDataOffset + chunkSize > u8.byteLength) {
        throw new Error("Corrupt WAV: fmt chunk truncated");
      }
      audioFormat = view.getUint16(chunkDataOffset, true);
      numChannels = view.getUint16(chunkDataOffset + 2, true);
      sampleRate = view.getUint32(chunkDataOffset + 4, true);
      bitsPerSample = view.getUint16(chunkDataOffset + 14, true);
      fmtParsed = true;
    } else if (chunkId === DATA_MAGIC) {
      if (!fmtParsed) {
        throw new Error("Corrupt WAV: data chunk appeared before fmt chunk");
      }
      dataOffset = chunkDataOffset;
      dataLength = chunkSize;
      break;
    }

    // Advance to next chunk, accounting for 2-byte word padding
    offset += 8 + chunkSize + (chunkSize % 2);
  }

  if (!fmtParsed) {
    throw new Error("Missing fmt chunk in WAV file");
  }
  if (dataOffset === -1) {
    throw new Error("Missing data chunk in WAV file");
  }
  if (dataOffset + dataLength > u8.byteLength) {
    throw new Error("Corrupt WAV: data chunk extends beyond file length");
  }
  if (audioFormat !== 1) {
    throw new Error(`Unsupported audio format: expected 16-bit linear PCM (format 1), got format ${audioFormat}`);
  }
  if (bitsPerSample !== 16) {
    throw new Error(`Unsupported bit depth: expected 16-bit PCM, got ${bitsPerSample}-bit`);
  }
  if (numChannels < 1) {
    throw new Error("Invalid channel count in WAV header");
  }
  if (dataLength % 2 !== 0) {
    throw new Error("Invalid data chunk: sample byte count must be even");
  }

  const totalSamples = Math.floor(dataLength / 2);
  if (totalSamples < 32) {
    throw new Error("WAV file contains too few samples to carry steganographic data");
  }

  return {
    rawBytes: u8,
    numChannels,
    sampleRate,
    bitsPerSample,
    dataOffset,
    dataLength,
    totalSamples,
  };
}

/**
 * Returns available capacity in bits (1 bit per 16-bit sample).
 *
 * @param {number} totalSamples
 * @returns {number}
 */
export function capacityBits(totalSamples) {
  if (!Number.isSafeInteger(totalSamples) || totalSamples < 1) {
    throw new Error("Invalid sample count");
  }
  return totalSamples;
}

/**
 * Checks payload usage against audio-specific capacity constraints:
 * - Total bits = (payloadLength + 4) * 8
 * - Hard refusal if usedFraction > 0.10 (10%)
 * - Warning if usedFraction > 0.05 (5%)
 *
 * @param {number} payloadLength - Length of payload in bytes (excluding 4-byte header).
 * @param {number} totalSamples - Number of 16-bit PCM samples.
 * @returns {{ usedFraction: number, warning: boolean }}
 */
export function audioUsage(payloadLength, totalSamples) {
  if (!Number.isSafeInteger(payloadLength) || payloadLength < 0) {
    throw new Error("Invalid payload length");
  }
  const totalBits = (payloadLength + 4) * 8;
  const cap = capacityBits(totalSamples);
  const usedFraction = totalBits / cap;

  if (usedFraction > 0.10) {
    throw new Error("Payload exceeds 10% of audio capacity");
  }
  return {
    usedFraction,
    warning: usedFraction > 0.05,
  };
}

/**
 * Embeds a payload into a WAV audio file buffer using LSB replacement.
 *
 * @param {ArrayBuffer | Uint8Array} wavBuffer - Source WAV audio file bytes.
 * @param {Uint8Array} payloadBytes - Bytes to embed (typically IV || ciphertext+tag).
 * @param {Uint8Array} keyBytes - 256-bit stego positions key.
 * @returns {Promise<{
 *   wavBytes: Uint8Array,
 *   usedFraction: number,
 *   warning: boolean,
 *   changedSamples: number
 * }>}
 */
export async function embedAudio(wavBuffer, payloadBytes, keyBytes) {
  bytes(payloadBytes, "Payload");
  bytes(keyBytes, "Key");

  const wav = parseWav(wavBuffer);
  const metrics = audioUsage(payloadBytes.length, wav.totalSamples);

  // Construct frame: [4-byte big-endian length][payload bytes]
  const frame = new Uint8Array(payloadBytes.length + 4);
  new DataView(frame.buffer).setUint32(0, payloadBytes.length, false);
  frame.set(payloadBytes, 4);

  // Clone raw bytes so input buffer is unmodified and all headers/extra chunks stay verbatim
  const output = wav.rawBytes.slice();
  const dataView = new DataView(output.buffer, output.byteOffset, output.byteLength);

  const positions = new PositionStream(keyBytes, wav.totalSamples);
  let changedSamples = 0;

  for (const byte of frame) {
    for (let bit = 7; bit >= 0; bit--) {
      const sampleIndex = await positions.next();
      const sampleByteOffset = wav.dataOffset + sampleIndex * 2;
      const originalSample = dataView.getInt16(sampleByteOffset, true);
      const desiredBit = (byte >>> bit) & 1;

      if ((originalSample & 1) !== desiredBit) {
        // LSB replace: preserve top 15 bits, replace LSB
        const modifiedSample = (originalSample & ~1) | desiredBit;
        dataView.setInt16(sampleByteOffset, modifiedSample, true);
        changedSamples++;
      }
    }
  }

  return {
    wavBytes: output,
    usedFraction: metrics.usedFraction,
    warning: metrics.warning,
    changedSamples,
  };
}

/**
 * Extracts embedded payload bytes from a stego WAV audio file buffer.
 *
 * @param {ArrayBuffer | Uint8Array} wavBuffer - Stego WAV audio file bytes.
 * @param {Uint8Array} keyBytes - 256-bit stego positions key.
 * @returns {Promise<Uint8Array>}
 */
export async function extractAudio(wavBuffer, keyBytes) {
  bytes(keyBytes, "Key");

  const wav = parseWav(wavBuffer);
  const dataView = new DataView(wav.rawBytes.buffer, wav.rawBytes.byteOffset, wav.rawBytes.byteLength);
  const positions = new PositionStream(keyBytes, wav.totalSamples);

  async function readByte() {
    let result = 0;
    for (let bit = 0; bit < 8; bit++) {
      const sampleIndex = await positions.next();
      const sampleByteOffset = wav.dataOffset + sampleIndex * 2;
      const sample = dataView.getInt16(sampleByteOffset, true);
      result = (result << 1) | (sample & 1);
    }
    return result;
  }

  // 1. Read 4-byte big-endian length header
  const header = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    header[i] = await readByte();
  }
  const payloadLength = new DataView(header.buffer).getUint32(0, false);

  // 2. Validate payload length against capacity BEFORE reading payload
  try {
    audioUsage(payloadLength, wav.totalSamples);
  } catch {
    throw new Error("no message or wrong key");
  }

  // 3. Read payload bytes
  const payload = new Uint8Array(payloadLength);
  for (let i = 0; i < payloadLength; i++) {
    payload[i] = await readByte();
  }

  return payload;
}
