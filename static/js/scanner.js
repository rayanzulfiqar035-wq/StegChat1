/**
 * Read-only structural upload scanner (PNG, WAV, text), WAV cover sanitizer,
 * and pairs-of-values LSB advisory heuristic.
 *
 * // SECURITY: This module is a strict content-validation gate, not an antivirus.
 * All structural parsers fail closed and bound every length before reading.
 */

import { parseWav } from "./audio_stego.js";

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_ALLOWED_CHUNKS = new Set([
  "IHDR",
  "PLTE",
  "IDAT",
  "IEND",
  "tRNS",
  "sRGB",
  "gAMA",
  "cHRM",
  "pHYs",
  "sBIT",
]);
const PNG_ANIMATED_CHUNKS = new Set(["acTL", "fcTL", "fdAT"]);
const PNG_VALID_COLOR_DEPTHS = new Map([
  [0, new Set([1, 2, 4, 8, 16])],
  [2, new Set([8, 16])],
  [3, new Set([1, 2, 4, 8])],
  [4, new Set([8, 16])],
  [6, new Set([8, 16])],
]);
const PNG_COLOR_CHANNELS = new Map([
  [0, 1],
  [2, 3],
  [3, 1],
  [4, 2],
  [6, 4],
]);

export const DEFAULT_MAX_IMAGE_DIM = 4096;
export const DEFAULT_MAX_IMAGE_PIXELS = 16777216;
export const ATTACH_IMAGE_MAX_EDGE = 1600;
export const ATTACH_IMAGE_JPEG_QUALITY = 0.85;
export const ATTACH_INPUT_MAX_BYTES = 26214400;
export const ATTACH_AUDIO_MAX_SECONDS = 120;
export const ATTACH_AUDIO_RATE = 16000;
const MAX_RAW_IMAGE_BYTES = 64 * 1024 * 1024;
const WAV_MIN_SAMPLE_RATE = 8000;
const WAV_MAX_SAMPLE_RATE = 192000;
const JPEG_APP0_MAX_LEN = 64;
const JPEG_ICC_MAX_LEN = 4096;
const JPEG_ICC_PREFIX_BYTES = [0x49, 0x43, 0x43, 0x5f, 0x50, 0x52, 0x4f, 0x46, 0x49, 0x4c, 0x45, 0x00];
const JPEG_SOF_ALLOWED = new Set([0xc0, 0xc1, 0xc2]);

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes, start, end) {
  let crc = 0xffffffff;
  for (let i = start; i < end; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function toUint8(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  return null;
}

function addCode(codes, code) {
  if (!codes.includes(code)) codes.push(code);
}

function isAsciiLetters4(u8, offset) {
  for (let i = 0; i < 4; i++) {
    const b = u8[offset + i];
    if (!((b >= 65 && b <= 90) || (b >= 97 && b <= 122))) return false;
  }
  return true;
}

function isPrintableAscii4(u8, offset) {
  for (let i = 0; i < 4; i++) {
    const b = u8[offset + i];
    if (b < 32 || b > 126) return false;
  }
  return true;
}

function fourcc(u8, offset) {
  return String.fromCharCode(
    u8[offset],
    u8[offset + 1],
    u8[offset + 2],
    u8[offset + 3]
  );
}

/**
 * Validate PNG container structure, CRCs, chunk ordering, and IHDR bounds
 * without inflating IDAT streams or decoding pixels.
 */
export function scanPng(
  bytes,
  { maxDim = DEFAULT_MAX_IMAGE_DIM, maxPixels = DEFAULT_MAX_IMAGE_PIXELS } = {}
) {
  const codes = [];
  try {
    const u8 = toUint8(bytes);
    if (!u8 || u8.byteLength < 8) {
      return { verdict: "blocked", codes: ["png_bad_signature"] };
    }
    for (let i = 0; i < 8; i++) {
      if (u8[i] !== PNG_SIGNATURE[i]) {
        return { verdict: "blocked", codes: ["png_bad_signature"] };
      }
    }

    const totalLen = u8.byteLength;
    const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);

    let offset = 8;
    let chunkIndex = 0;
    let seenIhdr = false;
    let seenIdat = false;
    let inIdat = false;
    let endedIdat = false;
    let seenIend = false;

    while (offset < totalLen) {
      if (seenIend) {
        // Distinguish a valid PNG chunk placed after IEND (png_chunk_order)
        // from raw trailing data (such as an appended ZIP archive).
        if (totalLen - offset >= 12) {
          const trailLen = view.getUint32(offset, false);
          if (
            trailLen <= totalLen - offset - 12 &&
            isAsciiLetters4(u8, offset + 4) &&
            crc32(u8, offset + 4, offset + 8 + trailLen) ===
              view.getUint32(offset + 8 + trailLen, false)
          ) {
            addCode(codes, "png_chunk_order");
            offset += 12 + trailLen;
            continue;
          }
        }
        addCode(codes, "png_trailing_data");
        break;
      }

      if (totalLen - offset < 12) {
        addCode(codes, "png_truncated");
        break;
      }

      const chunkLen = view.getUint32(offset, false);
      // SECURITY: compare declared chunk length against remaining bytes before reading.
      if (chunkLen > totalLen - offset - 12) {
        addCode(codes, "png_truncated");
        break;
      }

      const expectedCrc = view.getUint32(offset + 8 + chunkLen, false);
      const actualCrc = crc32(u8, offset + 4, offset + 8 + chunkLen);
      if (actualCrc !== expectedCrc) {
        addCode(codes, "png_bad_crc");
      }

      const typeOffset = offset + 4;
      const chunkDataStart = offset + 8;
      offset += 12 + chunkLen;

      if (!isAsciiLetters4(u8, typeOffset)) {
        addCode(codes, "png_chunk_not_allowed");
        chunkIndex++;
        continue;
      }

      const ctype = fourcc(u8, typeOffset);

      if (chunkIndex === 0 && ctype !== "IHDR") {
        addCode(codes, "png_bad_ihdr");
      } else if (ctype === "IHDR") {
        if (chunkIndex !== 0 || seenIhdr || chunkLen !== 13) {
          addCode(codes, "png_bad_ihdr");
        } else {
          const width = view.getUint32(chunkDataStart, false);
          const height = view.getUint32(chunkDataStart + 4, false);
          const bitDepth = u8[chunkDataStart + 8];
          const colorType = u8[chunkDataStart + 9];
          const compression = u8[chunkDataStart + 10];
          const filterMethod = u8[chunkDataStart + 11];
          const interlace = u8[chunkDataStart + 12];

          const validDepths = PNG_VALID_COLOR_DEPTHS.get(colorType);
          if (
            !validDepths ||
            !validDepths.has(bitDepth) ||
            compression !== 0 ||
            filterMethod !== 0 ||
            interlace !== 0
          ) {
            addCode(codes, "png_bad_ihdr");
          } else {
            const channels = PNG_COLOR_CHANNELS.get(colorType);
            // SECURITY: check dimension caps before computing pixel product or row bytes.
            if (
              width === 0 ||
              height === 0 ||
              width > maxDim ||
              height > maxDim ||
              width * height > maxPixels
            ) {
              addCode(codes, "png_dimensions");
            } else {
              const rowBytes = Math.ceil((width * channels * bitDepth) / 8);
              const rawBytes = height * rowBytes;
              if (rawBytes > MAX_RAW_IMAGE_BYTES) {
                addCode(codes, "png_dimensions");
              }
            }
          }
        }
        seenIhdr = true;
      } else if (PNG_ANIMATED_CHUNKS.has(ctype)) {
        addCode(codes, "png_animated");
        if (inIdat) {
          endedIdat = true;
          inIdat = false;
        }
      } else if (!PNG_ALLOWED_CHUNKS.has(ctype)) {
        addCode(codes, "png_chunk_not_allowed");
        if (inIdat) {
          endedIdat = true;
          inIdat = false;
        }
      } else if (ctype === "IDAT") {
        if (endedIdat) {
          addCode(codes, "png_chunk_order");
        }
        seenIdat = true;
        inIdat = true;
      } else if (ctype === "PLTE") {
        if (inIdat) {
          endedIdat = true;
          inIdat = false;
        }
        if (seenIdat) {
          addCode(codes, "png_chunk_order");
        }
      } else if (ctype === "IEND") {
        if (inIdat) {
          endedIdat = true;
          inIdat = false;
        }
        seenIend = true;
      } else if (inIdat) {
        endedIdat = true;
        inIdat = false;
      }

      chunkIndex++;
    }

    if (!seenIend && !codes.includes("png_truncated")) {
      addCode(codes, "png_truncated");
    }
    if (seenIend && !seenIdat && !codes.includes("png_truncated")) {
      addCode(codes, "png_missing_idat");
    }
  } catch {
    // SECURITY: fail closed on any unexpected parse error.
    addCode(codes, "png_truncated");
  }

  return { verdict: codes.length ? "blocked" : "clean", codes };
}

function hasIccProfilePrefix(u8, start, payloadLen) {
  if (payloadLen < JPEG_ICC_PREFIX_BYTES.length) return false;
  for (let i = 0; i < JPEG_ICC_PREFIX_BYTES.length; i++) {
    if (u8[start + i] !== JPEG_ICC_PREFIX_BYTES[i]) return false;
  }
  return true;
}

function validateJpegSof(u8, view, payloadStart, payloadLen, maxDim, maxPixels, codes) {
  if (payloadLen < 6) {
    addCode(codes, "jpg_bad_segment");
    return;
  }
  const precision = u8[payloadStart];
  const height = view.getUint16(payloadStart + 1, false);
  const width = view.getUint16(payloadStart + 3, false);
  const numComponents = u8[payloadStart + 5];
  if (
    (precision !== 8 && precision !== 12) ||
    numComponents < 1 ||
    numComponents > 4 ||
    payloadLen !== 6 + 3 * numComponents
  ) {
    addCode(codes, "jpg_bad_segment");
    return;
  }
  for (let c = 0; c < numComponents; c++) {
    const hv = u8[payloadStart + 6 + c * 3 + 1];
    const tq = u8[payloadStart + 6 + c * 3 + 2];
    const h = hv >> 4;
    const v = hv & 0x0f;
    if (h < 1 || h > 4 || v < 1 || v > 4 || tq > 3) {
      addCode(codes, "jpg_bad_segment");
      return;
    }
  }
  // SECURITY: check dimension caps before multiplying to prevent oversized image allocations.
  if (
    width === 0 ||
    height === 0 ||
    width > maxDim ||
    height > maxDim ||
    width * height > maxPixels
  ) {
    addCode(codes, "jpg_dimensions");
  }
}

function validateJpegDqt(u8, payloadStart, payloadEnd, codes) {
  if (payloadStart >= payloadEnd) {
    addCode(codes, "jpg_bad_segment");
    return;
  }
  let p = payloadStart;
  while (p < payloadEnd) {
    const pqTq = u8[p++];
    const pq = pqTq >> 4;
    const tq = pqTq & 0x0f;
    if ((pq !== 0 && pq !== 1) || tq > 3) {
      addCode(codes, "jpg_bad_segment");
      return;
    }
    const tableBytes = pq === 0 ? 64 : 128;
    if (p + tableBytes > payloadEnd) {
      addCode(codes, "jpg_bad_segment");
      return;
    }
    p += tableBytes;
  }
}

function validateJpegDht(u8, payloadStart, payloadEnd, codes) {
  if (payloadStart >= payloadEnd) {
    addCode(codes, "jpg_bad_segment");
    return;
  }
  let p = payloadStart;
  while (p < payloadEnd) {
    if (p + 17 > payloadEnd) {
      addCode(codes, "jpg_bad_segment");
      return;
    }
    const tcTh = u8[p++];
    const tc = tcTh >> 4;
    const th = tcTh & 0x0f;
    if ((tc !== 0 && tc !== 1) || th > 3) {
      addCode(codes, "jpg_bad_segment");
      return;
    }
    let countSum = 0;
    for (let k = 0; k < 16; k++) {
      countSum += u8[p + k];
    }
    p += 16;
    if (countSum > 256 || p + countSum > payloadEnd) {
      addCode(codes, "jpg_bad_segment");
      return;
    }
    p += countSum;
  }
}

/**
 * Validate JPEG container markers, ordering, dimensions, and restricted ICC APP2
 * structure without decoding entropy-coded image data (JavaScript-only).
 */
export function scanJpeg(
  bytes,
  { maxDim = DEFAULT_MAX_IMAGE_DIM, maxPixels = DEFAULT_MAX_IMAGE_PIXELS, allowInputExif = false } = {}
) {
  const codes = [];
  try {
    const u8 = toUint8(bytes);
    if (!u8 || u8.byteLength < 4 || u8[0] !== 0xff || u8[1] !== 0xd8 || u8[2] !== 0xff) {
      return { verdict: "blocked", codes: ["jpg_bad_signature"] };
    }

    const totalLen = u8.byteLength;
    const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);

    let offset = 2;
    let seenSof = false;
    let seenDqt = false;
    let seenDht = false;
    let seenSos = false;
    let seenEoi = false;
    let seenApp1 = false;
    let seenApp2 = false;
    let inEntropy = false;
    let abortedEarly = false;

    while (offset < totalLen) {
      if (seenEoi) {
        addCode(codes, "jpg_trailing_data");
        break;
      }

      if (inEntropy) {
        while (offset < totalLen && u8[offset] !== 0xff) {
          offset++;
        }
        if (offset >= totalLen) {
          addCode(codes, "jpg_truncated");
          break;
        }
        while (offset < totalLen && u8[offset] === 0xff) {
          offset++;
        }
        if (offset >= totalLen) {
          addCode(codes, "jpg_truncated");
          break;
        }
        const esc = u8[offset++];
        if (esc === 0x00 || (esc >= 0xd0 && esc <= 0xd7)) {
          continue;
        }
        inEntropy = false;
        // Rewind 1 byte so the common marker dispatch below consumes `esc`.
        offset--;
      } else {
        if (u8[offset] !== 0xff) {
          addCode(codes, "jpg_bad_segment");
          abortedEarly = true;
          break;
        }
        while (offset < totalLen && u8[offset] === 0xff) {
          offset++;
        }
        if (offset >= totalLen) {
          addCode(codes, "jpg_truncated");
          break;
        }
      }

      const marker = u8[offset++];
      if (marker === 0x00) {
        addCode(codes, "jpg_bad_segment");
        abortedEarly = true;
        break;
      }
      if (marker === 0xd9) {
        seenEoi = true;
        continue;
      }
      if (marker >= 0xd0 && marker <= 0xd7) {
        continue;
      }
      if (marker === 0xd8) {
        addCode(codes, "jpg_bad_order");
        abortedEarly = true;
        break;
      }
      if (marker === 0x01) {
        addCode(codes, "jpg_marker_not_allowed");
        continue;
      }

      if (totalLen - offset < 2) {
        addCode(codes, "jpg_truncated");
        break;
      }
      const segLen = view.getUint16(offset, false);
      if (segLen < 2) {
        addCode(codes, "jpg_bad_segment");
        abortedEarly = true;
        break;
      }
      // SECURITY: compare declared segment length against remaining bytes before reading.
      if (segLen > totalLen - offset) {
        addCode(codes, "jpg_truncated");
        break;
      }

      const payloadStart = offset + 2;
      const payloadEnd = offset + segLen;
      const payloadLen = segLen - 2;
      offset = payloadEnd;

      if (marker === 0xe0) {
        if (seenSos) addCode(codes, "jpg_bad_order");
        if (segLen > JPEG_APP0_MAX_LEN) addCode(codes, "jpg_bad_segment");
      } else if (marker === 0xe1) {
        // SECURITY: receiver and default scanner always reject APP1; only the sender's
        // pre-clean raw input check may allow a single bounded Exif\0\0 APP1 so camera
        // orientation can be applied before Canvas re-encoding drops all EXIF/GPS.
        const isExifPrefix =
          payloadLen >= 6 &&
          u8[payloadStart] === 0x45 &&
          u8[payloadStart + 1] === 0x78 &&
          u8[payloadStart + 2] === 0x69 &&
          u8[payloadStart + 3] === 0x66 &&
          u8[payloadStart + 4] === 0x00 &&
          u8[payloadStart + 5] === 0x00;
        if (!allowInputExif || !isExifPrefix) {
          addCode(codes, "jpg_marker_not_allowed");
        } else {
          if (seenSos || seenApp1) {
            addCode(codes, "jpg_bad_order");
          }
          seenApp1 = true;
        }
      } else if (marker === 0xe2) {
        // SECURITY: only one single-chunk ICC_PROFILE APP2 segment before SOS is allowed;
        // arbitrary APP2 segments remain blocked as jpg_marker_not_allowed.
        if (!hasIccProfilePrefix(u8, payloadStart, payloadLen)) {
          addCode(codes, "jpg_marker_not_allowed");
        } else {
          if (seenSos || seenApp2) {
            addCode(codes, "jpg_bad_order");
          }
          seenApp2 = true;
          if (segLen > JPEG_ICC_MAX_LEN || payloadLen < 14 + 128) {
            addCode(codes, "jpg_bad_segment");
          } else {
            const seq = u8[payloadStart + 12];
            const total = u8[payloadStart + 13];
            const iccStart = payloadStart + 14;
            const iccLen = payloadLen - 14;
            const iccSize = view.getUint32(iccStart, false);
            const hasAcsp =
              u8[iccStart + 36] === 0x61 &&
              u8[iccStart + 37] === 0x63 &&
              u8[iccStart + 38] === 0x73 &&
              u8[iccStart + 39] === 0x70;
            if (seq !== 1 || total !== 1 || iccSize !== iccLen || !hasAcsp) {
              addCode(codes, "jpg_bad_segment");
            }
          }
        }
      } else if (marker === 0xdb) {
        if (seenSos) addCode(codes, "jpg_bad_order");
        validateJpegDqt(u8, payloadStart, payloadEnd, codes);
        seenDqt = true;
      } else if (marker === 0xc4) {
        validateJpegDht(u8, payloadStart, payloadEnd, codes);
        seenDht = true;
      } else if (marker === 0xdd) {
        if (payloadLen !== 2) addCode(codes, "jpg_bad_segment");
      } else if (JPEG_SOF_ALLOWED.has(marker)) {
        if (seenSos || seenSof) {
          addCode(codes, "jpg_bad_order");
        }
        seenSof = true;
        validateJpegSof(u8, view, payloadStart, payloadLen, maxDim, maxPixels, codes);
      } else if (marker === 0xda) {
        if (!seenSof || !seenDqt || !seenDht) {
          addCode(codes, "jpg_bad_order");
        }
        seenSos = true;
        if (payloadLen < 4) {
          addCode(codes, "jpg_bad_segment");
        } else {
          const ns = u8[payloadStart];
          if (ns < 1 || ns > 4 || payloadLen !== 4 + 2 * ns) {
            addCode(codes, "jpg_bad_segment");
          }
        }
        inEntropy = true;
      } else {
        addCode(codes, "jpg_marker_not_allowed");
      }
    }

    if (!seenEoi && !abortedEarly && !codes.includes("jpg_truncated")) {
      addCode(codes, "jpg_truncated");
    }
    if (seenEoi) {
      if (!seenSof) addCode(codes, "jpg_missing_sof");
      if (!seenSos) addCode(codes, "jpg_missing_sos");
    }
  } catch {
    // SECURITY: fail closed on any unexpected parse error.
    addCode(codes, "jpg_truncated");
  }

  return { verdict: codes.length ? "blocked" : "clean", codes };
}

/**
 * Detect attachment format strictly from magic bytes and run the matching
 * structural scanner. Never trusts filenames or sender-declared MIME types.
 */
export function scanAttachment(bytes, kind, options = {}) {
  try {
    const u8 = toUint8(bytes);
    if (!u8) {
      return { verdict: "blocked", codes: ["attach_unsupported_type"], mime: null };
    }
    if (kind === "attach_image") {
      const isPng =
        u8.byteLength >= 8 && PNG_SIGNATURE.every((b, idx) => u8[idx] === b);
      if (isPng) {
        const res = scanPng(u8, options);
        return {
          verdict: res.verdict,
          codes: res.codes,
          mime: res.verdict === "clean" ? "image/png" : null,
        };
      }
      const isJpeg =
        u8.byteLength >= 3 && u8[0] === 0xff && u8[1] === 0xd8 && u8[2] === 0xff;
      if (isJpeg) {
        const res = scanJpeg(u8, options);
        return {
          verdict: res.verdict,
          codes: res.codes,
          mime: res.verdict === "clean" ? "image/jpeg" : null,
        };
      }
      return { verdict: "blocked", codes: ["attach_unsupported_type"], mime: null };
    }
    if (kind === "attach_audio") {
      const res = scanWav(u8);
      return {
        verdict: res.verdict,
        codes: res.codes,
        mime: res.verdict === "clean" ? "audio/wav" : null,
      };
    }
    return { verdict: "blocked", codes: ["attach_unsupported_type"], mime: null };
  } catch {
    // SECURITY: fail closed on any unexpected scanAttachment error.
    return { verdict: "blocked", codes: ["attach_unsupported_type"], mime: null };
  }
}

/**
 * Validate canonical 16-bit PCM RIFF/WAVE structure: RIFF -> fmt  -> data.
 */
export function scanWav(bytes) {
  const codes = [];
  try {
    const u8 = toUint8(bytes);
    if (!u8 || u8.byteLength < 44) {
      return { verdict: "blocked", codes: ["wav_bad_header"] };
    }
    if (fourcc(u8, 0) !== "RIFF" || fourcc(u8, 8) !== "WAVE") {
      return { verdict: "blocked", codes: ["wav_bad_header"] };
    }

    const totalLen = u8.byteLength;
    const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const riffSize = view.getUint32(4, true);

    let offset = 12;
    let chunkIndex = 0;
    let seenFmt = false;
    let seenData = false;
    let endOfData = null;

    let fmtAudioFormat = 0;
    let fmtChannels = 0;
    let fmtBitsPerSample = 0;
    let fmtBlockAlign = 0;

    while (offset < totalLen) {
      if (seenData) {
        if (offset >= 8 + riffSize) {
          addCode(codes, "wav_trailing_data");
          break;
        }
        if (totalLen - offset < 8) {
          addCode(codes, "wav_trailing_data");
          break;
        }
        const csize = view.getUint32(offset + 4, true);
        if (!isPrintableAscii4(u8, offset) || csize > totalLen - offset - 8) {
          addCode(codes, "wav_trailing_data");
          break;
        }
        const cid = fourcc(u8, offset);
        if (cid === "fmt " || cid === "data") {
          addCode(codes, "wav_chunk_order");
        } else {
          addCode(codes, "wav_chunk_not_allowed");
        }
        const pad = csize & 1;
        offset += 8 + csize + pad;
        continue;
      }

      if (totalLen - offset < 8) {
        addCode(codes, "wav_bad_header");
        break;
      }

      const cid = fourcc(u8, offset);
      const csize = view.getUint32(offset + 4, true);
      // SECURITY: bound chunk length against remaining bytes before reading.
      if (csize > totalLen - offset - 8) {
        if (cid === "fmt ") addCode(codes, "wav_bad_fmt");
        else if (cid === "data") addCode(codes, "wav_data_size");
        else addCode(codes, "wav_bad_header");
        break;
      }

      const cdataStart = offset + 8;
      const pad = csize & 1;
      const nextOffset = offset + 8 + csize + pad;

      if (cid === "fmt ") {
        if (seenFmt || seenData) {
          addCode(codes, "wav_chunk_order");
        }
        if (csize !== 16) {
          addCode(codes, "wav_bad_fmt");
        }
        if (csize >= 16) {
          fmtAudioFormat = view.getUint16(cdataStart, true);
          fmtChannels = view.getUint16(cdataStart + 2, true);
          const sampleRate = view.getUint32(cdataStart + 4, true);
          const byteRate = view.getUint32(cdataStart + 8, true);
          fmtBlockAlign = view.getUint16(cdataStart + 12, true);
          fmtBitsPerSample = view.getUint16(cdataStart + 14, true);

          if (fmtAudioFormat !== 1 || fmtBitsPerSample !== 16) {
            addCode(codes, "wav_not_pcm16");
          }
          if (fmtChannels !== 1 && fmtChannels !== 2) {
            addCode(codes, "wav_bad_fmt");
          }
          if (sampleRate < WAV_MIN_SAMPLE_RATE || sampleRate > WAV_MAX_SAMPLE_RATE) {
            addCode(codes, "wav_sample_rate");
          }
          if (fmtAudioFormat === 1 && fmtBitsPerSample === 16) {
            const expectedBlockAlign = fmtChannels * 2;
            if (
              fmtBlockAlign !== expectedBlockAlign ||
              byteRate !== sampleRate * fmtBlockAlign
            ) {
              addCode(codes, "wav_bad_fmt");
            }
          }
        }
        seenFmt = true;
      } else if (cid === "data") {
        if (!seenFmt || seenData) {
          addCode(codes, "wav_chunk_order");
        }
        seenData = true;
        if (csize === 0 || csize % 2 !== 0) {
          addCode(codes, "wav_data_size");
        } else if (
          fmtAudioFormat === 1 &&
          fmtBitsPerSample === 16 &&
          (fmtChannels === 1 || fmtChannels === 2) &&
          fmtBlockAlign === fmtChannels * 2 &&
          csize % fmtBlockAlign !== 0
        ) {
          addCode(codes, "wav_data_size");
        }
        endOfData = Math.min(nextOffset, totalLen);
      } else {
        addCode(codes, "wav_chunk_not_allowed");
      }

      chunkIndex++;
      offset = nextOffset;
    }

    if (!seenFmt || !seenData) {
      if (!codes.length) addCode(codes, "wav_bad_header");
    } else if (!codes.includes("wav_trailing_data") && 8 + riffSize !== totalLen) {
      addCode(codes, "wav_riff_size");
    } else if (
      codes.includes("wav_trailing_data") &&
      endOfData !== null &&
      8 + riffSize !== endOfData
    ) {
      addCode(codes, "wav_riff_size");
    }
  } catch {
    // SECURITY: fail closed on any unexpected parse error.
    addCode(codes, "wav_bad_header");
  }

  return { verdict: codes.length ? "blocked" : "clean", codes };
}

function writeCanonicalWavHeader(out, view, numChannels, sampleRate, dataLength) {
  const blockAlign = numChannels * 2;
  const byteRate = sampleRate * blockAlign;

  out.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  view.setUint32(4, 36 + dataLength, true);
  out.set([0x57, 0x41, 0x56, 0x45], 8); // "WAVE"

  out.set([0x66, 0x6d, 0x74, 0x20], 12); // "fmt "
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, numChannels, true);
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, byteRate, true);
  view.setUint16(32, blockAlign, true);
  view.setUint16(34, 16, true);

  out.set([0x64, 0x61, 0x74, 0x61], 36); // "data"
  view.setUint32(40, dataLength, true);
}

/**
 * Rebuild an arbitrary valid 16-bit PCM WAV cover into a canonical 44-byte header
 * followed solely by the raw `data` sample payload, dropping all extra chunks and
 * trailing bytes. Reuses `parseWav` from `audio_stego.js`.
 */
export function sanitizeWav(bytes) {
  const wav = parseWav(bytes);

  if (wav.numChannels !== 1 && wav.numChannels !== 2) {
    throw new Error(`Unsupported channel count: ${wav.numChannels}`);
  }
  if (wav.sampleRate < WAV_MIN_SAMPLE_RATE || wav.sampleRate > WAV_MAX_SAMPLE_RATE) {
    throw new Error(`Unsupported sample rate: ${wav.sampleRate}`);
  }
  const blockAlign = wav.numChannels * 2;
  if (wav.dataLength === 0 || wav.dataLength % blockAlign !== 0) {
    throw new Error("Invalid data chunk length for channel alignment");
  }

  const out = new Uint8Array(44 + wav.dataLength);
  const view = new DataView(out.buffer);
  writeCanonicalWavHeader(out, view, wav.numChannels, wav.sampleRate, wav.dataLength);
  out.set(wav.rawBytes.subarray(wav.dataOffset, wav.dataOffset + wav.dataLength), 44);

  return out;
}

/**
 * Build a canonical 44-byte mono 16-bit PCM WAV from an `Int16Array` of samples.
 */
export function buildCanonicalWav(samples, rate = ATTACH_AUDIO_RATE) {
  if (!(samples instanceof Int16Array) || samples.length === 0) {
    throw new Error("samples must be a non-empty Int16Array");
  }
  if (!Number.isInteger(rate) || rate < WAV_MIN_SAMPLE_RATE || rate > WAV_MAX_SAMPLE_RATE) {
    throw new Error(`Unsupported sample rate: ${rate}`);
  }
  const dataLength = samples.length * 2;
  const out = new Uint8Array(44 + dataLength);
  const view = new DataView(out.buffer);
  writeCanonicalWavHeader(out, view, 1, rate, dataLength);
  for (let i = 0; i < samples.length; i++) {
    view.setInt16(44 + i * 2, samples[i], true);
  }
  return out;
}

const BIDI_RE = /[\u202a-\u202e\u2066-\u2069]/;
const INVISIBLE_ALWAYS_RE = /[\u200b\u2060\ufeff\u180e]/;
const INVISIBLE_JOINERS_RE = /[\u200c\u200d]/;
const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/;
const DANGEROUS_SCHEME_RE = /(?:^|[^a-z0-9+.-])(?:javascript|data|vbscript|file):/i;
const HTTP_URL_RE = /https?:\/\/([^\s\/?#<>"{}|\\^`]+)/gi;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV4_INT_OR_HEX_RE = /^(?:0x[0-9a-f]+|\d+)$/i;
const IPV6_BRACKET_RE = /^\[[0-9a-f:.]+\]$/i;

function stripPort(hostPort) {
  if (hostPort.startsWith("[")) {
    const close = hostPort.indexOf("]");
    return close === -1 ? hostPort : hostPort.slice(0, close + 1);
  }
  const colon = hostPort.indexOf(":");
  return colon === -1 ? hostPort : hostPort.slice(0, colon);
}

/**
 * Scan message or cover/secret text for spoofing and phishing indicators.
 * Never returns `blocked`.
 */
export function scanText(text, { stegoCarriersExpected = false } = {}) {
  const codes = [];
  if (typeof text !== "string") {
    return { verdict: "suspicious", codes: ["text_control_char"] };
  }

  if (BIDI_RE.test(text)) {
    addCode(codes, "text_bidi_control");
  }
  if (
    INVISIBLE_ALWAYS_RE.test(text) ||
    (!stegoCarriersExpected && INVISIBLE_JOINERS_RE.test(text))
  ) {
    addCode(codes, "text_invisible_char");
  }
  if (CONTROL_CHAR_RE.test(text)) {
    addCode(codes, "text_control_char");
  }
  if (DANGEROUS_SCHEME_RE.test(text)) {
    addCode(codes, "text_url_dangerous_scheme");
  }

  HTTP_URL_RE.lastIndex = 0;
  let match;
  while ((match = HTTP_URL_RE.exec(text)) !== null) {
    const authority = match[1];
    const atIndex = authority.lastIndexOf("@");
    let hostPart = authority;
    if (atIndex !== -1) {
      addCode(codes, "text_url_userinfo");
      hostPart = authority.slice(atIndex + 1);
    }
    const host = stripPort(hostPart).replace(/\.+$/, "");
    if (!host) continue;

    if (IPV4_RE.test(host) || IPV6_BRACKET_RE.test(host) || IPV4_INT_OR_HEX_RE.test(host)) {
      addCode(codes, "text_url_ip_host");
    }
    if (host.split(".").some((label) => label.toLowerCase().startsWith("xn--"))) {
      addCode(codes, "text_url_punycode");
    }
  }

  return { verdict: codes.length ? "suspicious" : "clean", codes };
}

/**
 * Advisory pairs-of-values LSB statistic on PNG RGBA pixels or 16-bit WAV samples.
 * Never blocks; warns (`cover_lsb_suspicious`) only when enough populated pairs
 * show unusually equalized even/odd counts.
 */
export function lsbAdvisory(input, { kind = "png" } = {}) {
  const histogram = new Uint32Array(256);
  let sampleCount = 0;

  if (kind === "png") {
    const pixels = toUint8(input);
    if (!pixels || pixels.length < 4) {
      return { verdict: "clean", codes: [] };
    }
    for (let i = 0; i + 2 < pixels.length; i += 4) {
      histogram[pixels[i]]++;
      histogram[pixels[i + 1]]++;
      histogram[pixels[i + 2]]++;
      sampleCount += 3;
    }
  } else if (kind === "wav") {
    const u8 = toUint8(input);
    if (!u8) return { verdict: "clean", codes: [] };
    let wav;
    try {
      wav = parseWav(u8);
    } catch {
      return { verdict: "clean", codes: [] };
    }
    const view = new DataView(wav.rawBytes.buffer, wav.rawBytes.byteOffset, wav.rawBytes.byteLength);
    for (let i = 0; i < wav.totalSamples; i++) {
      const sample = view.getInt16(wav.dataOffset + i * 2, true);
      histogram[sample & 0xff]++;
      sampleCount++;
    }
  } else {
    return { verdict: "clean", codes: [] };
  }

  if (sampleCount < 1000) {
    return { verdict: "clean", codes: [] };
  }

  let twoTermChiSquare = 0;
  let activePairs = 0;
  for (let k = 0; k < 256; k += 2) {
    const even = histogram[k];
    const odd = histogram[k + 1];
    const total = even + odd;
    if (total < 10) continue;
    const expected = total / 2;
    twoTermChiSquare += (2 * (even - expected) * (even - expected)) / expected;
    activePairs++;
  }

  if (activePairs >= 16 && twoTermChiSquare / activePairs <= 1.5) {
    return { verdict: "suspicious", codes: ["cover_lsb_suspicious"] };
  }
  return { verdict: "clean", codes: [] };
}

/**
 * Replace Unicode bidirectional control characters with visible `[U+XXXX]`
 * markers so received or echoed text cannot silently reorder displayed prose.
 */
export function formatBidiText(text) {
  if (typeof text !== "string") return "";
  return text.replace(/[\u202a-\u202e\u2066-\u2069]/g, (ch) =>
    `[U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`
  );
}

/**
 * Deduplicate scan reason codes across multiple scan results.
 */
export function mergeScanCodes(...codeLists) {
  const merged = [];
  for (const list of codeLists) {
    if (!Array.isArray(list)) continue;
    for (const code of list) addCode(merged, code);
  }
  return merged;
}

/**
 * Build a safe DOM warning banner for suspicious text scan codes.
 */
export function createScanBanner(codes, prefix = "Warning") {
  const banner = document.createElement("div");
  banner.className = "scan-warning-banner";
  banner.setAttribute("role", "alert");
  // SECURITY: only fixed scan reason codes are rendered via textContent.
  banner.textContent = `${prefix}: suspicious indicators (${codes.join(", ")}).`;
  return banner;
}

/**
 * Create an inline warning banner with an explicit "Send anyway" confirmation
 * checkbox for suspicious (non-blocked) sender inputs.
 */
export function createSendConfirmation(onToggle = () => {}) {
  const banner = document.createElement("div");
  banner.className = "scan-confirm-banner is-hidden";
  banner.setAttribute("role", "status");
  banner.setAttribute("aria-live", "polite");

  const textEl = document.createElement("span");
  textEl.className = "scan-confirm-text";

  const label = document.createElement("label");
  label.className = "scan-confirm-label";
  const checkbox = document.createElement("input");
  checkbox.type = "checkbox";
  checkbox.className = "scan-confirm-checkbox";
  checkbox.addEventListener("change", () => onToggle());
  const labelText = document.createElement("span");
  labelText.textContent = "Send anyway";
  label.append(checkbox, labelText);

  banner.append(textEl, label);

  let activeCodes = [];
  return {
    element: banner,
    setCodes(codes) {
      activeCodes = mergeScanCodes(codes);
      if (activeCodes.length === 0) {
        checkbox.checked = false;
        textEl.textContent = "";
        banner.classList.add("is-hidden");
      } else {
        // SECURITY: display only fixed scan codes, never raw content or filenames.
        textEl.textContent = `Warning (${activeCodes.join(", ")}): review before sending.`;
        banner.classList.remove("is-hidden");
      }
    },
    reset() {
      checkbox.checked = false;
    },
    confirmed() {
      return activeCodes.length === 0 || checkbox.checked;
    },
    hasWarnings() {
      return activeCodes.length > 0;
    },
  };
}
