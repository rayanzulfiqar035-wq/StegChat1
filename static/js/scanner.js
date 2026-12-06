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
const MAX_RAW_IMAGE_BYTES = 64 * 1024 * 1024;
const WAV_MIN_SAMPLE_RATE = 8000;
const WAV_MAX_SAMPLE_RATE = 192000;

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

  const byteRate = wav.sampleRate * blockAlign;
  const out = new Uint8Array(44 + wav.dataLength);
  const view = new DataView(out.buffer);

  out.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  view.setUint32(4, 36 + wav.dataLength, true);
  out.set([0x57, 0x41, 0x56, 0x45], 8); // "WAVE"

  out.set([0x66, 0x6d, 0x74, 0x20], 12); // "fmt "
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, wav.numChannels, true);
  view.setUint32(24, wav.sampleRate, true);
  view.setUint32(28, byteRate, true);
  view.setUint16(32, blockAlign, true);
  view.setUint16(34, 16, true);

  out.set([0x64, 0x61, 0x74, 0x61], 36); // "data"
  view.setUint32(40, wav.dataLength, true);
  out.set(wav.rawBytes.subarray(wav.dataOffset, wav.dataOffset + wav.dataLength), 44);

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
