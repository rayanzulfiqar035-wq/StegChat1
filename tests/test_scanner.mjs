/**
 * Unit, vector-parity, sanitizeWav, scanText, lsbAdvisory, and Chrome B3 tests
 * for `static/js/scanner.js`.
 * Run with: node --test tests/test_scanner.mjs
 */

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  scanPng,
  scanJpeg,
  scanWav,
  scanAttachment,
  scanText,
  sanitizeWav,
  buildCanonicalWav,
  lsbAdvisory,
  ATTACH_IMAGE_MAX_EDGE,
  ATTACH_IMAGE_JPEG_QUALITY,
  ATTACH_INPUT_MAX_BYTES,
  ATTACH_AUDIO_MAX_SECONDS,
  ATTACH_AUDIO_RATE,
} from "../static/js/scanner.js";
import { embedAudio, extractAudio } from "../static/js/audio_stego.js";

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const vectorsDoc = JSON.parse(
  await fs.readFile(path.join(ROOT_DIR, "tests", "scan_vectors.json"), "utf8")
);
const VECTORS = vectorsDoc.vectors;
const VECTOR_BY_NAME = new Map(VECTORS.map((v) => [v.name, v]));

function b64ToU8(b64) {
  return new Uint8Array(Buffer.from(b64, "base64"));
}

test("B1/B2/B4/B5/B11/14A: scanPng, scanJpeg, and scanWav match every vector in scan_vectors.json", () => {
  for (const vec of VECTORS) {
    const bytes = b64ToU8(vec.data_b64);
    const res =
      vec.kind === "png"
        ? scanPng(bytes)
        : vec.kind === "jpeg"
        ? scanJpeg(bytes)
        : scanWav(bytes);
    assert.equal(res.verdict, vec.expected_verdict, `verdict mismatch for ${vec.name}`);
    assert.deepEqual(
      [...res.codes].sort(),
      [...vec.expected_codes].sort(),
      `codes mismatch for ${vec.name}`
    );
  }
});

test("B2: 4096x4096 PNG passes default cap and fails when pixel cap is lowered", () => {
  // Build minimal 4096x4096 8-bit RGBA PNG by patching IHDR from minimal vector
  const minimal = b64ToU8(VECTOR_BY_NAME.get("png_valid_minimal").data_b64).slice();
  const view = new DataView(minimal.buffer);
  view.setUint32(16, 4096, false);
  view.setUint32(20, 4096, false);
  minimal[24] = 8;
  minimal[25] = 6; // RGBA
  // Compute CRC32 for IHDR (bytes 12..29)
  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crcTable[n] = c >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 12; i < 29; i++) crc = crcTable[(crc ^ minimal[i]) & 0xff] ^ (crc >>> 8);
  view.setUint32(29, (crc ^ 0xffffffff) >>> 0, false);

  assert.deepEqual(scanPng(minimal), { verdict: "clean", codes: [] });
  assert.deepEqual(scanPng(minimal, { maxPixels: 16_000_000 }), {
    verdict: "blocked",
    codes: ["png_dimensions"],
  });
});

test("B6/B7/B8: sanitizeWav strips extra chunks/trailing bytes, rejects bad inputs, and round-trips embedAudio/extractAudio", async () => {
  // Build a WAV with enough samples (4000) + LIST before & after data + trailing junk
  const sampleCount = 4000;
  const dataLen = sampleCount * 2;
  const listBefore = new TextEncoder().encode("INFOabcd");
  const listAfter = new TextEncoder().encode("INFOefgh");
  const trailing = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
  const riffBodyLen = 4 + (8 + 16) + (8 + listBefore.length) + (8 + dataLen) + (8 + listAfter.length);

  const raw = new Uint8Array(8 + riffBodyLen + trailing.length);
  const v = new DataView(raw.buffer);
  raw.set([0x52, 0x49, 0x46, 0x46], 0);
  v.setUint32(4, riffBodyLen, true);
  raw.set([0x57, 0x41, 0x56, 0x45], 8);
  let off = 12;
  raw.set([0x66, 0x6d, 0x74, 0x20], off);
  v.setUint32(off + 4, 16, true);
  v.setUint16(off + 8, 1, true);
  v.setUint16(off + 10, 1, true);
  v.setUint32(off + 12, 44100, true);
  v.setUint32(off + 16, 88200, true);
  v.setUint16(off + 20, 2, true);
  v.setUint16(off + 22, 16, true);
  off += 24;
  raw.set([0x4c, 0x49, 0x53, 0x54], off);
  v.setUint32(off + 4, listBefore.length, true);
  raw.set(listBefore, off + 8);
  off += 8 + listBefore.length;
  raw.set([0x64, 0x61, 0x74, 0x61], off);
  v.setUint32(off + 4, dataLen, true);
  const originalSamplesOffset = off + 8;
  for (let i = 0; i < sampleCount; i++) {
    v.setInt16(originalSamplesOffset + i * 2, (i * 17 - 1000) & 0xffff, true);
  }
  off += 8 + dataLen;
  raw.set([0x4c, 0x49, 0x53, 0x54], off);
  v.setUint32(off + 4, listAfter.length, true);
  raw.set(listAfter, off + 8);
  off += 8 + listAfter.length;
  raw.set(trailing, off);

  assert.equal(scanWav(raw).verdict, "blocked");

  const sanitized = sanitizeWav(raw);
  assert.deepEqual(scanWav(sanitized), { verdict: "clean", codes: [] });
  assert.equal(sanitized.byteLength, 44 + dataLen);
  assert.deepEqual(
    sanitized.subarray(44),
    raw.subarray(originalSamplesOffset, originalSamplesOffset + dataLen)
  );

  // B7: sanitizeWav rejects whatever parseWav rejects
  for (const badName of ["wav_not_pcm16_8bit", "wav_bad_header_too_short", "wav_bad_header_not_riff"]) {
    const badBytes = b64ToU8(VECTOR_BY_NAME.get(badName).data_b64);
    assert.throws(() => sanitizeWav(badBytes));
  }

  // B8: embedAudio + extractAudio round-trip on sanitized cover
  const key = new Uint8Array(32).fill(7);
  const secret = new TextEncoder().encode("sanitized wav round-trip");
  const embedded = await embedAudio(sanitized, secret, key);
  assert.deepEqual(scanWav(embedded.wavBytes), { verdict: "clean", codes: [] });
  const extracted = await extractAudio(embedded.wavBytes, key);
  assert.deepEqual(extracted, secret);
});

test("B9/B10: scanText detects bidi, invisible, control, and dangerous URLs accurately", () => {
  assert.deepEqual(scanText("Hello, Bob! Meet at 14:30."), { verdict: "clean", codes: [] });

  assert.deepEqual(scanText("hi \u202eexe.cod"), {
    verdict: "suspicious",
    codes: ["text_bidi_control"],
  });
  assert.deepEqual(scanText("hi\u200bthere"), {
    verdict: "suspicious",
    codes: ["text_invisible_char"],
  });
  assert.deepEqual(scanText("hi\u200cthere"), {
    verdict: "suspicious",
    codes: ["text_invisible_char"],
  });
  assert.deepEqual(scanText("hi\u200cthere", { stegoCarriersExpected: true }), {
    verdict: "clean",
    codes: [],
  });

  assert.deepEqual(scanText("bad\x07bell\t\r\n"), {
    verdict: "suspicious",
    codes: ["text_control_char"],
  });

  assert.deepEqual(scanText("click javascript:alert(1)"), {
    verdict: "suspicious",
    codes: ["text_url_dangerous_scheme"],
  });
  assert.deepEqual(scanText("http://203.0.113.5/x"), {
    verdict: "suspicious",
    codes: ["text_url_ip_host"],
  });
  assert.deepEqual(scanText("http://xn--pple-43d.com"), {
    verdict: "suspicious",
    codes: ["text_url_punycode"],
  });
  assert.deepEqual(scanText("http://trusted.com@evil.example"), {
    verdict: "suspicious",
    codes: ["text_url_userinfo"],
  });
  assert.deepEqual(scanText("https://example.com/page"), {
    verdict: "clean",
    codes: [],
  });
});

test("lsbAdvisory flags heavily equalized LSB pairs without blocking normal covers", () => {
  const equalized = new Uint8Array(4000 * 4);
  for (let i = 0; i < 4000; i++) {
    const base = ((Math.floor(i / 2) * 7) % 120) * 2;
    const val = base + (i % 2); // exact equalized (2k, 2k+1) counts across 120 pairs
    equalized[i * 4] = val;
    equalized[i * 4 + 1] = val;
    equalized[i * 4 + 2] = val;
    equalized[i * 4 + 3] = 255;
  }
  assert.deepEqual(lsbAdvisory(equalized, { kind: "png" }), {
    verdict: "suspicious",
    codes: ["cover_lsb_suspicious"],
  });

  const skewed = new Uint8Array(4000 * 4);
  for (let i = 0; i < 4000; i++) {
    const val = ((i * 7) % 120) * 2; // all even, zero odd
    skewed[i * 4] = val;
    skewed[i * 4 + 1] = val;
    skewed[i * 4 + 2] = val;
    skewed[i * 4 + 3] = 255;
  }
  assert.deepEqual(lsbAdvisory(skewed, { kind: "png" }), { verdict: "clean", codes: [] });
});

test("B13: malformed inputs and 2^32 lengths fail closed without throwing", () => {
  for (const bad of [
    new Uint8Array(0),
    new Uint8Array([0x89]),
    new Uint8Array(crypto.randomBytes(256)),
    null,
  ]) {
    const p = scanPng(bad);
    const w = scanWav(bad);
    assert.equal(p.verdict, "blocked");
    assert.ok(p.codes.length >= 1);
    assert.equal(w.verdict, "blocked");
    assert.ok(w.codes.length >= 1);
  }

  const validPng = b64ToU8(VECTOR_BY_NAME.get("png_valid_minimal").data_b64);
  const hugePng = new Uint8Array(validPng.length + 12);
  hugePng.set(validPng.subarray(0, 33), 0); // signature + IHDR
  new DataView(hugePng.buffer).setUint32(33, 0xffffffff, false);
  hugePng.set([0x49, 0x44, 0x41, 0x54], 37);
  assert.deepEqual(scanPng(hugePng), { verdict: "blocked", codes: ["png_truncated"] });
});

test("B3: Chrome canvas.toBlob PNG produced by stego.js embed passes scanPng", async (t) => {
  const chromePath = process.env.CHROME_BIN || "C:/Program Files/Google/Chrome/Application/chrome.exe";
  try {
    await fs.access(chromePath);
  } catch {
    t.skip("Chrome binary not available");
    return;
  }

  const mimeTypes = {
    ".html": "text/html",
    ".js": "application/javascript",
    ".mjs": "application/javascript",
  };

  const server = http.createServer(async (req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    if (urlPath === "/probe.html") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<!doctype html><meta charset=utf-8><title>B3 Probe</title>");
      return;
    }
    const safePath = path.normalize(urlPath).replace(/^(\.\.(\/|\\|$))+/, "");
    const fullPath = path.join(ROOT_DIR, safePath);
    if (!fullPath.startsWith(path.join(ROOT_DIR, "static"))) {
      res.writeHead(404);
      res.end();
      return;
    }
    try {
      const content = await fs.readFile(fullPath);
      const ext = path.extname(fullPath);
      res.writeHead(200, { "Content-Type": mimeTypes[ext] || "application/octet-stream" });
      res.end(content);
    } catch {
      res.writeHead(404);
      res.end();
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-b3-"));
  let chrome;
  let ws;
  try {
    chrome = spawn(
      chromePath,
      [
        "--headless=new",
        "--disable-gpu",
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        `--user-data-dir=${profile}`,
        "--no-first-run",
        "--no-default-browser-check",
        `http://127.0.0.1:${port}/probe.html`,
      ],
      { windowsHide: true, stdio: "ignore" }
    );

    let debug;
    for (let i = 0; i < 60; i++) {
      try {
        debug = (await fs.readFile(path.join(profile, "DevToolsActivePort"), "utf8"))
          .trim()
          .split("\n");
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    assert.ok(debug, "Chrome debugging endpoint did not start");

    ws = new WebSocket(`ws://127.0.0.1:${debug[0]}${debug[1]}`);
    await new Promise((res, rej) => {
      ws.onopen = res;
      ws.onerror = rej;
    });
    let nextId = 0;
    const pending = new Map();
    ws.onmessage = ({ data }) => {
      const m = JSON.parse(data);
      if (m.id && pending.has(m.id)) {
        const p = pending.get(m.id);
        pending.delete(m.id);
        if (m.error) p.reject(new Error(m.error.message));
        else p.resolve(m.result);
      }
    };
    const call = (method, params = {}, sessionId) =>
      new Promise((resolve, reject) => {
        const id = ++nextId;
        pending.set(id, { resolve, reject });
        ws.send(JSON.stringify({ id, method, params, sessionId }));
      });

    const { targetInfos } = await call("Target.getTargets");
    const target = targetInfos.find((ti) => ti.type === "page");
    const { sessionId } = await call("Target.attachToTarget", {
      targetId: target.targetId,
      flatten: true,
    });

    // Wait for probe.html to finish loading (avoid evaluating while still on about:blank)
    for (let i = 0; i < 60; i++) {
      const check = await call(
        "Runtime.evaluate",
        {
          expression:
            "location.pathname === '/probe.html' && document.readyState === 'complete'",
          returnByValue: true,
        },
        sessionId
      );
      if (check.result?.value) break;
      await new Promise((r) => setTimeout(r, 50));
    }

    const evalRes = await call(
      "Runtime.evaluate",
      {
        expression: `(async () => {
          const { embed, pngBlob } = await import("/static/js/stego.js");
          const { scanPng } = await import("/static/js/scanner.js");
          const canvas = document.createElement("canvas");
          canvas.width = 256;
          canvas.height = 256;
          const ctx = canvas.getContext("2d");
          const img = ctx.createImageData(256, 256);
          for (let i = 0; i < img.data.length; i += 4) {
            img.data[i] = (i * 17) & 255;
            img.data[i + 1] = (i * 31) & 255;
            img.data[i + 2] = (i * 13) & 255;
            img.data[i + 3] = 255;
          }
          ctx.putImageData(img, 0, 0);
          const cover = await pngBlob(canvas);
          const key = crypto.getRandomValues(new Uint8Array(32));
          const payload = new TextEncoder().encode("B3 real embed check");
          const stego = await embed(cover, payload, key);
          const bytes = new Uint8Array(await stego.blob.arrayBuffer());
          const scanResult = scanPng(bytes);
          // Collect chunk types
          const view = new DataView(bytes.buffer);
          const chunkTypes = [];
          let off = 8;
          while (off + 12 <= bytes.length) {
            const len = view.getUint32(off, false);
            chunkTypes.push(String.fromCharCode(bytes[off+4], bytes[off+5], bytes[off+6], bytes[off+7]));
            off += 12 + len;
          }
          return { scanResult, chunkTypes, byteLength: bytes.length };
        })()`,
        awaitPromise: true,
        returnByValue: true,
      },
      sessionId
    );
    assert.equal(evalRes.exceptionDetails, undefined, JSON.stringify(evalRes.exceptionDetails));
    const result = evalRes.result.value;
    assert.deepEqual(result.scanResult, { verdict: "clean", codes: [] });
    assert.ok(result.chunkTypes.includes("IHDR"));
    assert.ok(result.chunkTypes.includes("IDAT"));
    assert.ok(result.chunkTypes.includes("IEND"));
  } finally {
    ws?.close();
    chrome?.kill();
    server.close();
    await fs.rm(profile, { recursive: true, force: true }).catch(() => {});
  }
});

test("14A A3/edge: scanJpeg handles entropy stuffing, RSTn, ICC checks, and fails closed", () => {
  const validJpeg = b64ToU8(VECTOR_BY_NAME.get("jpeg_valid_minimal").data_b64);
  // Insert RST0 (FF D0) and byte-stuffed FF 00 inside entropy data before EOI
  const withEntropyStuffing = new Uint8Array(validJpeg.length + 4);
  withEntropyStuffing.set(validJpeg.subarray(0, validJpeg.length - 2), 0);
  withEntropyStuffing.set([0xff, 0x00, 0xff, 0xd0], validJpeg.length - 2);
  withEntropyStuffing.set([0xff, 0xd9], validJpeg.length + 2);
  assert.deepEqual(scanJpeg(withEntropyStuffing), { verdict: "clean", codes: [] });

  // Malformed / null / truncated near-2^16 length fail closed
  for (const bad of [new Uint8Array(0), new Uint8Array([0xff, 0xd8]), null, new Uint8Array(crypto.randomBytes(64))]) {
    const res = scanJpeg(bad);
    assert.equal(res.verdict, "blocked");
    assert.ok(res.codes.length >= 1);
  }

  // ICC missing 'acsp' signature at offset 36
  const validIcc = b64ToU8(VECTOR_BY_NAME.get("jpeg_valid_chrome_icc").data_b64).slice();
  const iccIdx = Buffer.from(validIcc).indexOf("acsp");
  assert.ok(iccIdx > 0);
  validIcc[iccIdx] = 0x58; // 'Xcsp'
  assert.deepEqual(scanJpeg(validIcc), { verdict: "blocked", codes: ["jpg_bad_segment"] });
});

test("14A A4: scanAttachment detects format strictly from bytes and rejects mismatches", () => {
  const validPng = b64ToU8(VECTOR_BY_NAME.get("png_valid_minimal").data_b64);
  const validJpeg = b64ToU8(VECTOR_BY_NAME.get("jpeg_valid_chrome_icc").data_b64);
  const validWav = b64ToU8(VECTOR_BY_NAME.get("wav_valid_mono").data_b64);

  // PNG bytes detected regardless of filename/label
  assert.deepEqual(scanAttachment(validPng, "attach_image"), {
    verdict: "clean",
    codes: [],
    mime: "image/png",
  });
  assert.deepEqual(scanAttachment(validJpeg, "attach_image"), {
    verdict: "clean",
    codes: [],
    mime: "image/jpeg",
  });
  assert.deepEqual(scanAttachment(validWav, "attach_audio"), {
    verdict: "clean",
    codes: [],
    mime: "audio/wav",
  });

  // JPEG passed as attach_audio is blocked
  const jpegAsAudio = scanAttachment(validJpeg, "attach_audio");
  assert.equal(jpegAsAudio.verdict, "blocked");
  assert.equal(jpegAsAudio.mime, null);

  // SVG / GIF / arbitrary bytes refused for attach_image
  const svgBytes = new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>");
  const svgRes = scanAttachment(svgBytes, "attach_image");
  assert.equal(svgRes.verdict, "blocked");
  assert.equal(svgRes.mime, null);

  const gifBytes = new TextEncoder().encode("GIF89a\x01\x00\x01\x00\x00\x00\x00;");
  const gifRes = scanAttachment(gifBytes, "attach_image");
  assert.equal(gifRes.verdict, "blocked");
  assert.equal(gifRes.mime, null);
});

test("14A A5: buildCanonicalWav produces clean canonical WAV matching supplied samples and size limits", () => {
  assert.equal(ATTACH_IMAGE_MAX_EDGE, 1600);
  assert.equal(ATTACH_IMAGE_JPEG_QUALITY, 0.85);
  assert.equal(ATTACH_INPUT_MAX_BYTES, 26214400);
  assert.equal(ATTACH_AUDIO_MAX_SECONDS, 120);
  assert.equal(ATTACH_AUDIO_RATE, 16000);

  const samples = new Int16Array([0, 1234, -5678, 32767, -32768, 42]);
  const wav = buildCanonicalWav(samples, ATTACH_AUDIO_RATE);
  assert.equal(wav.byteLength, 44 + samples.length * 2);
  assert.deepEqual(scanWav(wav), { verdict: "clean", codes: [] });
  assert.deepEqual(scanAttachment(wav, "attach_audio"), {
    verdict: "clean",
    codes: [],
    mime: "audio/wav",
  });

  const dataView = new DataView(wav.buffer, wav.byteOffset, wav.byteLength);
  for (let i = 0; i < samples.length; i++) {
    assert.equal(dataView.getInt16(44 + i * 2, true), samples[i]);
  }

  // Largest possible cleaned audio (120 s @ 16000 Hz mono 16-bit) must stay under MAX_ATTACH_AUDIO_BYTES (4 MiB)
  const maxAudioBytes = 44 + ATTACH_AUDIO_MAX_SECONDS * ATTACH_AUDIO_RATE * 2;
  assert.ok(maxAudioBytes < 4194304, `Expected ${maxAudioBytes} < 4194304`);
});

test("14A A2: Chrome canvas.toBlob('image/jpeg', 0.85) passes scanJpeg and scanAttachment", async (t) => {
  const chromePath = process.env.CHROME_BIN || "C:/Program Files/Google/Chrome/Application/chrome.exe";
  try {
    await fs.access(chromePath);
  } catch {
    t.skip("Chrome binary not available");
    return;
  }

  const mimeTypes = {
    ".html": "text/html",
    ".js": "application/javascript",
    ".mjs": "application/javascript",
  };

  const server = http.createServer(async (req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    if (urlPath === "/probe.html") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<!doctype html><meta charset=utf-8><title>A2 Probe</title>");
      return;
    }
    const safePath = path.normalize(urlPath).replace(/^(\.\.(\/|\\|$))+/, "");
    const fullPath = path.join(ROOT_DIR, safePath);
    if (!fullPath.startsWith(path.join(ROOT_DIR, "static"))) {
      res.writeHead(404);
      res.end();
      return;
    }
    try {
      const content = await fs.readFile(fullPath);
      const ext = path.extname(fullPath);
      res.writeHead(200, { "Content-Type": mimeTypes[ext] || "application/octet-stream" });
      res.end(content);
    } catch {
      res.writeHead(404);
      res.end();
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-a2-"));
  let chrome;
  let ws;
  try {
    chrome = spawn(
      chromePath,
      [
        "--headless=new",
        "--disable-gpu",
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        `--user-data-dir=${profile}`,
        "--no-first-run",
        "--no-default-browser-check",
        `http://127.0.0.1:${port}/probe.html`,
      ],
      { windowsHide: true, stdio: "ignore" }
    );

    let debug;
    for (let i = 0; i < 60; i++) {
      try {
        debug = (await fs.readFile(path.join(profile, "DevToolsActivePort"), "utf8"))
          .trim()
          .split("\n");
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    assert.ok(debug, "Chrome debugging endpoint did not start");

    ws = new WebSocket(`ws://127.0.0.1:${debug[0]}${debug[1]}`);
    await new Promise((res, rej) => {
      ws.onopen = res;
      ws.onerror = rej;
    });
    let nextId = 0;
    const pending = new Map();
    ws.onmessage = ({ data }) => {
      const m = JSON.parse(data);
      if (m.id && pending.has(m.id)) {
        const p = pending.get(m.id);
        pending.delete(m.id);
        if (m.error) p.reject(new Error(m.error.message));
        else p.resolve(m.result);
      }
    };
    const call = (method, params = {}, sessionId) =>
      new Promise((resolve, reject) => {
        const id = ++nextId;
        pending.set(id, { resolve, reject });
        ws.send(JSON.stringify({ id, method, params, sessionId }));
      });

    const { targetInfos } = await call("Target.getTargets");
    const target = targetInfos.find((ti) => ti.type === "page");
    const { sessionId } = await call("Target.attachToTarget", {
      targetId: target.targetId,
      flatten: true,
    });

    for (let i = 0; i < 60; i++) {
      const check = await call(
        "Runtime.evaluate",
        {
          expression:
            "location.pathname === '/probe.html' && document.readyState === 'complete'",
          returnByValue: true,
        },
        sessionId
      );
      if (check.result?.value) break;
      await new Promise((r) => setTimeout(r, 50));
    }

    const evalRes = await call(
      "Runtime.evaluate",
      {
        expression: `(async () => {
          const { scanJpeg, scanAttachment, ATTACH_IMAGE_JPEG_QUALITY } = await import("/static/js/scanner.js");
          const canvas = document.createElement("canvas");
          canvas.width = 256;
          canvas.height = 256;
          const ctx = canvas.getContext("2d");
          const img = ctx.createImageData(256, 256);
          for (let i = 0; i < img.data.length; i += 4) {
            img.data[i] = (i * 17) & 255;
            img.data[i + 1] = (i * 31) & 255;
            img.data[i + 2] = (i * 13) & 255;
            img.data[i + 3] = 255;
          }
          ctx.putImageData(img, 0, 0);
          const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", ATTACH_IMAGE_JPEG_QUALITY));
          const bytes = new Uint8Array(await blob.arrayBuffer());
          const scanResult = scanJpeg(bytes);
          const attachResult = scanAttachment(bytes, "attach_image");
          const markers = [];
          let i = 0;
          while (i < bytes.length) {
            if (bytes[i] !== 0xff) { i++; continue; }
            while (i < bytes.length && bytes[i] === 0xff) i++;
            if (i >= bytes.length) break;
            const m = bytes[i++];
            if (m === 0x00 || (m >= 0xd0 && m <= 0xd7)) continue;
            markers.push("0x" + m.toString(16).toUpperCase());
            if (m === 0xd8) continue;
            if (m === 0xd9) break;
            const len = (bytes[i] << 8) | bytes[i + 1];
            i += len;
          }
          return { scanResult, attachResult, markers, byteLength: bytes.length };
        })()`,
        awaitPromise: true,
        returnByValue: true,
      },
      sessionId
    );
    assert.equal(evalRes.exceptionDetails, undefined, JSON.stringify(evalRes.exceptionDetails));
    const result = evalRes.result.value;
    assert.deepEqual(result.scanResult, { verdict: "clean", codes: [] });
    assert.deepEqual(result.attachResult, { verdict: "clean", codes: [], mime: "image/jpeg" });
    assert.ok(result.markers.includes("0xD8"));
    assert.ok(result.markers.includes("0xD9"));
  } finally {
    ws?.close();
    chrome?.kill();
    server.close();
    await fs.rm(profile, { recursive: true, force: true }).catch(() => {});
  }
});
