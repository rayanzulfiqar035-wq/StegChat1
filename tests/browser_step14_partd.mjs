/**
 * Step 14 Part D browser acceptance checks (D1-D6) using installed Chrome and Node.
 * Starts an isolated in-memory HTTPS app; never opens the user's real database.
 * Run with: node tests/browser_step14_partd.mjs
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const port = Number(process.env.STEP14D_TEST_PORT || 5446);
const base = `https://localhost:${port}`;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const vectorsDoc = JSON.parse(
  await fs.readFile(path.join(root, "tests", "scan_vectors.json"), "utf8")
);
const vecByName = new Map(vectorsDoc.vectors.map((v) => [v.name, v]));

// ---------------------------------------------------------------------------
// Synthetic audio generators (MP3, M4A, OGG-Opus, stereo 44.1 kHz WAV)
// ---------------------------------------------------------------------------

function makeMp3(seconds = 30) {
  // MPEG-1 Layer III, 128 kbps, 44100 Hz, mono (417 bytes per 26.122 ms frame)
  const frameLen = 417;
  const frames = Math.ceil((seconds * 44100) / 1152);
  const out = new Uint8Array(frames * frameLen);
  for (let i = 0; i < frames; i++) {
    const off = i * frameLen;
    out[off] = 0xff;
    out[off + 1] = 0xfb;
    out[off + 2] = 0x90;
    out[off + 3] = 0xc4;
  }
  return out;
}

function oggCrc(buf) {
  let crc = 0;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i] << 24;
    for (let j = 0; j < 8; j++) {
      crc = crc & 0x80000000 ? (crc << 1) ^ 0x04c11db7 : crc << 1;
    }
  }
  return crc >>> 0;
}

function makeOggPage(headerType, granulePos, serial, seq, segments) {
  let payloadLen = 0;
  for (const s of segments) payloadLen += s.length;
  const page = new Uint8Array(27 + segments.length + payloadLen);
  const dv = new DataView(page.buffer);
  page.set([0x4f, 0x67, 0x67, 0x53], 0); // OggS
  page[4] = 0;
  page[5] = headerType;
  dv.setBigUint64(6, BigInt(granulePos), true);
  dv.setUint32(14, serial, true);
  dv.setUint32(18, seq, true);
  dv.setUint32(22, 0, true);
  page[26] = segments.length;
  let off = 27 + segments.length;
  for (let i = 0; i < segments.length; i++) {
    page[27 + i] = segments[i].length;
    page.set(segments[i], off);
    off += segments[i].length;
  }
  dv.setUint32(22, oggCrc(page), true);
  return page;
}

function makeOggOpus(seconds = 30) {
  const serial = 0x12345678;
  const head = new Uint8Array(19);
  head.set(Buffer.from("OpusHead"), 0);
  head[8] = 1;
  head[9] = 1;
  new DataView(head.buffer).setUint16(10, 312, true);
  new DataView(head.buffer).setUint32(12, 48000, true);
  const tags = new Uint8Array(16);
  tags.set(Buffer.from("OpusTags"), 0);
  new DataView(tags.buffer).setUint32(8, 4, true);
  tags.set(Buffer.from("test"), 12);

  const pages = [
    makeOggPage(0x02, 0, serial, 0, [head]),
    makeOggPage(0x00, 0, serial, 1, [tags]),
  ];
  const pkt = new Uint8Array([0xf8, 0xff, 0xfe]); // 20 ms mono Opus packet
  const totalPackets = Math.ceil(seconds / 0.02);
  let seq = 2;
  let granule = 312;
  for (let i = 0; i < totalPackets; i += 200) {
    const count = Math.min(200, totalPackets - i);
    const segs = Array.from({ length: count }, () => pkt);
    granule += count * 960;
    const isLast = i + count >= totalPackets;
    pages.push(makeOggPage(isLast ? 0x04 : 0x00, granule, serial, seq++, segs));
  }
  const totalLen = pages.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (const p of pages) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function isoBox(type, ...parts) {
  const len = 8 + parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  new DataView(out.buffer).setUint32(0, len, false);
  out.set(Buffer.from(type, "ascii"), 4);
  let off = 8;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
function u32be(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}
function u16be(n) {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, false);
  return b;
}

function makeM4a(seconds = 30) {
  const sample = new Uint8Array([0x21, 0x10, 0x04, 0x60, 0x8c, 0x1c]);
  const numSamples = Math.ceil((seconds * 44100) / 1024);
  const duration = numSamples * 1024;
  const ftyp = isoBox("ftyp", Buffer.from("M4A "), u32be(0), Buffer.from("M4A mp42isom"));
  const mdatPayload = new Uint8Array(numSamples * sample.length);
  for (let i = 0; i < numSamples; i++) mdatPayload.set(sample, i * sample.length);
  const mdat = isoBox("mdat", mdatPayload);

  const esds = isoBox(
    "esds",
    u32be(0),
    new Uint8Array([
      0x03, 25, 0x00, 0x01, 0x00,
      0x04, 17, 0x40, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfa, 0x00, 0x00, 0x00, 0xfa, 0x00,
      0x05, 2, 0x12, 0x08,
      0x06, 1, 0x02,
    ])
  );
  const mp4a = isoBox(
    "mp4a",
    new Uint8Array(6),
    u16be(1),
    new Uint8Array(8),
    u16be(1),
    u16be(16),
    u32be(0),
    u32be(44100 << 16),
    esds
  );
  const stsd = isoBox("stsd", u32be(0), u32be(1), mp4a);
  const stts = isoBox("stts", u32be(0), u32be(1), u32be(numSamples), u32be(1024));
  const stsc = isoBox("stsc", u32be(0), u32be(1), u32be(1), u32be(numSamples), u32be(1));
  const stsz = isoBox("stsz", u32be(0), u32be(sample.length), u32be(numSamples));
  const mvhd = isoBox(
    "mvhd",
    u32be(0), u32be(0), u32be(0), u32be(44100), u32be(duration),
    u32be(0x00010000), u16be(0x0100), new Uint8Array(10),
    u32be(0x00010000), u32be(0), u32be(0), u32be(0),
    u32be(0x00010000), u32be(0), u32be(0), u32be(0), u32be(0x40000000),
    new Uint8Array(24), u32be(2)
  );
  const tkhd = isoBox(
    "tkhd",
    u32be(7), u32be(0), u32be(0), u32be(1), u32be(0), u32be(duration),
    new Uint8Array(8), u16be(0), u16be(0), u16be(0x0100), u16be(0),
    u32be(0x00010000), u32be(0), u32be(0), u32be(0),
    u32be(0x00010000), u32be(0), u32be(0), u32be(0), u32be(0x40000000),
    u32be(0), u32be(0)
  );
  const mdhd = isoBox("mdhd", u32be(0), u32be(0), u32be(0), u32be(44100), u32be(duration), u16be(0x55c4), u16be(0));
  const hdlr = isoBox("hdlr", u32be(0), u32be(0), Buffer.from("soun"), u32be(0), u32be(0), u32be(0), Buffer.from("SoundHandler\0"));
  const smhd = isoBox("smhd", u32be(0), u32be(0));
  const dref = isoBox("dref", u32be(0), u32be(1), isoBox("url ", u32be(1)));
  const dinf = isoBox("dinf", dref);

  const buildMoov = (chunkOff) => {
    const stco = isoBox("stco", u32be(0), u32be(1), u32be(chunkOff));
    const stbl = isoBox("stbl", stsd, stts, stsc, stsz, stco);
    const minf = isoBox("minf", smhd, dinf, stbl);
    const mdia = isoBox("mdia", mdhd, hdlr, minf);
    const trak = isoBox("trak", tkhd, mdia);
    return isoBox("moov", mvhd, trak);
  };
  const moovSize = buildMoov(0).length;
  const moov = buildMoov(ftyp.length + moovSize + 8);
  const out = new Uint8Array(ftyp.length + moov.length + mdat.length);
  out.set(ftyp, 0);
  out.set(moov, ftyp.length);
  out.set(mdat, ftyp.length + moov.length);
  return out;
}

function makeStereoWav(seconds = 30, sampleRate = 44100) {
  const numChannels = 2;
  const frames = Math.round(seconds * sampleRate);
  const dataLen = frames * numChannels * 2;
  const out = new Uint8Array(44 + dataLen);
  const dv = new DataView(out.buffer);
  out.set(Buffer.from("RIFF"), 0);
  dv.setUint32(4, 36 + dataLen, true);
  out.set(Buffer.from("WAVEfmt "), 8);
  dv.setUint32(16, 16, true);
  dv.setUint16(20, 1, true);
  dv.setUint16(22, numChannels, true);
  dv.setUint32(24, sampleRate, true);
  dv.setUint32(28, sampleRate * numChannels * 2, true);
  dv.setUint16(32, numChannels * 2, true);
  dv.setUint16(34, 16, true);
  out.set(Buffer.from("data"), 36);
  dv.setUint32(40, dataLen, true);
  // Put a gentle 440 Hz tone in the first second so the output has real non-zero samples
  for (let i = 0; i < Math.min(frames, sampleRate); i++) {
    const val = Math.round(8000 * Math.sin((2 * Math.PI * 440 * i) / sampleRate));
    dv.setInt16(44 + i * 4, val, true);
    dv.setInt16(44 + i * 4 + 2, val, true);
  }
  return out;
}

function parseWavHeader(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    riff: Buffer.from(bytes.subarray(0, 4)).toString("ascii"),
    wave: Buffer.from(bytes.subarray(8, 12)).toString("ascii"),
    fmt: Buffer.from(bytes.subarray(12, 16)).toString("ascii"),
    audioFormat: dv.getUint16(20, true),
    channels: dv.getUint16(22, true),
    sampleRate: dv.getUint32(24, true),
    bitsPerSample: dv.getUint16(34, true),
    dataId: Buffer.from(bytes.subarray(36, 40)).toString("ascii"),
    dataLen: dv.getUint32(40, true),
    totalLen: bytes.length,
  };
}

let server, browser, ws;
let passed = 0;
const failures = [];
function check(name, condition, detail = "") {
  console.log(`${condition ? "PASS" : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  if (condition) passed++;
  else failures.push(name);
}

const py = `import secrets
from app import create_app
from config import Config
from extensions import socketio

class TestConfig(Config):
    TESTING = True
    RATELIMIT_ENABLED = False
    SOCKET_RATE_LIMIT_ENABLED = False
    AUDIT_LOG_PATH = __import__('os').environ['STEP14D_AUDIT_PATH']
    SECRET_KEY = secrets.token_hex(32)
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'

app = create_app(TestConfig)
socketio.server.eio.cors_allowed_origins = ['${base}']
socketio.run(app, host='127.0.0.1', port=${port},
             ssl_context=(Config.SSL_CERT, Config.SSL_KEY),
             allow_unsafe_werkzeug=True, debug=False, use_reloader=False)
`;

try {
  const occupied = await new Promise((resolve) => {
    const socket = net.connect(port, "127.0.0.1");
    socket.on("connect", () => { socket.destroy(); resolve(true); });
    socket.on("error", () => resolve(false));
  });
  assert.equal(occupied, false, `Port ${port} is occupied; set STEP14D_TEST_PORT`);

  const ca = await fs.readFile(
    path.join(process.env.CAROOT || path.join(os.homedir(), "AppData/Local/mkcert"), "rootCA.pem")
  );
  const probe = () => new Promise((resolve, reject) => {
    const req = https.get(`${base}/login`, { ca }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on("error", reject);
    req.setTimeout(1000, () => req.destroy());
  });

  const auditDir = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-step14d-audit-"));
  server = spawn(path.join(root, "venv/Scripts/python.exe"), ["-B", "-c", py], {
    cwd: root,
    windowsHide: true,
    stdio: ["ignore", "ignore", "pipe"],
    env: { ...process.env, STEP14D_AUDIT_PATH: path.join(auditDir, "audit.log") },
  });
  let serverErrors = "";
  server.stderr.on("data", (d) => { serverErrors += d.toString(); });

  let ready = false;
  for (let i = 0; i < 100; i++) {
    try { if ((await probe()) === 200) { ready = true; break; } } catch { /* starting */ }
    await sleep(100);
  }
  assert(ready, "HTTPS test server failed to start: " + serverErrors.slice(-1500));

  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-step14d-chrome-"));
  const downloadDir = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-step14d-dl-"));
  browser = spawn(
    process.env.CHROME_BIN || "C:/Program Files/Google/Chrome/Application/chrome.exe",
    [
      "--headless=new", "--disable-gpu", "--remote-debugging-port=0",
      "--remote-debugging-address=127.0.0.1", "--user-data-dir=" + profile,
      "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
      "--disable-component-update", "--disable-default-apps", "--disable-sync",
      "--autoplay-policy=no-user-gesture-required", "about:blank",
    ],
    { windowsHide: true, stdio: "ignore" }
  );

  let debug;
  for (let i = 0; i < 100; i++) {
    try { debug = (await fs.readFile(path.join(profile, "DevToolsActivePort"), "utf8")).trim().split("\n"); break; }
    catch { await sleep(100); }
  }
  assert(debug, "Chrome debugging endpoint unavailable");

  ws = new WebSocket(`ws://127.0.0.1:${debug[0]}${debug[1]}`);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });

  let nextId = 0;
  const pending = new Map();
  const sessions = new Map();
  ws.onmessage = ({ data }) => {
    const msg = JSON.parse(data);
    if (msg.id) {
      const req = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) req?.reject(new Error(msg.error.message));
      else req?.resolve(msg.result);
    } else {
      const page = sessions.get(msg.sessionId);
      if (page && msg.method === "Runtime.exceptionThrown") {
        page.errors.push(msg.params.exceptionDetails.text);
      }
    }
  };
  const call = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++nextId;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
  async function evaluate(page, expression) {
    const res = await call("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, page.id);
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text);
    }
    return res.result.value;
  }
  async function wait(page, expression) {
    for (let i = 0; i < 200; i++) {
      try { if (await evaluate(page, expression)) return; } catch { /* nav */ }
      await sleep(100);
    }
    const state = await evaluate(page, "JSON.stringify({url:location.href,status:document.getElementById('chat-status')?.textContent})");
    throw new Error("Timed out: " + expression + "; " + state);
  }

  const spyScript = `{
    window.__blobUrls = [];
    window.__revokedBlobUrls = [];
    const origCreateBlobUrl = URL.createObjectURL.bind(URL);
    URL.createObjectURL = (obj) => {
      const u = origCreateBlobUrl(obj);
      window.__blobUrls.push(u);
      return u;
    };
    const origRevokeBlobUrl = URL.revokeObjectURL.bind(URL);
    URL.revokeObjectURL = (u) => {
      window.__revokedBlobUrls.push(u);
      return origRevokeBlobUrl(u);
    };
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__cspViolations.push(e.violatedDirective + ':' + e.blockedURI);
    });
  }`;

  async function makePage() {
    const { browserContextId } = await call("Target.createBrowserContext");
    const { targetId } = await call("Target.createTarget", { url: "about:blank", browserContextId });
    const { sessionId } = await call("Target.attachToTarget", { targetId, flatten: true });
    const p = { id: sessionId, context: browserContextId, errors: [] };
    sessions.set(sessionId, p);
    await call("Page.enable", {}, sessionId);
    await call("Runtime.enable", {}, sessionId);
    await call("Page.setDownloadBehavior", { behavior: "allow", downloadPath: downloadDir }, sessionId);
    await call("Page.addScriptToEvaluateOnNewDocument", { source: spyScript }, sessionId);
    return p;
  }
  async function downloadAndRead(page, linkSelector) {
    const before = new Set(await fs.readdir(downloadDir));
    const filename = await evaluate(page, `(() => {
      const a = document.querySelector(${JSON.stringify(linkSelector)});
      if (!a) throw new Error('Missing download link');
      a.click();
      return a.download;
    })()`);
    for (let i = 0; i < 100; i++) {
      const files = await fs.readdir(downloadDir);
      const created = files.find((f) => !before.has(f) && !f.endsWith(".crdownload"));
      if (created) {
        const bytes = await fs.readFile(path.join(downloadDir, created));
        return { filename, diskName: created, bytes };
      }
      await sleep(50);
    }
    throw new Error("Timed out waiting for download: " + filename);
  }
  async function navigate(page, route) {
    await evaluate(page, "window.__prevDoc = true");
    const res = await call("Page.navigate", { url: base + route }, page.id);
    assert(!res.errorText, res.errorText);
    await wait(page, "!window.__prevDoc && document.readyState === 'complete' && !!document.querySelector('meta[name=\"csrf-token\"]')");
  }
  async function setupUser(page, username) {
    await navigate(page, "/register");
    await evaluate(page, `(async () => {
      const token = document.querySelector('meta[name="csrf-token"]').content;
      await fetch('/register', { method: 'POST', body: new URLSearchParams({
        username: '${username}', password: 'browser-test-password-123',
        confirm: 'browser-test-password-123', csrf_token: token
      })});
      await fetch('/login', { method: 'POST', body: new URLSearchParams({
        username: '${username}', password: 'browser-test-password-123', csrf_token: token
      })});
    })()`);
    await navigate(page, "/chat");
    await wait(page, "window.e2ee?.socket.connected && /^[0-9A-F]{4} /.test(document.getElementById('my-fingerprint').textContent)");
  }

  const alice = await makePage();
  const bob = await makePage();
  await setupUser(alice, "alice");
  await setupUser(bob, "bob");

  // Approve Alice <-> Bob contact
  await evaluate(alice, `(() => {
    document.getElementById('phonebook-username').value = 'bob';
    document.getElementById('phonebook-form').dispatchEvent(new Event('submit', { cancelable: true }));
  })()`);
  await wait(bob, "!!document.querySelector('.phonebook-entry[data-username=\"alice\"][data-status=\"incoming\"]')");
  await evaluate(bob, "document.querySelector('.phonebook-entry[data-username=\"alice\"] button').click()");
  await wait(alice, "!!document.querySelector('.phonebook-entry[data-username=\"bob\"][data-status=\"accepted\"]')");

  await evaluate(alice, `{
    document.getElementById('recipient-input').value = 'bob';
    document.getElementById('recipient-input').dispatchEvent(new Event('input'));
  }`);
  await wait(alice, "!document.getElementById('contact-security-bar').classList.contains('is-hidden')");

  await evaluate(alice, `(() => {
    window.__feedAudioFile = (b64, name, mime) => {
      const bin = atob(b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      const f = new File([u8], name, { type: mime });
      const dt = new DataTransfer();
      dt.items.add(f);
      const input = document.getElementById('attach-audio-input');
      input.files = dt.files;
      input.dispatchEvent(new Event('change'));
    };
  })()`);

  // --- D1 & D6: MP3, M4A, OGG, WAV (30 s each) arrive as canonical 16 kHz mono 16-bit WAV, no autoplay, playable & downloadable ---
  const d1Inputs = [
    ["mp3", makeMp3(30), "clip.mp3", "audio/mpeg"],
    ["m4a", makeM4a(30), "clip.m4a", "audio/mp4"],
    ["ogg", makeOggOpus(30), "clip.ogg", "audio/ogg"],
    ["wav", makeStereoWav(30, 44100), "clip.wav", "audio/wav"],
  ];

  let d1AllOk = true;
  let d6AllOk = true;
  const d1Details = [];

  for (const [label, bytes, filename, mime] of d1Inputs) {
    const b64 = Buffer.from(bytes).toString("base64");
    await evaluate(alice, `window.__feedAudioFile('${b64}', '${filename}', '${mime}')`);
    await wait(alice, "!document.getElementById('attach-preview').classList.contains('is-hidden') && !document.getElementById('attach-send-btn').disabled");
    await evaluate(alice, "document.getElementById('attach-send-btn').click()");
    await wait(alice, "document.getElementById('chat-status').textContent === 'Audio sent'");
    await wait(bob, "document.querySelectorAll('.message-item--incoming[data-kind=\"attach_audio\"]').length === 1");

    const bobState = await evaluate(bob, `(async () => {
      const item = document.querySelector('.message-item--incoming[data-kind="attach_audio"]');
      const audio = item.querySelector('audio.message-audio');
      const dl = item.querySelector('a.download-link');
      if (!audio || !dl) return { ok: false, reason: 'missing dom' };
      const initialPaused = audio.paused;
      const autoplayProp = audio.autoplay;
      const hasAutoplayAttr = audio.hasAttribute('autoplay');
      await new Promise((resolve, reject) => {
        if (audio.readyState >= 1) return resolve();
        audio.onloadedmetadata = () => resolve();
        audio.onerror = () => reject(new Error('audio error'));
      });
      let playOk = false;
      try {
        await audio.play();
        playOk = !audio.paused;
        audio.pause();
      } catch {
        playOk = false;
      }
      return {
        ok: audio.controls === true && audio.src.startsWith('blob:') && dl.href === audio.src && playOk && Number.isFinite(audio.duration) && audio.duration > 28,
        noAutoplay: !autoplayProp && !hasAutoplayAttr && initialPaused,
        download: dl.download,
        duration: audio.duration,
      };
    })()`);

    const dl = await downloadAndRead(bob, '.message-item--incoming[data-kind="attach_audio"] a.download-link');
    const hdr = parseWavHeader(dl.bytes);
    const canonicalOk = hdr.riff === "RIFF" && hdr.wave === "WAVE" && hdr.fmt === "fmt "
      && hdr.audioFormat === 1 && hdr.channels === 1 && hdr.sampleRate === 16000
      && hdr.bitsPerSample === 16 && hdr.dataId === "data" && (44 + hdr.dataLen === hdr.totalLen);
    const scanClean = await evaluate(bob, `(async () => {
      const { scanWav } = await import('/static/js/scanner.js');
      const bin = atob('${dl.bytes.toString("base64")}');
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return scanWav(u8).verdict === 'clean';
    })()`);

    const oneOk = bobState.ok && canonicalOk && scanClean;
    const dlNameOk = /^audio-\d+\.wav$/.test(bobState.download) && dl.diskName === bobState.download;
    if (!oneOk) d1AllOk = false;
    if (!bobState.noAutoplay || !dlNameOk) d6AllOk = false;
    d1Details.push(`${label}:${oneOk ? "ok" : "FAIL"}(${bobState.duration?.toFixed(1)}s,${hdr.sampleRate}Hz)`);

    // Remove and verify blob URL revocation
    const revoked = await evaluate(bob, `(() => {
      const item = document.querySelector('.message-item--incoming[data-kind="attach_audio"]');
      const url = item.querySelector('audio.message-audio').src;
      item.querySelector('button.remove-attachment-btn').click();
      return !document.querySelector('.message-item--incoming[data-kind="attach_audio"]') && window.__revokedBlobUrls.includes(url);
    })()`);
    if (!revoked) d6AllOk = false;
  }

  check("D1: MP3, M4A, OGG, and WAV (30s) accepted and arrive as canonical 16 kHz mono 16-bit WAV playing in <audio controls>", d1AllOk, d1Details.join(", "));
  check("D6: Audio never autoplays, downloads as audio-<ts>.wav, and Remove revokes blob: URL", d6AllOk);

  // --- D2: 150-second clip refused with clear message ---
  const ogg150 = makeOggOpus(150);
  await evaluate(alice, `window.__feedAudioFile('${Buffer.from(ogg150).toString("base64")}', 'too_long.ogg', 'audio/ogg')`);
  await wait(alice, "document.getElementById('chat-status').classList.contains('chat-status--error')");
  const d2Res = await evaluate(alice, `({
    status: document.getElementById('chat-status').textContent,
    previewHidden: document.getElementById('attach-preview').classList.contains('is-hidden'),
  })`);
  check("D2: 150-second clip refused with 120-second limit message", d2Res.status.includes("120-second") && d2Res.previewHidden, d2Res.status);

  // --- D3: Corrupt .mp3 fails decoding without freezing the page ---
  const corruptMp3 = Buffer.from("not valid mp3 audio bytes at all \x00\xff\xfe\xfd").toString("base64");
  await evaluate(alice, `window.__feedAudioFile('${corruptMp3}', 'corrupt.mp3', 'audio/mpeg')`);
  await wait(alice, "document.getElementById('chat-status').classList.contains('chat-status--error')");
  const d3Res = await evaluate(alice, `({
    status: document.getElementById('chat-status').textContent,
    previewHidden: document.getElementById('attach-preview').classList.contains('is-hidden'),
    responsive: document.getElementById('attach-audio-btn').disabled === false && document.getElementById('message-input').disabled === false,
  })`);
  check("D3: Corrupt .mp3 refused cleanly without freezing the page", d3Res.status.includes("Could not decode") && d3Res.previewHidden && d3Res.responsive, d3Res.status);

  // --- D4: Largest allowed clip (120 s) produces < MAX_ATTACH_AUDIO_BYTES and delivers ---
  const wav120 = makeStereoWav(120, 44100);
  await evaluate(alice, `window.__feedAudioFile('${Buffer.from(wav120).toString("base64")}', 'max120.wav', 'audio/wav')`);
  await wait(alice, "!document.getElementById('attach-preview').classList.contains('is-hidden') && !document.getElementById('attach-send-btn').disabled");
  await evaluate(alice, "document.getElementById('attach-send-btn').click()");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Audio sent'");
  await wait(bob, "document.querySelectorAll('.message-item--incoming[data-kind=\"attach_audio\"]').length === 1");
  const d4Dl = await downloadAndRead(bob, '.message-item--incoming[data-kind="attach_audio"] a.download-link');
  const d4Hdr = parseWavHeader(d4Dl.bytes);
  const d4Ok = d4Dl.bytes.length < 4194304 && d4Hdr.sampleRate === 16000 && d4Hdr.channels === 1 && d4Dl.bytes.length === 44 + 120 * 16000 * 2;
  check("D4: 120s clip produces canonical WAV under MAX_ATTACH_AUDIO_BYTES (4 MiB)", d4Ok, `${d4Dl.bytes.length} bytes`);
  await evaluate(bob, "document.querySelector('.message-item--incoming[data-kind=\"attach_audio\"] button.remove-attachment-btn').click()");

  // --- D5: Hostile sender (WAV with LIST chunk, WAV with trailing bytes, raw MP3) blocked as unsafe file, no <audio>, no blob: URL ---
  const wavListVec = vecByName.get("wav_chunk_not_allowed_list_before_data");
  const wavTrailingVec = vecByName.get("wav_trailing_data_100");
  assert.ok(wavListVec && wavTrailingVec, "Expected WAV hostile vectors in scan_vectors.json");
  const hostileAudioPayloads = [
    ["wav_list", wavListVec.data_b64],
    ["wav_trailing", wavTrailingVec.data_b64],
    ["raw_mp3", Buffer.from(makeMp3(1)).toString("base64")],
  ];
  let d5AllOk = true;
  const d5Details = [];
  for (const [label, b64] of hostileAudioPayloads) {
    const before = await evaluate(bob, `({
      blobs: window.__blobUrls.length,
      audios: document.querySelectorAll('audio').length,
      rejected: document.querySelectorAll('.rejected-delivery').length,
    })`);
    const sentAck = await evaluate(alice, `(async () => {
      const c = await import('/static/js/crypto.js');
      const ks = await import('/static/js/keystore.js');
      const id = await ks.getIdentity('alice');
      const rec = await (await fetch('/api/users/bob/keys')).json();
      const bin = atob('${b64}');
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      const env = await c.encryptPayload({
        ownIdentity: { ecdh: { privateKey: id.ecdhPrivateKey, publicKey: id.ecdhPublicKey }, ecdsa: { privateKey: id.ecdsaPrivateKey, publicKey: id.ecdsaPublicKey } },
        recipientEcdhJwk: rec.ecdh_jwk,
        sender: 'alice',
        recipient: 'bob',
        kind: 'attach_audio',
        bytes: u8,
      });
      return new Promise(resolve => window.e2ee.socket.emit('send_message', env, resolve));
    })()`);
    assert.equal(sentAck.ok, true, `Server rejected hostile setup ${label}`);
    await wait(bob, `document.querySelectorAll('.rejected-delivery').length === ${before.rejected + 1}`);
    const after = await evaluate(bob, `(() => {
      const notices = document.querySelectorAll('.rejected-delivery');
      const last = notices[notices.length - 1];
      return {
        status: document.getElementById('chat-status').textContent,
        title: last.querySelector('.rejected-title')?.textContent,
        hasDismiss: !!last.querySelector('button'),
        blobs: window.__blobUrls.length,
        audios: document.querySelectorAll('audio').length,
      };
    })()`);
    const ok = after.status === "Message rejected: unsafe file"
      && after.title === "Unsafe file blocked"
      && after.hasDismiss
      && after.blobs === before.blobs
      && after.audios === before.audios;
    if (!ok) d5AllOk = false;
    d5Details.push(`${label}:${ok ? "ok" : "FAIL"}`);
  }
  check("D5: Hostile WAV (LIST, trailing) and MP3 blocked as 'unsafe file' with no <audio> and no blob: URL", d5AllOk, d5Details.join(", "));

  const cspClean = (await evaluate(bob, "window.__cspViolations.length")) === 0
    && (await evaluate(alice, "window.__cspViolations.length")) === 0
    && alice.errors.length === 0 && bob.errors.length === 0;
  check("No CSP violations or uncaught JS runtime errors in Alice/Bob pages", cspClean,
    `aliceErrors=${alice.errors.length}, bobErrors=${bob.errors.length}`);

  console.log(`\nSummary: ${passed} passed, ${failures.length} failed.`);
  if (failures.length > 0) process.exitCode = 1;
} finally {
  try { ws?.close(); } catch {}
  try { browser?.kill("SIGKILL"); } catch {}
  try { server?.kill("SIGKILL"); } catch {}
}
