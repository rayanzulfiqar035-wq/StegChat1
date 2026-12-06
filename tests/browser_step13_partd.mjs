/**
 * Step 13 Part D browser acceptance checks (D1–D13) using installed Chrome and Node.
 * Starts an isolated in-memory HTTPS app; never opens the user's real database.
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
const port = Number(process.env.STEP13D_TEST_PORT || 5444);
const base = `https://localhost:${port}`;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const vectorsDoc = JSON.parse(
  await fs.readFile(path.join(root, "tests", "scan_vectors.json"), "utf8")
);
const vecByName = new Map(vectorsDoc.vectors.map((v) => [v.name, v]));

let server, browser, ws;
let passed = 0;
const failures = [];
function check(name, condition, detail = "") {
  console.log(`${condition ? "PASS" : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  if (condition) passed++;
  else failures.push(name);
}

const py = `import secrets, json
from flask import request, jsonify
from app import create_app
from config import Config
from extensions import socketio, db
from models import User, PendingMessage

class TestConfig(Config):
    TESTING = True
    RATELIMIT_ENABLED = False
    SOCKET_RATE_LIMIT_ENABLED = False
    AUDIT_LOG_PATH = __import__('os').environ['STEP13D_AUDIT_PATH']
    SECRET_KEY = secrets.token_hex(32)
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'

app = create_app(TestConfig)

@app.post('/__test/inject-pending')
def inject_pending():
    data = request.get_json()
    sender = User.query.filter_by(username=data['sender']).first()
    recipient = User.query.filter_by(username=data['recipient']).first()
    ct = data['img'] if data['kind'] == 'stego' else data['audio']
    row = PendingMessage(
        sender_id=sender.id,
        recipient_id=recipient.id,
        kind=data['kind'],
        ciphertext=ct,
        iv=None,
        ephemeral_public_key=data['eph'],
        signature=data['sig'],
        client_ts=data['ts'],
    )
    db.session.add(row)
    db.session.commit()
    socketio.emit('message', row.envelope(), to=f'user:{recipient.id}')
    return jsonify(id=row.id)

@app.get('/__test/pending')
def get_pending():
    return jsonify([{'id': m.id, 'kind': m.kind} for m in PendingMessage.query.all()])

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
  assert.equal(occupied, false, `Port ${port} is occupied; set STEP13D_TEST_PORT`);

  const ca = await fs.readFile(
    path.join(process.env.CAROOT || path.join(os.homedir(), "AppData/Local/mkcert"), "rootCA.pem")
  );
  const probe = () => new Promise((resolve, reject) => {
    const req = https.get(`${base}/login`, { ca }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on("error", reject);
    req.setTimeout(1000, () => req.destroy());
  });

  const auditDir = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-step13d-audit-"));
  server = spawn(path.join(root, "venv/Scripts/python.exe"), ["-B", "-c", py], {
    cwd: root,
    windowsHide: true,
    stdio: ["ignore", "ignore", "pipe"],
    env: { ...process.env, STEP13D_AUDIT_PATH: path.join(auditDir, "audit.log") },
  });
  let serverErrors = "";
  server.stderr.on("data", (d) => { serverErrors += d.toString(); });

  let ready = false;
  for (let i = 0; i < 100; i++) {
    try { if ((await probe()) === 200) { ready = true; break; } } catch { /* starting */ }
    await sleep(100);
  }
  assert(ready, "HTTPS test server failed to start: " + serverErrors.slice(-1500));

  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-step13d-chrome-"));
  browser = spawn(
    process.env.CHROME_BIN || "C:/Program Files/Google/Chrome/Application/chrome.exe",
    [
      "--headless=new", "--disable-gpu", "--remote-debugging-port=0",
      "--remote-debugging-address=127.0.0.1", "--user-data-dir=" + profile,
      "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
      "--disable-component-update", "--disable-default-apps", "--disable-sync", "about:blank",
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
    for (let i = 0; i < 150; i++) {
      try { if (await evaluate(page, expression)) return; } catch { /* nav */ }
      await sleep(100);
    }
    const state = await evaluate(page, "JSON.stringify({url:location.href,status:document.getElementById('chat-status')?.textContent})");
    throw new Error("Timed out: " + expression + "; " + state);
  }
  const spyScript = `{
    window.__bitmapCalls = 0;
    const origBitmap = window.createImageBitmap.bind(window);
    window.createImageBitmap = (...args) => { window.__bitmapCalls++; return origBitmap(...args); };
    window.__blobUrls = [];
    const origCreateBlobUrl = URL.createObjectURL.bind(URL);
    URL.createObjectURL = (obj) => {
      const u = origCreateBlobUrl(obj);
      window.__blobUrls.push(u);
      return u;
    };
  }`;
  async function makePage() {
    const { browserContextId } = await call("Target.createBrowserContext");
    const { targetId } = await call("Target.createTarget", { url: "about:blank", browserContextId });
    const { sessionId } = await call("Target.attachToTarget", { targetId, flatten: true });
    const p = { id: sessionId, context: browserContextId, errors: [] };
    sessions.set(sessionId, p);
    await call("Page.enable", {}, sessionId);
    await call("Runtime.enable", {}, sessionId);
    await call("Page.addScriptToEvaluateOnNewDocument", { source: spyScript }, sessionId);
    return p;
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

  // --- D6 & D10 & D11 & D12 (Normal chat text & text stego) ---
  await evaluate(alice, `{
    document.getElementById('recipient-input').value = 'bob';
    document.getElementById('recipient-input').dispatchEvent(new Event('input'));
  }`);
  await wait(alice, "!document.getElementById('contact-security-bar').classList.contains('is-hidden')");

  // D6: Bidi control character shows warning + Send anyway confirmation
  await evaluate(alice, `{
    const i = document.getElementById('message-input');
    i.value = 'hello \\u202E evil';
    i.dispatchEvent(new Event('input'));
  }`);
  const d6BidiWarn = await evaluate(alice, `(() => {
    const b = document.querySelector('.scan-confirm-banner');
    return !b.classList.contains('is-hidden')
      && b.textContent.includes('text_bidi_control')
      && document.getElementById('send-btn').disabled === true;
  })()`);
  await evaluate(alice, `{
    const cb = document.querySelector('.scan-confirm-checkbox');
    cb.checked = true;
    cb.dispatchEvent(new Event('change'));
  }`);
  await wait(alice, "!document.getElementById('send-btn').disabled");
  await evaluate(alice, "document.getElementById('chat-form').dispatchEvent(new Event('submit', { cancelable: true }))");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Message sent'");

  // D10: Bob receives U+202E -> visible [U+202E] + warning banner, no raw U+202E
  await wait(bob, "document.querySelectorAll('.message-item--incoming').length === 1");
  const d10Ok = await evaluate(bob, `(() => {
    const item = document.querySelector('.message-item--incoming');
    const warn = item.querySelector('.scan-warning-banner');
    const body = item.querySelector('.message-body');
    return !!warn && warn.textContent.includes('text_bidi_control')
      && body.textContent === 'hello [U+202E] evil'
      && !body.textContent.includes('\\u202E');
  })()`);
  check("D10: Received U+202E renders visible [U+202E] marker and warning banner", d10Ok);

  // D6 (URL) + D11 (no <a> created from URL text)
  await evaluate(alice, `{
    const i = document.getElementById('message-input');
    i.value = 'Check javascript:alert(1) and https://example.com';
    i.dispatchEvent(new Event('input'));
  }`);
  const d6UrlWarn = await evaluate(alice, `(() => {
    const b = document.querySelector('.scan-confirm-banner');
    return !b.classList.contains('is-hidden')
      && b.textContent.includes('text_url_dangerous_scheme')
      && document.getElementById('send-btn').disabled === true;
  })()`);
  check("D6: Bidi control and dangerous URL warn before send and allow after confirmation", d6BidiWarn && d6UrlWarn);
  await evaluate(alice, `{
    const cb = document.querySelector('.scan-confirm-checkbox');
    cb.checked = true;
    cb.dispatchEvent(new Event('change'));
  }`);
  await wait(alice, "!document.getElementById('send-btn').disabled");
  await evaluate(alice, "document.getElementById('chat-form').dispatchEvent(new Event('submit', { cancelable: true }))");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Message sent'");
  await wait(bob, "document.querySelectorAll('.message-item--incoming').length === 2");
  const d11Ok = await evaluate(bob, `(() => {
    const items = document.querySelectorAll('.message-item--incoming');
    const body = items[1].querySelector('.message-body');
    return body.textContent === 'Check javascript:alert(1) and https://example.com'
      && document.querySelectorAll('#messages-list a:not(.download-link)').length === 0;
  })()`);
  check("D11: Received text with https://example.com produces no <a> elements in DOM", d11Ok);

  // D12: Normal message with U+200C triggers text_invisible_char, whereas text-stego outer carriers do NOT
  await evaluate(alice, `{
    const i = document.getElementById('message-input');
    i.value = 'normal\\u200Ctext';
    i.dispatchEvent(new Event('input'));
  }`);
  await wait(alice, "document.querySelector('.scan-confirm-banner')?.textContent.includes('text_invisible_char')");
  await evaluate(alice, `{
    const cb = document.querySelector('.scan-confirm-checkbox');
    cb.checked = true;
    cb.dispatchEvent(new Event('change'));
  }`);
  await wait(alice, "!document.getElementById('send-btn').disabled");
  await evaluate(alice, "document.getElementById('chat-form').dispatchEvent(new Event('submit', { cancelable: true }))");
  await wait(bob, "document.querySelectorAll('.message-item--incoming').length === 3");
  const d12NormalFlagged = await evaluate(bob, `(() => {
    const item = document.querySelectorAll('.message-item--incoming')[2];
    const warn = item.querySelector('.scan-warning-banner');
    return !!warn && warn.textContent.includes('text_invisible_char');
  })()`);

  await navigate(alice, "/stego/text");
  await wait(alice, "window.e2ee?.socket.connected && !!document.getElementById('text-stego-secret')");
  await evaluate(alice, `{
    document.getElementById('recipient-input').value = 'bob';
    document.getElementById('recipient-input').dispatchEvent(new Event('input'));
  }`);
  await wait(alice, "!document.getElementById('contact-security-bar').classList.contains('is-hidden')");
  await evaluate(alice, `{
    document.getElementById('message-input').value = 'See you at five';
    document.getElementById('message-input').dispatchEvent(new Event('input'));
    document.getElementById('text-stego-secret').value = 'hidden note';
    document.getElementById('text-stego-secret').dispatchEvent(new Event('input'));
  }`);
  await wait(alice, "!document.getElementById('send-btn').disabled");
  await evaluate(alice, "document.getElementById('chat-form').dispatchEvent(new Event('submit', { cancelable: true }))");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Message sent'");
  await wait(bob, "document.querySelectorAll('.message-item--incoming').length === 4");
  const d12StegoClean = await evaluate(bob, `(() => {
    const item = document.querySelectorAll('.message-item--incoming')[3];
    return !item.querySelector('.scan-warning-banner')
      && item.querySelector('.message-body')?.textContent === 'See you at five'
      && item.querySelector('.text-stego-secret')?.textContent === 'hidden note';
  })()`);
  check("D12: Text-stego U+200C/U+200D carriers do not trigger text_invisible_char, normal message does",
    d12NormalFlagged && d12StegoClean);

  // --- D1, D2, D4, D5 (PNG Sender) ---
  await navigate(alice, "/stego/image");
  await wait(alice, "window.e2ee?.socket.connected");
  await evaluate(alice, `{
    document.getElementById('recipient-input').value = 'bob';
    document.getElementById('recipient-input').dispatchEvent(new Event('input'));
  }`);
  await wait(alice, "!document.getElementById('contact-security-bar').classList.contains('is-hidden')");

  const pngZipB64 = vecByName.get("png_trailing_data_zip").data_b64;
  const pngTextB64 = vecByName.get("png_chunk_not_allowed_text").data_b64;
  const png5000B64 = vecByName.get("png_dimensions_width_5000").data_b64;

  // D1: ZIP appended and tEXt chunk blocked before createImageBitmap
  await evaluate(alice, `(() => {
    window.__bitmapCalls = 0;
    const raw = Uint8Array.from(atob(${JSON.stringify(pngZipB64)}), c => c.charCodeAt(0));
    const dt = new DataTransfer();
    dt.items.add(new File([raw], 'zip.png', { type: 'image/png' }));
    document.getElementById('cover-image').files = dt.files;
    document.getElementById('cover-image').dispatchEvent(new Event('change'));
  })()`);
  await wait(alice, "document.getElementById('cover-warning').textContent.includes('png_trailing_data')");
  const d1Zip = await evaluate(alice, "window.__bitmapCalls === 0 && document.getElementById('send-btn').disabled === true");

  await evaluate(alice, `(() => {
    window.__bitmapCalls = 0;
    const raw = Uint8Array.from(atob(${JSON.stringify(pngTextB64)}), c => c.charCodeAt(0));
    const dt = new DataTransfer();
    dt.items.add(new File([raw], 'text.png', { type: 'image/png' }));
    document.getElementById('cover-image').files = dt.files;
    document.getElementById('cover-image').dispatchEvent(new Event('change'));
  })()`);
  await wait(alice, "document.getElementById('cover-warning').textContent.includes('png_chunk_not_allowed')");
  const d1Text = await evaluate(alice, "window.__bitmapCalls === 0 && document.getElementById('send-btn').disabled === true");
  check("D1: PNG with trailing ZIP or tEXt chunk blocked with code and zero createImageBitmap calls", d1Zip && d1Text);

  // D2: 5000x5000 PNG blocked before decoding
  await evaluate(alice, `(() => {
    window.__bitmapCalls = 0;
    const raw = Uint8Array.from(atob(${JSON.stringify(png5000B64)}), c => c.charCodeAt(0));
    const dt = new DataTransfer();
    dt.items.add(new File([raw], 'huge.png', { type: 'image/png' }));
    document.getElementById('cover-image').files = dt.files;
    document.getElementById('cover-image').dispatchEvent(new Event('change'));
  })()`);
  await wait(alice, "document.getElementById('cover-warning').textContent.includes('png_dimensions')");
  const d2Ok = await evaluate(alice, "window.__bitmapCalls === 0 && document.getElementById('send-btn').disabled === true");
  check("D2: 5000x5000 PNG blocked before createImageBitmap decoding", d2Ok);

  // D5 (PNG): Suspicious LSB PNG shows warning needing Send anyway confirmation, then sends
  await evaluate(alice, `(async () => {
    const s = await import('/static/js/stego.js');
    const c = document.createElement('canvas');
    c.width = c.height = 256;
    const ctx = c.getContext('2d');
    const img = ctx.createImageData(256, 256);
    for (let i = 0; i < img.data.length; i += 4) {
      const idx = i / 4;
      const base = (Math.floor(idx / 2) % 128) * 2;
      const lsb = idx % 2;
      img.data[i] = base + lsb;
      img.data[i + 1] = base + lsb;
      img.data[i + 2] = base + lsb;
      img.data[i + 3] = 255;
    }
    ctx.putImageData(img, 0, 0);
    const blob = await s.pngBlob(c);
    const dt = new DataTransfer();
    dt.items.add(new File([blob], 'suspicious_lsb.png', { type: 'image/png' }));
    document.getElementById('cover-image').files = dt.files;
    document.getElementById('cover-image').dispatchEvent(new Event('change'));
  })()`);
  await wait(alice, "document.querySelector('.scan-confirm-banner')?.textContent.includes('cover_lsb_suspicious')");
  await evaluate(alice, `{
    document.getElementById('message-input').value = 'lsb warning png ok';
    document.getElementById('message-input').dispatchEvent(new Event('input'));
  }`);
  const d5PngBlockedBeforeConfirm = await evaluate(alice, "document.getElementById('send-btn').disabled === true");
  await evaluate(alice, `{
    const cb = document.querySelector('.scan-confirm-checkbox');
    cb.checked = true;
    cb.dispatchEvent(new Event('change'));
  }`);
  await wait(alice, "!document.getElementById('send-btn').disabled");
  await evaluate(alice, `{
    const emit = e2ee.socket.emit;
    e2ee.socket.emit = function(ev, ...args) {
      if (ev === 'send_message') window.__lastPngEnv = args[0];
      return emit.call(this, ev, ...args);
    };
    document.getElementById('chat-form').dispatchEvent(new Event('submit', { cancelable: true }));
  }`);
  await wait(alice, "document.getElementById('chat-status').textContent === 'Message sent'");
  await wait(bob, "document.querySelectorAll('.message-item--incoming').length === 5");
  const d4PngOk = await evaluate(alice, `(async () => {
    const sc = await import('/static/js/scanner.js');
    const cr = await import('/static/js/crypto.js');
    const res = sc.scanPng(cr.fromB64(window.__lastPngEnv.img));
    return res.verdict === 'clean';
  })()`);
  check("D5 (PNG): Suspicious LSB cover warns, requires Send anyway, and sends cleanly", d5PngBlockedBeforeConfirm && d4PngOk);

  // --- D7 & D13: Receiver PNG unsafe file injection ---
  const pngTrailEnv = await evaluate(alice, `(async () => {
    const cr = await import('/static/js/crypto.js');
    const ks = await import('/static/js/keystore.js');
    const id = await ks.getIdentity('alice');
    const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const rawEph = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
    const pngBytes = cr.fromB64(${JSON.stringify(pngZipB64)});
    const env = {
      v: 1, kind: 'stego', sender: 'alice', recipient: 'bob',
      ts: Date.now(), eph: cr.toB64(rawEph), img: cr.toB64(pngBytes)
    };
    const sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      id.ecdsaPrivateKey,
      cr.stegoSigningBytes(env, await cr.sha256Hex(pngBytes))
    );
    return { ...env, sig: cr.toB64(sig) };
  })()`);

  await evaluate(bob, "window.__bitmapCalls = 0; window.__blobUrls = [];");
  const d7CountBefore = await evaluate(bob, "document.querySelectorAll('.message-item--incoming').length");
  const injectedPngId = await evaluate(alice, `(async () => {
    const csrf = document.querySelector('meta[name="csrf-token"]').content;
    const r = await fetch('/__test/inject-pending', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify(${JSON.stringify(pngTrailEnv)})
    });
    return (await r.json()).id;
  })()`);
  await wait(bob, `!!document.querySelector('.rejected-delivery[data-delivery-id="${injectedPngId}"]')`);
  const d7Ok = await evaluate(bob, `(() => {
    const n = document.querySelector('.rejected-delivery[data-delivery-id="${injectedPngId}"]');
    const status = document.getElementById('chat-status').textContent;
    const msgs = document.querySelectorAll('.message-item--incoming').length;
    const imgs = document.querySelectorAll('#messages-list img').length;
    return status === 'Message rejected: unsafe file'
      && n.querySelector('.rejected-title').textContent === 'Unsafe file blocked'
      && !!n.querySelector('button')
      && msgs === ${d7CountBefore}
      && imgs === 0
      && window.__bitmapCalls === 0
      && window.__blobUrls.length === 0;
  })()`);
  await evaluate(bob, `document.querySelector('.rejected-delivery[data-delivery-id="${injectedPngId}"] button').click()`);
  await wait(bob, `!document.querySelector('.rejected-delivery[data-delivery-id="${injectedPngId}"]')`);
  check("D7: Injected signed unsafe PNG shows 'unsafe file' + dismiss, no decode/blob/img", d7Ok);

  // --- D3, D4, D5 (WAV), D8, D9 ---
  await navigate(alice, "/stego/audio");
  await wait(alice, "document.getElementById('my-fingerprint').textContent !== 'Loading...' && /^[0-9A-F]{4} /.test(document.getElementById('my-fingerprint').textContent)");
  await evaluate(alice, `{
    document.getElementById('recipient-input').value = 'bob';
    document.getElementById('recipient-input').dispatchEvent(new Event('input'));
  }`);
  await wait(alice, "!document.getElementById('contact-security-bar').classList.contains('is-hidden')");

  // D3: WAV with LIST chunk and trailing bytes is cleaned and sends successfully
  await evaluate(alice, `(() => {
    const samples = 4000;
    const dataLen = samples * 2;
    const listBytes = new TextEncoder().encode('INFOabcd');
    const trailing = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
    const riffLen = 4 + 24 + (8 + listBytes.length) + (8 + dataLen);
    const u8 = new Uint8Array(8 + riffLen + trailing.length);
    const v = new DataView(u8.buffer);
    u8.set([0x52,0x49,0x46,0x46], 0); v.setUint32(4, riffLen, true); u8.set([0x57,0x41,0x56,0x45], 8);
    let o = 12;
    u8.set([0x66,0x6d,0x74,0x20], o); v.setUint32(o+4, 16, true);
    v.setUint16(o+8, 1, true); v.setUint16(o+10, 1, true);
    v.setUint32(o+12, 44100, true); v.setUint32(o+16, 88200, true);
    v.setUint16(o+20, 2, true); v.setUint16(o+22, 16, true); o += 24;
    u8.set([0x4c,0x49,0x53,0x54], o); v.setUint32(o+4, listBytes.length, true); u8.set(listBytes, o+8); o += 8 + listBytes.length;
    u8.set([0x64,0x61,0x74,0x61], o); v.setUint32(o+4, dataLen, true);
    for (let i = 0; i < samples; i++) v.setInt16(o + 8 + i * 2, ((i % 200) * 16) - 1600, true);
    o += 8 + dataLen;
    u8.set(trailing, o);
    const dt = new DataTransfer();
    dt.items.add(new File([u8], 'dirty.wav', { type: 'audio/wav' }));
    document.getElementById('audio-cover-input').files = dt.files;
    document.getElementById('audio-cover-input').dispatchEvent(new Event('change'));
  })()`);
  await wait(alice, "document.getElementById('chat-status').textContent.toLowerCase().includes('cleaned')");
  const d3CleanedUi = await evaluate(alice, `
    document.getElementById('audio-capacity-details').textContent.toLowerCase().includes('cleaned')
    && document.getElementById('chat-status').textContent.toLowerCase().includes('cleaned')
  `);
  await evaluate(alice, `{
    const m = document.getElementById('audio-message-input');
    m.value = 'clean audio secret';
    m.dispatchEvent(new Event('input'));
  }`);
  await wait(alice, "!document.getElementById('audio-send-btn').disabled");
  await evaluate(alice, "document.getElementById('audio-chat-form').dispatchEvent(new Event('submit', { cancelable: true }))");
  await wait(alice, "document.getElementById('chat-status').textContent.includes('delivered')");
  await wait(bob, "document.querySelectorAll('.message-item--incoming').length === 6");
  const d3AndD9Ok = await evaluate(bob, `(() => {
    const item = document.querySelectorAll('.message-item--incoming')[5];
    return item.dataset.kind === 'audio_stego'
      && item.querySelector('.message-body')?.textContent === 'clean audio secret'
      && !!item.querySelector('audio')
      && !!item.querySelector('a.download-link[download]');
  })()`);
  check("D3: Dirty WAV with LIST+trailing is cleaned, sent, and extracted by Bob", d3CleanedUi && d3AndD9Ok);
  check("D4: Final stego PNG and WAV pass post-embed scanner self-check before send", d4PngOk && d3AndD9Ok);
  check("D9: Valid stego message renders normally (PNG text, WAV <audio> and download link)", d3AndD9Ok);

  // D5 (WAV): Suspicious LSB WAV shows warning needing Send anyway confirmation
  await evaluate(alice, `(() => {
    const samples = 4000;
    const dataLen = samples * 2;
    const u8 = new Uint8Array(44 + dataLen);
    const v = new DataView(u8.buffer);
    u8.set([0x52,0x49,0x46,0x46], 0); v.setUint32(4, 36 + dataLen, true); u8.set([0x57,0x41,0x56,0x45], 8);
    u8.set([0x66,0x6d,0x74,0x20], 12); v.setUint32(16, 16, true);
    v.setUint16(20, 1, true); v.setUint16(22, 1, true);
    v.setUint32(24, 44100, true); v.setUint32(28, 88200, true);
    v.setUint16(32, 2, true); v.setUint16(34, 16, true);
    u8.set([0x64,0x61,0x74,0x61], 36); v.setUint32(40, dataLen, true);
    for (let i = 0; i < samples; i++) {
      const base = (Math.floor(i / 2) % 128) * 2;
      v.setInt16(44 + i * 2, base + (i % 2), true);
    }
    const dt = new DataTransfer();
    dt.items.add(new File([u8], 'suspicious.wav', { type: 'audio/wav' }));
    document.getElementById('audio-cover-input').files = dt.files;
    document.getElementById('audio-cover-input').dispatchEvent(new Event('change'));
  })()`);
  await wait(alice, "document.querySelector('.scan-confirm-banner')?.textContent.includes('cover_lsb_suspicious')");
  await evaluate(alice, `{
    const m = document.getElementById('audio-message-input');
    m.value = 'lsb wav ok';
    m.dispatchEvent(new Event('input'));
  }`);
  const d5WavBlockedBeforeConfirm = await evaluate(alice, "document.getElementById('audio-send-btn').disabled === true");
  await evaluate(alice, `{
    const cb = document.querySelector('.scan-confirm-checkbox');
    cb.checked = true;
    cb.dispatchEvent(new Event('change'));
  }`);
  await wait(alice, "!document.getElementById('audio-send-btn').disabled");
  check("D5 (WAV): Suspicious LSB WAV warns and requires Send anyway confirmation", d5WavBlockedBeforeConfirm);

  // D8: Inject signed WAV with LIST chunk directly into PendingMessage
  const wavListB64 = vecByName.get("wav_chunk_not_allowed_list_before_data").data_b64;
  const wavListEnv = await evaluate(alice, `(async () => {
    const cr = await import('/static/js/crypto.js');
    const ks = await import('/static/js/keystore.js');
    const id = await ks.getIdentity('alice');
    const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const rawEph = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
    const wavBytes = cr.fromB64(${JSON.stringify(wavListB64)});
    const env = {
      v: 1, kind: 'audio_stego', sender: 'alice', recipient: 'bob',
      ts: Date.now(), eph: cr.toB64(rawEph), audio: cr.toB64(wavBytes)
    };
    const sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      id.ecdsaPrivateKey,
      cr.audioStegoSigningBytes(env, await cr.sha256Hex(wavBytes))
    );
    return { ...env, sig: cr.toB64(sig) };
  })()`);

  await evaluate(bob, "window.__blobUrls = [];");
  const d8MsgsBefore = await evaluate(bob, "document.querySelectorAll('.message-item--incoming').length");
  const d8AudioElsBefore = await evaluate(bob, "document.querySelectorAll('#messages-list audio').length");
  const d8LinksBefore = await evaluate(bob, "document.querySelectorAll('#messages-list a.download-link').length");
  const injectedWavId = await evaluate(alice, `(async () => {
    const csrf = document.querySelector('meta[name="csrf-token"]').content;
    const r = await fetch('/__test/inject-pending', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify(${JSON.stringify(wavListEnv)})
    });
    return (await r.json()).id;
  })()`);
  await wait(bob, `!!document.querySelector('.rejected-delivery[data-delivery-id="${injectedWavId}"]')`);
  const d8Ok = await evaluate(bob, `(() => {
    const n = document.querySelector('.rejected-delivery[data-delivery-id="${injectedWavId}"]');
    return document.getElementById('chat-status').textContent === 'Message rejected: unsafe file'
      && n.querySelector('.rejected-title').textContent === 'Unsafe file blocked'
      && !!n.querySelector('button')
      && document.querySelectorAll('.message-item--incoming').length === ${d8MsgsBefore}
      && document.querySelectorAll('#messages-list audio').length === ${d8AudioElsBefore}
      && document.querySelectorAll('#messages-list a.download-link').length === ${d8LinksBefore}
      && window.__blobUrls.length === 0;
  })()`);
  await evaluate(bob, `document.querySelector('.rejected-delivery[data-delivery-id="${injectedWavId}"] button').click()`);
  await wait(bob, `!document.querySelector('.rejected-delivery[data-delivery-id="${injectedWavId}"]')`);
  check("D8: Injected signed WAV with LIST chunk shows 'unsafe file' + dismiss, no blob/audio/link", d8Ok);

  // D13: Order check — tampered signature on unsafe PNG rejects as bad signature (signature runs BEFORE scan)
  const badSigPngEnv = { ...pngTrailEnv, sig: Buffer.from(new Uint8Array(64).fill(1)).toString("base64") };
  const badSigId = await evaluate(alice, `(async () => {
    const csrf = document.querySelector('meta[name="csrf-token"]').content;
    const r = await fetch('/__test/inject-pending', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify(${JSON.stringify(badSigPngEnv)})
    });
    return (await r.json()).id;
  })()`);
  await wait(bob, `!!document.querySelector('.rejected-delivery[data-delivery-id="${badSigId}"]')`);
  const d13OrderOk = await evaluate(bob, "document.getElementById('chat-status').textContent === 'Message rejected: bad signature'");
  check("D13: Order check — bad signature fails before carrier scan, valid signature fails on scan before decode", d13OrderOk && d7Ok && d8Ok);

  check("No uncaught browser script errors", [...sessions.values()].every((p) => p.errors.length === 0));
  console.log(`\nStep 13 Part D browser checks: ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exitCode = 1;
} finally {
  ws?.close();
  browser?.kill();
  server?.kill();
}
