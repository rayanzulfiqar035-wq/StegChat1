"""Step 15 Part C regression tests for approved audit findings."""

from __future__ import annotations

import base64
from pathlib import Path

from extensions import socketio
from models import User
from test_step6 import BASE, PASSWORD, account_hash, app, csrf, envelope, login
from test_step8 import hardened, signed_in
from tests.carriers import make_png, make_wav


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _stego_env(envelope: dict, raw_png: bytes) -> dict:
    return {
        **{k: v for k, v in envelope.items() if k not in ("iv", "ct")},
        "kind": "stego",
        "img": _b64(raw_png),
    }


def _audio_env(envelope: dict, raw_wav: bytes) -> dict:
    return {
        **{k: v for k, v in envelope.items() if k not in ("iv", "ct")},
        "kind": "audio_stego",
        "audio": _b64(raw_wav),
    }


def test_aud01_aud02_coop_and_permissions_policy_headers(hardened):
    """AUD-01 / AUD-02: COOP same-origin and strict Permissions-Policy on responses."""
    anon = hardened.test_client()
    authed = signed_in(hardened)

    for client, path in (
        (anon, "/login"),
        (anon, "/static/css/style.css"),
        (anon, "/api/me"),
        (authed, "/chat"),
        (authed, "/api/me"),
    ):
        resp = client.get(path, base_url=BASE)
        assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
        policy = resp.headers.get("Permissions-Policy", "")
        for directive in ("camera=()", "geolocation=()", "payment=()", "microphone=(self)"):
            assert directive in policy


def test_aud03_cache_control_no_store_on_sensitive_routes(hardened):
    """AUD-03: Cache-Control: no-store on API, authenticated HTML, and auth forms."""
    anon = hardened.test_client()
    authed = signed_in(hardened)

    for path in ("/login", "/register", "/api/me"):
        resp = anon.get(path, base_url=BASE)
        assert resp.headers.get("Cache-Control") == "no-store"

    for path in ("/chat", "/stego", "/stego/image", "/stego/audio", "/stego/text", "/api/me", "/api/contacts"):
        resp = authed.get(path, base_url=BASE)
        assert resp.status_code == 200
        assert resp.headers.get("Cache-Control") == "no-store"

    keys_resp = authed.get("/api/users/bob/keys", base_url=BASE)
    assert keys_resp.status_code == 404
    assert keys_resp.headers.get("Cache-Control") == "no-store"

    static_resp = anon.get("/static/css/style.css", base_url=BASE)
    assert static_resp.status_code == 200
    assert "no-store" not in static_resp.headers.get("Cache-Control", "")


def test_aud06_byte_quota_includes_stego_and_audio_stego(app, envelope):
    """AUD-06: stego and audio_stego count toward MAX_PENDING_BYTES_PER_PAIR."""
    png_bytes = make_png(2, 2, color_type=6)
    wav_bytes = make_wav(8, sample_rate=8000, channels=1)
    png_msg = _stego_env(envelope, png_bytes)
    wav_msg = _audio_env(envelope, wav_bytes)

    # Allow one PNG + one WAV carrier, reject the next heavy carrier, allow text.
    app.config["MAX_PENDING_BYTES_PER_PAIR"] = len(png_msg["img"]) + len(wav_msg["audio"])

    alice = socketio.test_client(app, flask_test_client=login(app))
    try:
        assert alice.emit("send_message", png_msg, callback=True)["ok"] is True
        assert alice.emit("send_message", wav_msg, callback=True)["ok"] is True
        assert alice.emit("send_message", png_msg, callback=True) == {
            "ok": False,
            "error": "queue_full",
        }
        assert alice.emit(
            "send_message",
            {**envelope, "kind": "attach_image", "ct": _b64(b"x" * 32)},
            callback=True,
        ) == {"ok": False, "error": "queue_full"}
        # Text remains exempt from the heavy-payload byte quota.
        assert alice.emit("send_message", envelope, callback=True)["ok"] is True

        # Recipient ack frees heavy-payload byte quota.
        bob = socketio.test_client(app, flask_test_client=login(app, "bob"))
        try:
            deliveries = [e["args"] for e in bob.get_received() if e["name"] == "message"]
            assert len(deliveries) == 3
            assert bob.emit("ack_message", {"id": deliveries[0]["id"]}, callback=True) == {"ok": True}
        finally:
            bob.disconnect()

        assert alice.emit("send_message", png_msg, callback=True)["ok"] is True
    finally:
        alice.disconnect()


def test_aud07_password_length_capped_on_register_and_login(hardened, monkeypatch):
    """AUD-07: oversized passwords are rejected without hashing >256 chars under _login_lock."""
    import auth as auth_mod

    client = hardened.test_client()
    oversized = "A" * 300

    # Registration rejects >256 character passwords cleanly.
    reg_token = csrf(client)
    reg_resp = client.post(
        "/register",
        base_url=BASE,
        headers={"Referer": BASE + "/register"},
        data={
            "username": "longpassuser",
            "password": oversized,
            "confirm": oversized,
            "csrf_token": reg_token,
        },
    )
    assert reg_resp.status_code == 200
    with hardened.app_context():
        assert User.query.filter_by(username="longpassuser").first() is None

    # Login passes a bounded dummy string to Argon2id rather than the 300-char payload.
    verified_inputs: list[str] = []
    real_ph = auth_mod._ph

    class _PhProxy:
        def __getattr__(self, name):
            return getattr(real_ph, name)

        def verify(self, hashed: str, candidate: str):
            verified_inputs.append(candidate)
            return real_ph.verify(hashed, candidate)

    monkeypatch.setattr(auth_mod, "_ph", _PhProxy())
    login_token = csrf(client)
    login_resp = client.post(
        "/login",
        base_url=BASE,
        headers={"Referer": BASE + "/login"},
        data={"username": "alice", "password": oversized, "csrf_token": login_token},
    )
    assert login_resp.status_code == 200
    assert "Invalid username or password." in login_resp.text
    assert len(verified_inputs) == 1
    assert len(verified_inputs[0]) <= 256


def test_aud09_api_me_rate_limited(hardened):
    """AUD-09: GET /api/me enforces 60 per minute rate limit."""
    authed = signed_in(hardened)
    for _ in range(60):
        assert authed.get("/api/me", base_url=BASE).status_code == 200
    limited = authed.get("/api/me", base_url=BASE)
    assert limited.status_code == 429
    assert limited.is_json


def test_aud10_no_innerhtml_in_frontend_source():
    """AUD-10: no innerHTML usage in non-vendor static JS or templates."""
    root = Path(__file__).resolve().parent.parent
    targets = [
        p for p in (root / "static" / "js").rglob("*.js") if "vendor" not in p.parts
    ] + list((root / "templates").rglob("*.html"))
    offenders = [
        str(p.relative_to(root))
        for p in targets
        if "innerHTML" in p.read_text(encoding="utf-8")
    ]
    assert offenders == []
