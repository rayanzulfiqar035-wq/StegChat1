"""Step 14 Part B server-support tests for encrypted chat attachments."""

from __future__ import annotations

import base64
import os
import secrets

import pytest

from app import create_app
from config import Config
from extensions import db, socketio
from models import PendingMessage, User
from test_step6 import BASE, account_hash, app, approve_fixture_contacts, envelope, login, sockets
from test_step8 import hardened, signed_in


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _attach_env(envelope: dict, kind: str, ct_bytes: bytes | None = None, **overrides) -> dict:
    payload = ct_bytes if ct_bytes is not None else os.urandom(64)
    msg = {
        **envelope,
        "kind": kind,
        "iv": _b64(os.urandom(12)),
        "ct": _b64(payload),
    }
    msg.update(overrides)
    return msg


@pytest.mark.parametrize("kind", ["attach_image", "attach_audio"])
def test_b1_b2_b9_valid_attachment_accepted_stored_byte_for_byte_pushed_and_acked(app, envelope, kind):
    opaque_ct = os.urandom(256)
    msg = _attach_env(envelope, kind, ct_bytes=opaque_ct)

    alice = socketio.test_client(app, flask_test_client=login(app))
    try:
        res = alice.emit("send_message", msg, callback=True)
        assert res["ok"] is True
        delivery_id = res["id"]

        with app.app_context():
            row = db.session.get(PendingMessage, delivery_id)
            assert row is not None
            assert row.kind == kind
            assert row.iv == msg["iv"]
            # B9: stored ciphertext equals submitted ct byte for byte.
            assert row.ciphertext == msg["ct"]
            assert base64.b64decode(row.ciphertext) == opaque_ct
            assert row.envelope() == {"id": delivery_id, **msg}

        # Sender cannot ack recipient's message.
        assert alice.emit("ack_message", {"id": delivery_id}, callback=True) == {"ok": False}

        bob = socketio.test_client(app, flask_test_client=login(app, "bob"))
        try:
            delivered = [e for e in bob.get_received() if e["name"] == "message"]
            assert len(delivered) == 1
            assert delivered[0]["args"] == {"id": delivery_id, **msg}
            assert bob.emit("ack_message", {"id": delivery_id}, callback=True) == {"ok": True}
        finally:
            bob.disconnect()

        with app.app_context():
            assert PendingMessage.query.count() == 0
    finally:
        alice.disconnect()


@pytest.mark.parametrize("kind", ["attach_image", "attach_audio"])
def test_b3_rejections_store_no_row(app, sockets, envelope, kind):
    _, _, alice, bob = sockets
    max_plain = (
        app.config["MAX_ATTACH_IMAGE_BYTES"]
        if kind == "attach_image"
        else app.config["MAX_ATTACH_AUDIO_BYTES"]
    )
    app.config["MAX_ATTACH_IMAGE_BYTES"] = 128
    app.config["MAX_ATTACH_AUDIO_BYTES"] = 128
    limit = 128 + 16
    assert max_plain >= 128

    base_msg = _attach_env(envelope, kind, ct_bytes=os.urandom(32))
    cases = [
        # Wrong field set (missing ct / has img instead)
        ({k: v for k, v in base_msg.items() if k != "ct"} | {"img": base_msg["ct"]}, "invalid payload"),
        # Missing iv
        ({k: v for k, v in base_msg.items() if k != "iv"}, "invalid payload"),
        # Extra field
        ({**base_msg, "filename": "photo.jpg"}, "invalid payload"),
        # iv not 16 base64 characters (too short and too long)
        ({**base_msg, "iv": _b64(os.urandom(9))}, "invalid iv"),
        ({**base_msg, "iv": _b64(os.urandom(15))}, "invalid iv"),
        # ct invalid base64
        ({**base_msg, "ct": "!!!!not-base64!!!!"}, "invalid base64"),
        # ct decoded below 17 bytes
        ({**base_msg, "ct": _b64(os.urandom(16))}, "invalid ciphertext"),
        ({**base_msg, "ct": _b64(b"")}, "invalid base64"),
        # ct above limit by one byte (same base64 block / decoded length check)
        ({**base_msg, "ct": _b64(os.urandom(limit + 1))}, "attachment too large"),
        # ct above encoded limit before decoding
        ({**base_msg, "ct": _b64(os.urandom(limit + 64))}, "attachment too large"),
        # unknown kind
        ({**base_msg, "kind": "attach_video"}, "unsupported kind"),
        # sender not session user
        ({**base_msg, "sender": "bob"}, "sender mismatch"),
        # bad eph / sig length
        ({**base_msg, "eph": _b64(os.urandom(32))}, "invalid ephemeral key"),
        ({**base_msg, "sig": _b64(os.urandom(32))}, "invalid signature"),
    ]

    for bad_msg, expected_error in cases:
        res = alice.emit("send_message", bad_msg, callback=True)
        assert res == {"ok": False, "error": expected_error}

    assert bob.get_received() == []
    with app.app_context():
        assert PendingMessage.query.count() == 0


def test_b4_oversize_audit_reason_only_no_payload_leak(app, sockets, envelope):
    _, _, alice, bob = sockets
    app.config["MAX_ATTACH_IMAGE_BYTES"] = 64
    oversize_msg = _attach_env(envelope, "attach_image", ct_bytes=os.urandom(64 + 16 + 1))

    res = alice.emit("send_message", oversize_msg, callback=True)
    assert res == {"ok": False, "error": "attachment too large"}
    assert bob.get_received() == []

    with open(app.config["AUDIT_LOG_PATH"], encoding="utf-8") as log_file:
        lines = [line for line in log_file.read().splitlines() if "event=message_rejected" in line]
    assert len(lines) == 1
    assert lines[0].endswith("event=message_rejected reason=attachment too large")
    assert "username=" not in lines[0]
    assert "ip=" not in lines[0]
    assert oversize_msg["ct"] not in lines[0]


def test_b5_byte_quota_enforced_and_freed_on_ack(app, envelope):
    # Configure small quota and small attachment limit so we can fill quota cleanly.
    app.config["MAX_ATTACH_IMAGE_BYTES"] = 100
    app.config["MAX_ATTACH_AUDIO_BYTES"] = 100
    # 90 bytes -> 120 base64 chars each; quota 240 chars allows 2 attachments, rejects 3rd.
    ct_90 = _b64(os.urandom(90))
    assert len(ct_90) == 120
    app.config["MAX_PENDING_BYTES_PER_PAIR"] = 240

    alice = socketio.test_client(app, flask_test_client=login(app))
    try:
        r1 = alice.emit("send_message", _attach_env(envelope, "attach_image", ct=ct_90), callback=True)
        r2 = alice.emit("send_message", _attach_env(envelope, "attach_audio", ct=ct_90), callback=True)
        assert r1["ok"] is True and r2["ok"] is True

        # Next attachment exceeds MAX_PENDING_BYTES_PER_PAIR -> queue_full.
        r3 = alice.emit("send_message", _attach_env(envelope, "attach_image", ct=_b64(os.urandom(17))), callback=True)
        assert r3 == {"ok": False, "error": "queue_full"}

        # Normal text messages are still allowed while pair count < MAX_PENDING_PER_PAIR.
        assert alice.emit("send_message", envelope, callback=True)["ok"] is True

        # Pair quota is independent of other recipients.
        r_other = alice.emit(
            "send_message",
            _attach_env(envelope, "attach_image", ct=ct_90, recipient="offline"),
            callback=True,
        )
        assert r_other["ok"] is True

        # Bob connects, receives queued messages, and acks one attachment -> quota freed.
        bob = socketio.test_client(app, flask_test_client=login(app, "bob"))
        try:
            assert bob.emit("ack_message", {"id": r1["id"]}, callback=True) == {"ok": True}
        finally:
            bob.disconnect()

        r4 = alice.emit("send_message", _attach_env(envelope, "attach_image", ct=ct_90), callback=True)
        assert r4["ok"] is True
    finally:
        alice.disconnect()


def test_b6_strict_rate_bucket_applies_to_attachments(hardened, envelope, monkeypatch):
    client = signed_in(hardened)
    socket = socketio.test_client(hardened, flask_test_client=client)
    now = [200.0]
    monkeypatch.setattr("events.monotonic", lambda: now[0])
    try:
        kinds = ["attach_image", "attach_audio", "attach_image", "attach_audio", "attach_image"]
        for kind in kinds:
            res = socket.emit("send_message", _attach_env(envelope, kind), callback=True)
            assert res["ok"] is True

        # 6th attachment in the 60s window hits the strict bucket (limit 5).
        blocked = socket.emit("send_message", _attach_env(envelope, "attach_audio"), callback=True)
        assert blocked == {"ok": False, "error": "rate_limited"}

        # After the window elapses, sending is permitted again.
        now[0] += 60
        assert socket.emit("send_message", _attach_env(envelope, "attach_image"), callback=True)["ok"] is True
    finally:
        socket.disconnect()


def test_b7_pending_message_envelope_explicit_mapping_and_unknown_kind_raises(app, envelope):
    with app.app_context():
        alice = User.query.filter_by(username="alice").one()
        bob = User.query.filter_by(username="bob").one()

        samples = [
            ("text", {"iv": envelope["iv"], "ct": envelope["ct"]}),
            ("attach_image", {"iv": _b64(os.urandom(12)), "ct": _b64(os.urandom(32))}),
            ("attach_audio", {"iv": _b64(os.urandom(12)), "ct": _b64(os.urandom(32))}),
            ("stego", {"img": _b64(b"png-bytes")}),
            ("audio_stego", {"audio": _b64(b"wav-bytes")}),
        ]
        for idx, (kind, payload_fields) in enumerate(samples, start=1):
            row = PendingMessage(
                id=idx,
                sender_id=alice.id,
                recipient_id=bob.id,
                kind=kind,
                ciphertext=payload_fields.get("ct") or payload_fields.get("img") or payload_fields.get("audio"),
                iv=payload_fields.get("iv"),
                ephemeral_public_key=envelope["eph"],
                signature=envelope["sig"],
                client_ts=envelope["ts"],
            )
            row.sender = alice
            row.recipient = bob
            rebuilt = row.envelope()
            assert rebuilt["kind"] == kind
            for key, val in payload_fields.items():
                assert rebuilt[key] == val
            if kind == "stego":
                assert "audio" not in rebuilt and "ct" not in rebuilt
            elif kind == "audio_stego":
                assert "img" not in rebuilt and "ct" not in rebuilt
            else:
                assert "img" not in rebuilt and "audio" not in rebuilt

        bad_row = PendingMessage(
            id=99,
            sender_id=alice.id,
            recipient_id=bob.id,
            kind="unknown_kind",
            ciphertext="AAAA",
            iv=None,
            ephemeral_public_key=envelope["eph"],
            signature=envelope["sig"],
            client_ts=envelope["ts"],
        )
        bad_row.sender = alice
        bad_row.recipient = bob
        with pytest.raises(ValueError, match="Unsupported pending message kind"):
            bad_row.envelope()


def test_b8_buffer_sizes_cover_largest_attachment_and_reject_oversize_cleanly(app, sockets, envelope, tmp_path):
    _, _, alice, bob = sockets

    max_img_b64 = 4 * ((app.config["MAX_ATTACH_IMAGE_BYTES"] + 16 + 2) // 3)
    max_aud_b64 = 4 * ((app.config["MAX_ATTACH_AUDIO_BYTES"] + 16 + 2) // 3)
    largest_attach_b64 = max(max_img_b64, max_aud_b64)
    assert app.config["MAX_CONTENT_LENGTH"] >= largest_attach_b64 + 65536
    assert socketio.server.eio.max_http_buffer_size >= largest_attach_b64 + 65536

    # Verify the largest allowed attachment (base64 expanded) is accepted and delivered.
    max_img_bytes = os.urandom(app.config["MAX_ATTACH_IMAGE_BYTES"] + 16)
    max_aud_bytes = os.urandom(app.config["MAX_ATTACH_AUDIO_BYTES"] + 16)
    res_img = alice.emit("send_message", _attach_env(envelope, "attach_image", ct_bytes=max_img_bytes), callback=True)
    res_aud = alice.emit("send_message", _attach_env(envelope, "attach_audio", ct_bytes=max_aud_bytes), callback=True)
    assert res_img["ok"] is True
    assert res_aud["ok"] is True

    # Verify one byte above the limit is rejected cleanly without crashing.
    over_aud = alice.emit(
        "send_message",
        _attach_env(envelope, "attach_audio", ct_bytes=os.urandom(app.config["MAX_ATTACH_AUDIO_BYTES"] + 16 + 1)),
        callback=True,
    )
    assert over_aud == {"ok": False, "error": "attachment too large"}

    # Verify HTTP MAX_CONTENT_LENGTH rejects an oversized body cleanly with 413.
    client = login(app)
    resp = client.post(
        "/api/keys",
        base_url=BASE,
        headers={"Referer": BASE + "/chat", "Content-Type": "application/json"},
        data=b"{" + b" " * (app.config["MAX_CONTENT_LENGTH"] + 1) + b"}",
    )
    assert resp.status_code == 413

    # Also verify raised attachment limits in a custom Config scale max_http_buffer_size cleanly.
    class LargeAttachConfig(Config):
        TESTING = True
        SECRET_KEY = secrets.token_hex(32)
        SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
        AUDIT_LOG_PATH = str(tmp_path / "large_audit.log")
        MAX_ATTACH_AUDIO_BYTES = 12_000_000
        MAX_CONTENT_LENGTH = max(
            Config.MAX_TEXT_BYTES,
            4 * ((max(Config.MAX_STEGO_BYTES, Config.MAX_AUDIO_STEGO_BYTES, Config.MAX_ATTACH_IMAGE_BYTES + 16, 12_000_000 + 16) + 2) // 3),
        ) + 65536

    large_app = create_app(LargeAttachConfig)
    try:
        expected_min = 4 * ((12_000_000 + 16 + 2) // 3) + 65536
        assert large_app.config["MAX_CONTENT_LENGTH"] >= expected_min
        assert socketio.server.eio.max_http_buffer_size >= expected_min
    finally:
        with large_app.app_context():
            db.session.remove()
            db.engine.dispose()
        for handler in large_app.extensions["audit_logger"].handlers:
            handler.close()
