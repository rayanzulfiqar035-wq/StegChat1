"""Step 13 Part C server-gate tests for PNG and WAV stego carriers."""

from __future__ import annotations

import base64

import pytest

from extensions import db, socketio
from models import PendingMessage, PhonebookContact
from test_step6 import account_hash, app, envelope, login, sockets
from test_step8 import hardened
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


def test_c1_c4_valid_png_accepted_stored_byte_for_byte_and_acked(app, envelope):
    valid_png = make_png(4, 4, color_type=6, extra_before_idat=[(b"sRGB", b"\x00")])
    msg = _stego_env(envelope, valid_png)

    alice = socketio.test_client(app, flask_test_client=login(app))
    try:
        res = alice.emit("send_message", msg, callback=True)
        assert res["ok"] is True
        delivery_id = res["id"]

        with app.app_context():
            row = db.session.get(PendingMessage, delivery_id)
            assert row is not None
            assert row.kind == "stego"
            assert row.ciphertext == msg["img"]
            assert base64.b64decode(row.ciphertext) == valid_png
            assert row.envelope() == {"id": delivery_id, **msg}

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


def test_c2_c4_valid_wav_accepted_stored_byte_for_byte_and_acked(app, envelope):
    valid_wav = make_wav(120, channels=2, sample_rate=48000)
    msg = _audio_env(envelope, valid_wav)

    alice = socketio.test_client(app, flask_test_client=login(app))
    try:
        res = alice.emit("send_message", msg, callback=True)
        assert res["ok"] is True
        delivery_id = res["id"]

        with app.app_context():
            row = db.session.get(PendingMessage, delivery_id)
            assert row is not None
            assert row.kind == "audio_stego"
            assert row.ciphertext == msg["audio"]
            assert base64.b64decode(row.ciphertext) == valid_wav
            assert row.envelope() == {"id": delivery_id, **msg}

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


@pytest.mark.parametrize(
    "bad_png",
    [
        make_png(2, 2, trailing=b"PK\x03\x04" + b"\x00" * 32),
        make_png(2, 2, extra_after_idat=[(b"tEXt", b"Comment\x00hello")]),
        make_png(2, 2, after_iend_chunks=[(b"IDAT", b"x")]),
    ],
    ids=["zip_after_iend", "text_chunk", "chunk_after_iend"],
)
def test_c3_c5_unsafe_png_rejected_not_stored_and_audited(app, sockets, envelope, bad_png):
    _, _, alice, bob = sockets
    msg = _stego_env(envelope, bad_png)

    res = alice.emit("send_message", msg, callback=True)
    assert res == {"ok": False, "error": "unsafe image"}
    assert bob.get_received() == []
    with app.app_context():
        assert PendingMessage.query.count() == 0

    with open(app.config["AUDIT_LOG_PATH"], encoding="utf-8") as log_file:
        audit_text = log_file.read()
    assert "event=message_rejected reason=unsafe image" in audit_text
    assert "png_" not in audit_text
    assert msg["img"] not in audit_text


def test_c3_server_respects_configured_scan_dimension_and_pixel_caps(app, sockets, envelope):
    _, _, alice, bob = sockets
    app.config["SCAN_MAX_IMAGE_DIM"] = 8
    oversized_dim_png = make_png(16, 4, idat_chunks=[b"\x00" * 4])
    res = alice.emit("send_message", _stego_env(envelope, oversized_dim_png), callback=True)
    assert res == {"ok": False, "error": "unsafe image"}
    assert bob.get_received() == []


@pytest.mark.parametrize(
    "bad_wav",
    [
        make_wav(50, extra_before_data=[(b"LIST", b"INFO\x00\x00\x00\x00")]),
        make_wav(50, trailing=b"MZ" + b"\x00" * 30),
        make_wav(50, data_before_fmt=True),
    ],
    ids=["list_chunk", "trailing_exe_bytes", "data_before_fmt"],
)
def test_c3_c5_unsafe_wav_rejected_not_stored_and_audited(app, sockets, envelope, bad_wav):
    _, _, alice, bob = sockets
    msg = _audio_env(envelope, bad_wav)

    res = alice.emit("send_message", msg, callback=True)
    assert res == {"ok": False, "error": "unsafe audio"}
    assert bob.get_received() == []
    with app.app_context():
        assert PendingMessage.query.count() == 0

    with open(app.config["AUDIT_LOG_PATH"], encoding="utf-8") as log_file:
        audit_text = log_file.read()
    assert "event=message_rejected reason=unsafe audio" in audit_text
    assert "wav_" not in audit_text
    assert msg["audio"] not in audit_text


def test_c6_oversize_checks_run_before_structural_scan(app, sockets, envelope):
    _, _, alice, bob = sockets

    valid_png = make_png(1, 1)
    app.config["MAX_STEGO_BYTES"] = len(valid_png)
    # Even with unsafe trailing data, size check fires first and returns image too large.
    oversize_png = valid_png + b"PK\x03\x04"
    assert alice.emit("send_message", _stego_env(envelope, oversize_png), callback=True) == {
        "ok": False,
        "error": "image too large",
    }

    valid_wav = make_wav(50)
    app.config["MAX_AUDIO_STEGO_BYTES"] = len(valid_wav)
    oversize_wav = valid_wav + b"LIST"
    assert alice.emit("send_message", _audio_env(envelope, oversize_wav), callback=True) == {
        "ok": False,
        "error": "audio too large",
    }
    assert bob.get_received() == []


def test_c7_rate_limit_queue_cap_and_contact_approval_with_valid_carriers(
    hardened, envelope, monkeypatch
):
    valid_png = make_png(1, 1)
    valid_wav = make_wav(50)
    png_msg = _stego_env(envelope, valid_png)
    wav_msg = _audio_env(envelope, valid_wav)

    alice_http = login(hardened)
    alice = socketio.test_client(hardened, flask_test_client=alice_http)
    now = [200.0]
    monkeypatch.setattr("events.monotonic", lambda: now[0])
    try:
        for idx in range(5):
            payload = png_msg if idx % 2 == 0 else wav_msg
            assert alice.emit("send_message", payload, callback=True)["ok"] is True
        assert alice.emit("send_message", wav_msg, callback=True) == {
            "ok": False,
            "error": "rate_limited",
        }
        # Text remains available when stego bucket is exhausted.
        assert alice.emit("send_message", envelope, callback=True)["ok"] is True

        now[0] += 60.0
        hardened.config["MAX_PENDING_PER_PAIR"] = 6
        assert alice.emit("send_message", png_msg, callback=True) == {
            "ok": False,
            "error": "queue_full",
        }

        with hardened.app_context():
            PhonebookContact.query.delete()
            db.session.commit()
        assert alice.emit("send_message", wav_msg, callback=True) == {
            "ok": False,
            "error": "contact not approved",
        }
    finally:
        alice.disconnect()
