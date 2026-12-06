"""Tests for audio steganography envelope validation, relay, persistence and limits."""
import base64
import pytest

from test_step6 import account_hash, app, envelope, login, sockets
from extensions import db, socketio
from models import PendingMessage
from tests.carriers import make_wav

WAV = make_wav(100)


@pytest.fixture
def audio_stego(envelope):
    return {
        k: v
        for k, v in {
            **envelope,
            "kind": "audio_stego",
            "audio": base64.b64encode(WAV).decode(),
        }.items()
        if k not in ("iv", "ct")
    }


def test_offline_audio_stego_preserved_exactly_and_owned_ack(app, audio_stego):
    alice = socketio.test_client(app, flask_test_client=login(app))
    result = alice.emit("send_message", audio_stego, callback=True)
    assert result["ok"]
    with app.app_context():
        row = db.session.get(PendingMessage, result["id"])
        assert row.iv is None and row.kind == "audio_stego" and row.ciphertext == audio_stego["audio"]
        assert row.envelope() == {"id": result["id"], **audio_stego}
    assert alice.emit("ack_message", {"id": result["id"]}, callback=True) == {"ok": False}
    bob = socketio.test_client(app, flask_test_client=login(app, "bob"))
    assert bob.get_received()[0]["args"] == {"id": result["id"], **audio_stego}
    assert bob.emit("ack_message", {"id": result["id"]}, callback=True) == {"ok": True}
    with app.app_context():
        assert PendingMessage.query.count() == 0
    alice.disconnect(); bob.disconnect()


def test_audio_stego_size_limit_and_wav_validation(app, sockets, audio_stego):
    _, _, alice, bob = sockets
    app.config["MAX_AUDIO_STEGO_BYTES"] = len(WAV)
    assert alice.emit("send_message", audio_stego, callback=True)["ok"]
    assert bob.get_received()[0]["args"]["audio"] == audio_stego["audio"]

    oversize_wav = make_wav(150)
    oversize = {**audio_stego, "audio": base64.b64encode(oversize_wav).decode()}
    assert alice.emit("send_message", oversize, callback=True) == {"ok": False, "error": "audio too large"}
    assert bob.get_received() == []


@pytest.mark.parametrize("change", [
    {"audio": "!!!!"},
    {"audio": 42},
    {"audio": base64.b64encode(b"NOT A WAV AT ALL").decode()},
    {"audio": base64.b64encode(b"RIFF\x00\x00\x00\x00OGGS").decode()}, # non-WAVE
    {"eph": "abcd"},
    {"sig": "abcd"},
    {"iv": "extra"},
    {"ct": "extra"},
    {"img": "extra"},
])
def test_audio_stego_envelope_rejections(app, sockets, audio_stego, change):
    _, _, alice, bob = sockets
    bad = {**audio_stego, **change}
    res = alice.emit("send_message", bad, callback=True)
    assert not res["ok"]
    assert bob.get_received() == []
