"""SQL injection proof and SQLite foreign-key hardening tests (Step 15 Part B).

Parameterised SQLAlchemy ORM queries prevent SQL injection by construction;
these tests demonstrate that property across all user-controlled HTTP and
Socket.IO inputs and verify that SQLite foreign-key enforcement is active.
"""

from __future__ import annotations

import base64
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from app import create_app
from auth import _ph
from cleanup import delete_expired_messages
from config import Config
from extensions import db, socketio
from models import LoginAttempt, PendingMessage, PhonebookContact, User

BASE = "https://localhost:5000"
PASSWORD = "test-only-account-password"

STRING_PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1--",
    "admin'--",
    '"; DROP TABLE users;--',
    "' UNION SELECT username,password_hash FROM users--",
    "1; SELECT pg_sleep(5)",
    "%",
    "_",
    "\\",
    "\x00",
    "a" * 10_000,
    "\u02bc",  # U+02BC modifier letter apostrophe
    "\u2019",  # U+2019 right single quotation mark
    "\uff07",  # U+FF07 fullwidth apostrophe
]

NUMERIC_PAYLOADS = [
    "1 OR 1=1",
    -1,
    1.5,
    99999999999999999999,
]

_AUDIT_LINE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} "
    r"event=[a-z_]+"
    r"(?: reason=[A-Za-z0-9_ ]+)?"
    r"(?: username=(?:[a-z0-9_]{3,32}|<invalid>))?"
    r"(?: ip=(?:[0-9a-fA-F.:]+|unknown))?$"
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


@pytest.fixture(scope="module")
def sqli_account_hash() -> str:
    return _ph.hash(PASSWORD)


@pytest.fixture
def sqli_app(sqli_account_hash, tmp_path):
    class SqliTestConfig(Config):
        TESTING = True
        RATELIMIT_ENABLED = False
        SOCKET_RATE_LIMIT_ENABLED = False
        SECRET_KEY = secrets.token_hex(32)
        SQLALCHEMY_DATABASE_URI = "sqlite:///" + str(tmp_path / "sqli.db")
        AUDIT_LOG_PATH = str(tmp_path / "audit.log")

    app = create_app(SqliTestConfig)
    with app.app_context():
        alice = User(username="alice", password_hash=sqli_account_hash)
        bob = User(username="bob", password_hash=sqli_account_hash)
        carol = User(username="carol", password_hash=sqli_account_hash)
        db.session.add_all([alice, bob, carol])
        db.session.flush()
        # Alice <-> Bob are approved contacts; Carol is unapproved for contact-route tests.
        db.session.add(
            PhonebookContact(
                user_a_id=alice.id,
                user_b_id=bob.id,
                requested_by_id=alice.id,
                accepted=True,
            )
        )
        # Seed a pending delivery owned by Bob so we can verify ack_message never touches it.
        db.session.add(
            PendingMessage(
                sender_id=alice.id,
                recipient_id=bob.id,
                kind="text",
                ciphertext=_b64(b"c" * 32),
                iv=_b64(b"i" * 12),
                ephemeral_public_key=_b64(b"\x04" + b"e" * 64),
                signature=_b64(b"s" * 64),
                client_ts=1_731_600_000_000,
            )
        )
        db.session.commit()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()
    for handler in app.extensions["audit_logger"].handlers:
        handler.close()


def _csrf(client) -> str:
    resp = client.get("/", base_url=BASE, follow_redirects=True)
    match = re.search(
        r'(?:name="csrf_token"[^>]*value="|name="csrf-token"[^>]*content=")([^"]+)"',
        resp.text,
    )
    assert match is not None
    return match.group(1)


def _login_client(app, username: str = "alice"):
    client = app.test_client()
    token = _csrf(client)
    resp = client.post(
        "/login",
        base_url=BASE,
        headers={"Referer": BASE + "/login"},
        data={"username": username, "password": PASSWORD, "csrf_token": token},
    )
    assert resp.status_code == 302
    return client


def _snapshot_db(app) -> tuple[set[str], dict[str, int]]:
    with app.app_context():
        tables = set(inspect(db.engine).get_table_names())
        counts = {
            "users": User.query.count(),
            "pending_messages": PendingMessage.query.count(),
            "phonebook_contacts": PhonebookContact.query.count(),
            "login_attempts": LoginAttempt.query.count(),
        }
    return tables, counts


def _valid_jwk() -> dict[str, str]:
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64url(b"\x01" * 32),
        "y": _b64url(b"\x02" * 32),
    }


def _valid_envelope(sender: str = "alice", recipient: str = "bob") -> dict:
    return {
        "v": 1,
        "kind": "text",
        "sender": sender,
        "recipient": recipient,
        "ts": 1_731_600_000_000,
        "eph": _b64(b"\x04" + b"e" * 64),
        "iv": _b64(b"i" * 12),
        "ct": _b64(b"c" * 32),
        "sig": _b64(b"s" * 64),
    }


def test_sql_injection_payloads_across_all_http_and_socket_inputs(sqli_app):
    """Send every spec payload through all HTTP routes and Socket.IO events."""
    initial_tables, initial_counts = _snapshot_db(sqli_app)
    assert initial_counts["pending_messages"] == 1

    anon = sqli_app.test_client()
    authed = _login_client(sqli_app, "alice")
    bob_client = _login_client(sqli_app, "bob")

    # Baseline valid login succeeded and logged 2 successful LoginAttempt rows.
    _, post_login_counts = _snapshot_db(sqli_app)
    assert post_login_counts == {**initial_counts, "login_attempts": initial_counts["login_attempts"] + 2}

    alice_socket = socketio.test_client(sqli_app, flask_test_client=authed)
    bob_socket = socketio.test_client(sqli_app, flask_test_client=bob_client)

    try:
        # 1) Unauthenticated HTTP routes: /register and /login
        for payload in STRING_PAYLOADS:
            reg_token = _csrf(anon)
            reg_resp = anon.post(
                "/register",
                base_url=BASE,
                headers={"Referer": BASE + "/register"},
                data={
                    "username": payload,
                    "password": "ValidLongPassword123!",
                    "confirm": "ValidLongPassword123!",
                    "csrf_token": reg_token,
                },
            )
            assert reg_resp.status_code < 500
            assert reg_resp.status_code != 302

            login_token = _csrf(anon)
            login_resp = anon.post(
                "/login",
                base_url=BASE,
                headers={"Referer": BASE + "/login"},
                data={
                    "username": payload,
                    "password": payload or "x",
                    "csrf_token": login_token,
                },
            )
            assert login_resp.status_code == 200
            assert "Invalid username or password." in login_resp.text

        # 2) Authenticated /api/* routes (contacts, keys, directory, profile)
        api_csrf = _csrf(authed)
        api_headers = {"Referer": BASE + "/chat", "X-CSRFToken": api_csrf}

        for payload in STRING_PAYLOADS:
            encoded = quote(payload, safe="")

            # GET /api/contacts with query parameter probes
            r_contacts_get = authed.get(
                f"/api/contacts?username={encoded}&q={encoded}",
                base_url=BASE,
            )
            assert r_contacts_get.status_code == 200

            # POST /api/contacts
            r_contacts_post = authed.post(
                "/api/contacts",
                base_url=BASE,
                headers=api_headers,
                json={"username": payload},
            )
            assert 400 <= r_contacts_post.status_code < 500

            # POST /api/contacts/<username>/accept
            r_accept = authed.post(
                f"/api/contacts/{encoded}/accept",
                base_url=BASE,
                headers=api_headers,
            )
            assert 400 <= r_accept.status_code < 500

            # DELETE /api/contacts/<username>
            r_delete = authed.delete(
                f"/api/contacts/{encoded}",
                base_url=BASE,
                headers=api_headers,
            )
            assert 400 <= r_delete.status_code < 500

            # GET /api/me with query parameter probes
            r_me = authed.get(f"/api/me?username={encoded}&id={encoded}", base_url=BASE)
            assert r_me.status_code == 200

            # GET /api/users/<username>/keys (path and query probes)
            r_keys_get = authed.get(
                f"/api/users/{encoded}/keys?username={encoded}",
                base_url=BASE,
            )
            assert 400 <= r_keys_get.status_code < 500

            # POST /api/keys and PUT /api/keys with malformed/injected JWK members
            bad_jwk_payloads = [
                {"ecdh_jwk": payload, "ecdsa_jwk": _valid_jwk()},
                {
                    "ecdh_jwk": {**_valid_jwk(), "x": payload},
                    "ecdsa_jwk": {**_valid_jwk(), "kty": payload},
                },
                {
                    "ecdh_jwk": {**_valid_jwk(), "d": payload},
                    "ecdsa_jwk": _valid_jwk(),
                },
            ]
            for jwk_body in bad_jwk_payloads:
                for method in ("POST", "PUT"):
                    r_keys = authed.open(
                        "/api/keys",
                        method=method,
                        base_url=BASE,
                        headers=api_headers,
                        json=jwk_body,
                    )
                    assert 400 <= r_keys.status_code < 500
                    assert r_keys.is_json and "error" in r_keys.json

        # 3) Socket.IO send_message: test all string and numeric payloads across fields
        base_env = _valid_envelope()
        for payload in STRING_PAYLOADS:
            # Especially recipient, plus sender, kind, eph, iv, ct, sig
            for field in ("recipient", "sender", "kind", "eph", "iv", "ct", "sig", "v", "ts"):
                mutated = {**base_env, field: payload}
                ack = alice_socket.emit("send_message", mutated, callback=True)
                if field == "ct" and payload == "a" * 10_000:
                    # 10,000 'a's is valid canonical base64 within MAX_TEXT_BYTES;
                    # verify ORM stores and recipient ack deletes it cleanly.
                    assert ack["ok"] is True and isinstance(ack["id"], int)
                    assert bob_socket.emit("ack_message", {"id": ack["id"]}, callback=True) == {"ok": True}
                else:
                    assert ack["ok"] is False
                    assert ack["error"] != "server error"

            # Also stego and audio_stego carrier fields
            stego_mutated = {
                "v": 1,
                "kind": "stego",
                "sender": "alice",
                "recipient": payload,
                "ts": 1_731_600_000_000,
                "eph": base_env["eph"],
                "img": payload,
                "sig": base_env["sig"],
            }
            ack_stego = alice_socket.emit("send_message", stego_mutated, callback=True)
            assert ack_stego["ok"] is False and ack_stego["error"] != "server error"

            audio_mutated = {
                "v": 1,
                "kind": "audio_stego",
                "sender": "alice",
                "recipient": payload,
                "ts": 1_731_600_000_000,
                "eph": base_env["eph"],
                "audio": payload,
                "sig": base_env["sig"],
            }
            ack_audio = alice_socket.emit("send_message", audio_mutated, callback=True)
            assert ack_audio["ok"] is False and ack_audio["error"] != "server error"

        for num_payload in NUMERIC_PAYLOADS:
            for num_field in ("v", "ts"):
                mutated = {**base_env, num_field: num_payload}
                ack = alice_socket.emit("send_message", mutated, callback=True)
                assert ack["ok"] is False and ack["error"] != "server error"

        # 4) Socket.IO ack_message id with all string and numeric payloads (B4)
        # Must fail and never delete Bob's existing pending row (id=1).
        for payload in [*STRING_PAYLOADS, *NUMERIC_PAYLOADS, 1]:
            ack_del = alice_socket.emit("ack_message", {"id": payload}, callback=True)
            assert ack_del == {"ok": False}

    finally:
        alice_socket.disconnect()
        bob_socket.disconnect()

    # Verify table set and row counts are completely unchanged after all attacks.
    final_tables, final_counts = _snapshot_db(sqli_app)
    assert final_tables == initial_tables
    assert final_counts == post_login_counts

    # Verify Bob's seeded pending message still exists untouched.
    with sqli_app.app_context():
        row = db.session.get(PendingMessage, 1)
        assert row is not None and row.recipient.username == "bob"

    # B5: Verify audit log contains only allowlisted events/reasons and zero payload text.
    audit_text = open(sqli_app.config["AUDIT_LOG_PATH"], encoding="utf-8").read()
    assert audit_text.strip(), "Expected audit log entries during test run"
    audit_bodies = []
    for line in audit_text.splitlines():
        assert _AUDIT_LINE_RE.match(line), f"Unexpected/unsafe audit log line: {line!r}"
        audit_bodies.append(line.split(" ", 2)[2])
    body_text = "\n".join(audit_bodies)
    for payload in [*STRING_PAYLOADS, *NUMERIC_PAYLOADS]:
        if isinstance(payload, str) and payload in {"_", "\\", "%"}:
            continue
        assert str(payload) not in body_text


def test_login_payload_and_wrong_password_return_identical_error_and_behaviour(sqli_app):
    """B3: Payload usernames and real-user wrong passwords share message & behaviour."""
    client = sqli_app.test_client()

    wrong_pw_resp = client.post(
        "/login",
        base_url=BASE,
        headers={"Referer": BASE + "/login"},
        data={"username": "alice", "password": "wrong-password-123", "csrf_token": _csrf(client)},
    )
    assert wrong_pw_resp.status_code == 200
    assert "Invalid username or password." in wrong_pw_resp.text
    assert 'class="field-error"' not in wrong_pw_resp.text

    for payload in STRING_PAYLOADS:
        payload_resp = client.post(
            "/login",
            base_url=BASE,
            headers={"Referer": BASE + "/login"},
            data={
                "username": payload,
                "password": "wrong-password-123",
                "csrf_token": _csrf(client),
            },
        )
        assert payload_resp.status_code == 200
        assert "Invalid username or password." in payload_resp.text
        assert 'class="field-error"' not in payload_resp.text
        assert client.get("/api/me", base_url=BASE).status_code == 401


def test_foreign_keys_enabled_reject_missing_user_and_cleanup_works(sqli_app):
    """B6 & B7: PRAGMA foreign_keys=ON rejects orphan inserts and expiry still deletes."""
    with sqli_app.app_context():
        with db.engine.connect() as conn:
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
            assert conn.exec_driver_sql("PRAGMA secure_delete").scalar() == 1

        # B6: Delivery referencing a missing recipient_id or sender_id must fail.
        orphan_recipient = PendingMessage(
            sender_id=1,
            recipient_id=999_999,
            kind="text",
            ciphertext=_b64(b"c" * 32),
            iv=_b64(b"i" * 12),
            ephemeral_public_key=_b64(b"\x04" + b"e" * 64),
            signature=_b64(b"s" * 64),
            client_ts=1_731_600_000_000,
        )
        db.session.add(orphan_recipient)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()

        orphan_sender = PendingMessage(
            sender_id=999_999,
            recipient_id=2,
            kind="text",
            ciphertext=_b64(b"c" * 32),
            iv=_b64(b"i" * 12),
            ephemeral_public_key=_b64(b"\x04" + b"e" * 64),
            signature=_b64(b"s" * 64),
            client_ts=1_731_600_000_000,
        )
        db.session.add(orphan_sender)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()

        # Phonebook entry referencing a missing user must also fail.
        orphan_contact = PhonebookContact(
            user_a_id=1,
            user_b_id=999_999,
            requested_by_id=1,
            accepted=True,
        )
        db.session.add(orphan_contact)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()

        # B7: cleanup.delete_expired_messages() deletes expired deliveries with FKs enabled.
        old_msg = PendingMessage(
            sender_id=1,
            recipient_id=2,
            kind="text",
            ciphertext=_b64(b"c" * 32),
            iv=_b64(b"i" * 12),
            ephemeral_public_key=_b64(b"\x04" + b"e" * 64),
            signature=_b64(b"s" * 64),
            client_ts=1_731_600_000_000,
            created_at=datetime.now(timezone.utc) - timedelta(days=30),
        )
        db.session.add(old_msg)
        db.session.commit()
        old_id = old_msg.id
        db.session.remove()

    with sqli_app.app_context():
        deleted = delete_expired_messages()
        assert deleted == 1
        assert db.session.get(PendingMessage, old_id) is None
        assert db.session.get(PendingMessage, 1) is not None
        assert User.query.count() == 3
