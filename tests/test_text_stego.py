"""Text composer access and reuse of the existing authenticated chat controls."""
from test_step6 import BASE, account_hash, app, csrf, login


def test_text_composer_requires_login_and_uses_existing_transport(app):
    assert app.test_client().get('/stego/text', base_url=BASE).status_code == 302
    client = login(app)
    page = client.get('/stego/text', base_url=BASE)
    assert page.status_code == 200
    assert 'text-stego-fields' in page.text and 'text-stego-secret' in page.text
    assert 'chat.js' in page.text and 'socket.io.min.js' in page.text
    assert 'data-max-text-bytes="16384"' in page.text
    assert '<fieldset disabled' not in page.text
    assert 'unsafe-inline' not in page.headers['Content-Security-Policy']
    assert client.post('/stego/text', base_url=BASE, headers={
        'Referer': BASE + '/stego/text', 'X-CSRFToken': csrf(client)}).status_code == 405


def test_text_card_is_available_without_enabling_audio(app):
    page = login(app).get('/stego', base_url=BASE)
    assert 'Send with text' in page.text
    assert 'Send with audio' in page.text


def test_real_crypto_frame_survives_offline_database_queue_and_ack(app):
    """Keep disposable private keys in Node memory while Flask queues the envelope."""
    import json
    from pathlib import Path
    import shutil
    import subprocess
    import pytest
    from extensions import db, socketio
    from models import PendingMessage

    node = shutil.which('node')
    if not node:
        pytest.skip('Node 22+ is required for the real Web Crypto relay check')
    script = r'''
import readline from 'node:readline';
import * as c from './static/js/crypto.js';
import * as s from './static/js/text_stego.js';
globalThis.window={crypto:globalThis.crypto};
const a=await c.generateIdentity(),b=await c.generateIdentity();
const params={ownIdentity:a,recipientEcdhJwk:await c.exportPublicJwk(b.ecdh.publicKey),sender:'alice',recipient:'bob'};
const cover='  See  you tomorrow.  ',secret='relay secret ✓';
const text=await s.embedText({...params,cover,secret});
const env=await c.encryptText({...params,text});
const lines=readline.createInterface({input:process.stdin});
console.log(JSON.stringify(env));
for await(const line of lines){
 const queued=JSON.parse(line);
 await c.verifyTextSignature(queued,a.ecdsa.publicKey);
 const plain=await c.decryptText({env:queued,ownEcdhPrivateKey:b.ecdh.privateKey});
 const extracted=await s.extractText({text:plain,outerEnv:queued,ownEcdhPrivateKey:b.ecdh.privateKey});
 const inner=s.unpackEnvelope(s.carriersToBytes(plain),queued);
 console.log(JSON.stringify({ok:plain===text&&extracted.cover===cover&&extracted.secret===secret&&inner.eph!==env.eph&&inner.iv!==env.iv}));
 break;
}
lines.close();
'''
    process = subprocess.Popen([node, '--input-type=module', '-e', script],
        cwd=Path(__file__).resolve().parents[1], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    alice = bob = None
    try:
        envelope = json.loads(process.stdout.readline())
        alice = socketio.test_client(app, flask_test_client=login(app))
        ack = alice.emit('send_message', envelope, callback=True)
        assert ack['ok']
        with app.app_context():
            row = db.session.get(PendingMessage, ack['id'])
            assert row.ciphertext == envelope['ct']
            assert row.envelope() == {'id': ack['id'], **envelope}
        bob = socketio.test_client(app, flask_test_client=login(app, 'bob'))
        delivery = next(event['args'] for event in bob.get_received() if event['name'] == 'message')
        output, errors = process.communicate(json.dumps(delivery) + '\n', timeout=15)
        assert process.returncode == 0 and not errors
        assert json.loads(output)['ok']
        assert bob.emit('ack_message', {'id': ack['id']}, callback=True)['ok']
        with app.app_context():
            assert PendingMessage.query.count() == 0
        audit = Path(app.config['AUDIT_LOG_PATH']).read_text()
        assert 'relay secret' not in audit and 'See  you tomorrow' not in audit
    finally:
        for client in (alice, bob):
            if client is not None and client.is_connected():
                client.disconnect()
        if process.poll() is None:
            process.kill()
            process.communicate()
