import base64
import copy
import json
import sqlite3
import hashlib
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest
from fastapi.testclient import TestClient
from sfera.crypto import desktop_cipher, IntegrityError
from sfera.storage import Vault
from sfera.model import new_response, canonical, submission
from sfera.server import create_app, initialize, issue_device, revoke_device
from sfera.sync import validate_url
from sfera import chain


def complete_record(vault):
    record = new_response('city')
    record['answers'] = dict(consent=True, age='25–34 years', district='City centre',
                             rating=4, priorities=['Public transport'], voice='Maybe',
                             comment='PRIVATE_SENTINEL_f7d43d')
    vault.save_draft(record)
    return vault.finish(record['id'])


@pytest.fixture
def vault(tmp_path):
    return Vault(tmp_path / 'vault.sqlite3', desktop_cipher(tmp_path, 'long-test-passphrase'))


def test_offline_restart_and_no_plaintext(vault, tmp_path):
    record = complete_record(vault)
    vault.save_settings({'token': 'TOKEN_SENTINEL_f7d43d'})
    vault.close()
    raw = (tmp_path / 'vault.sqlite3').read_bytes()
    assert b'PRIVATE_SENTINEL' not in raw and b'TOKEN_SENTINEL' not in raw
    reopened = Vault(tmp_path / 'vault.sqlite3', desktop_cipher(tmp_path, 'long-test-passphrase'))
    assert reopened.get(record['id'])['answers'] == record['answers']
    assert reopened.get(record['id'])['status'] == 'ready'
    reopened.close()


def test_wrong_password_preserves_existing_data(vault, tmp_path):
    record = complete_record(vault)
    vault.close()
    with pytest.raises(IntegrityError):
        Vault(tmp_path / 'vault.sqlite3', desktop_cipher(tmp_path, 'wrong-test-password'))
    reopened = Vault(tmp_path / 'vault.sqlite3', desktop_cipher(tmp_path, 'long-test-passphrase'))
    assert reopened.get(record['id'])['status'] == 'ready'
    reopened.close()


def test_tampered_record_fails_closed(vault):
    record = complete_record(vault)
    blob = vault.db.execute('SELECT blob FROM records WHERE id=?', (record['id'],)).fetchone()[0]
    raw = bytearray(base64.b64decode(blob))
    raw[18] ^= 1
    vault.db.execute('UPDATE records SET blob=? WHERE id=?', (base64.b64encode(raw).decode(), record['id']))
    vault.db.commit()
    with pytest.raises(IntegrityError):
        vault.get(record['id'])


def test_record_cannot_be_moved_to_another_id(vault):
    record = complete_record(vault)
    other = new_response('city')
    vault.db.execute('UPDATE records SET id=? WHERE id=?', (other['id'], record['id']))
    vault.db.commit()
    with pytest.raises(IntegrityError):
        vault.get(other['id'])


def test_completed_response_is_immutable(vault):
    record = complete_record(vault)
    record['status'] = 'draft'
    with pytest.raises(ValueError):
        vault.save_draft(record)


def test_consent_is_required(vault):
    record = new_response('city')
    vault.save_draft(record)
    with pytest.raises(ValueError):
        vault.finish(record['id'])
    assert vault.get(record['id'])['status'] == 'draft'


def test_server_retry_is_idempotent_and_conflict_rejected(vault, tmp_path):
    record = complete_record(vault)
    database = tmp_path / 'server.sqlite3'
    key = os.urandom(32)
    client = TestClient(create_app(database, key))
    token = issue_device(database, 'iphone')
    headers = {'Authorization': 'Bearer ' + token, 'Idempotency-Key': record['id']}
    data = submission(record)
    first = client.post('/v1/responses', json=data, headers=headers)
    assert first.status_code == 200 and first.json()['accepted'] is True
    assert client.post('/v1/responses', json=data, headers=headers).json() == first.json()
    other = copy.deepcopy(data)
    other['answers']['rating'] = 2
    # A changed answer no longer matches the chain header: rejected as invalid.
    assert client.post('/v1/responses', json=other, headers=headers).status_code == 422
    # Whoever holds the shared token can rebuild a consistent header (no device
    # signature yet); the ID is then caught as a duplicate with other content.
    other['chain'] = dict(other['chain'], payload=chain.payload_hash(other['salt'], chain.payload_core(other)))
    assert client.post('/v1/responses', json=other, headers=headers).status_code == 409
    assert client.post('/v1/responses', json=data).status_code == 401
    with sqlite3.connect(tmp_path / 'server.sqlite3') as db:
        blobs = db.execute('SELECT ciphertext FROM responses').fetchall()
        assert len(blobs) == 1
        blob = blobs[0][0]
        assert json.loads(AESGCM(key).decrypt(blob[:12], blob[12:], record['id'].encode())) == data
    assert b'PRIVATE_SENTINEL' not in database.read_bytes()
    assert token.encode() not in database.read_bytes()
    other_token = issue_device(database, 'second')
    revoke_device(database, 'iphone')
    assert client.post('/v1/responses', json=data, headers=headers).status_code == 401
    headers['Authorization'] = 'Bearer ' + other_token
    assert client.post('/v1/responses', json=data, headers=headers).status_code == 200
    with pytest.raises(ValueError, match='key'):
        create_app(database, os.urandom(32))


@pytest.mark.parametrize('url', ['http://localhost', 'https://user:pass@example.com', 'https://example.com?token=x'])
def test_plain_http_and_credentials_in_url_are_rejected(url):
    with pytest.raises(ValueError):
        validate_url(url)

def test_legacy_retry_after_migration(vault, tmp_path):
    record = complete_record(vault)
    del record['study_version']
    data = submission(record)
    # A response chained before versioning: its header covers the answers without a version.
    data['chain'] = dict(data['chain'], payload=chain.payload_hash(data['salt'], chain.payload_core(data)))
    encoded = canonical(data)
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    database = tmp_path / 'server.sqlite3'
    with sqlite3.connect(database) as db:
        db.execute('CREATE TABLE responses (id TEXT PRIMARY KEY, digest TEXT, payload TEXT)')
        db.execute('INSERT INTO responses VALUES (?,?,?)', (record['id'], digest, encoded))
    key = os.urandom(32)
    with pytest.raises(ValueError, match='migrate'):
        create_app(database, key)
    initialize(database, key, migrate=True)
    initialize(database, key, migrate=True)
    assert b'PRIVATE_SENTINEL' not in database.read_bytes()
    client = TestClient(create_app(database, key))
    headers = {'Authorization': 'Bearer ' + issue_device(database, 'test'), 'Idempotency-Key': record['id']}
    assert client.post('/v1/responses', headers=headers, json=data).json()['digest'] == digest
    data['study_version'] = 99
    assert client.post('/v1/responses', headers=headers, json=data).status_code == 422


def test_drafts_keep_original_template_when_new_version_arrives(monkeypatch):
    from sfera.model import BY_ID, VERSIONS, study_for
    old = new_response('city')
    updated = dict(study_for(old), version=2, title='Updated questions')
    monkeypatch.setitem(BY_ID, 'city', updated)
    monkeypatch.setitem(VERSIONS, ('city', 2), updated)
    assert study_for(new_response('city')) == updated
    assert study_for(old)['version'] == 1
    del old['study_version']
    assert study_for(old)['version'] == 1


def test_account_on_two_devices_offline_cache_and_pin(vault, tmp_path):
    import hashlib
    key = os.urandom(32)
    database = tmp_path / 'accounts.sqlite3'
    client = TestClient(create_app(database, key))
    tokens = [issue_device(database, name) for name in ('first', 'second', 'third')]
    def request(device, action, **fields):
        return client.post('/v1/account/' + action, json=fields,
                           headers={'Authorization': 'Bearer ' + tokens[device]})
    credentials = dict(username='pilot_user', password='Ёжик7!ab')
    for invalid in ('Tiny7!x', 'abcdefgh', 'abcdefgh2', '1234567!', 'abcdefgh!', 'abcde 12'):
        assert request(0, 'register', username='pilot_user', nickname='Test', password=invalid).status_code == 422
    profile = request(0, 'register', nickname='Айдана', **credentials).json()
    assert request(1, 'profile').status_code == 403
    assert request(1, 'login', **credentials).json() == profile
    assert request(1, 'edit', nickname='Айым', username='new_handle',
                   password=credentials['password']).json()['id'] == profile['id']
    updated = request(0, 'profile').json()
    assert updated['nickname'] == 'Айым' and updated['username'] == 'new_handle'
    assert request(2, 'login', **credentials).status_code == 401
    settings = dict(url='https://pilot.example', token=tokens[0])
    record = complete_record(vault)
    vault.bind_account(updated, settings)
    with pytest.raises(ValueError):
        vault.bind_account(dict(updated, id='another-user'), settings)
    vault.set_pin('704913')
    assert not vault.verify_pin('000000')
    assert vault.verify_pin('704913')
    for _ in range(10):
        assert not vault.verify_pin('000000')
    vault.close()
    raw = (tmp_path / 'vault.sqlite3').read_bytes() + database.read_bytes()
    for secret in (credentials['password'], '704913', 'new_handle', 'Айым', tokens[0]):
        assert secret.encode() not in raw
    reopened = Vault(tmp_path / 'vault.sqlite3', desktop_cipher(tmp_path, 'long-test-passphrase'))
    assert reopened.account()['profile'] == updated
    assert reopened.get(record['id'])['status'] == 'ready'
    assert not reopened.verify_pin('704913')
    reopened.close()
    for _ in range(8):
        assert request(2, 'login', username='new_handle', password='wrong').status_code in (401,429)
    assert request(2, 'login', username='new_handle', password=credentials['password']).status_code == 429
    revoke_device(database, 'second')
    assert request(1, 'profile').status_code == 401


def test_automatic_enrollment_and_pin_import(monkeypatch, tmp_path, vault):
    from sfera.storage import enroll_vault
    from sfera.crypto import DesktopCipher
    db = tmp_path / 'accounts.sqlite3'
    client = TestClient(create_app(db, os.urandom(32)))
    fields = dict(username='tester', nickname='Field tester', password='Correct4#')
    monkeypatch.delenv('SFERA_SELF_ENROLL', raising=False)
    assert client.post('/v1/account/register', json=fields).status_code == 403
    monkeypatch.setenv('SFERA_SELF_ENROLL', '1')
    profile = client.post('/v1/account/register', json=fields).json()
    token = profile.pop('device_token')
    second = client.post('/v1/account/login', json=fields).json()
    assert second['id'] == profile['id'] and second['device_token'] != token
    assert client.post('/v1/account/login', json=dict(fields, password='incorrect')).status_code == 401
    original = complete_record(vault)
    settings = dict(url='https://sfera.example', token=token)
    path = tmp_path / 'pin.sqlite3'
    cipher = DesktopCipher('temporary test key', os.urandom(16))
    with pytest.raises(ValueError):
        enroll_vault(path, cipher, profile, settings, '123456', vault)
    assert not path.exists()
    migrated = enroll_vault(path, cipher, profile, settings, '907143', vault)
    assert migrated.get(original['id']) == vault.get(original['id'])
    migrated.close()
    reopened = Vault(path, cipher)
    assert reopened.verify_pin('907143')
    assert reopened.account()['profile'] == profile
    reopened.close()
