import base64
import copy
import json
import sqlite3
import pytest
from fastapi.testclient import TestClient
from sfera.crypto import desktop_cipher, IntegrityError
from sfera.storage import Vault
from sfera.model import new_response, canonical, submission
from sfera.server import create_app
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
    token = 'a' * 40
    client = TestClient(create_app(token, tmp_path / 'server.sqlite3'))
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
        assert db.execute('SELECT COUNT(*) FROM responses').fetchone()[0] == 1


@pytest.mark.parametrize('url', ['http://localhost', 'https://user:pass@example.com', 'https://example.com?token=x'])
def test_plain_http_and_credentials_in_url_are_rejected(url):
    with pytest.raises(ValueError):
        validate_url(url)
