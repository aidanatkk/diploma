"""Hash chain of completed responses: local detection and server continuity checks."""
import copy
import json
import pytest
from fastapi.testclient import TestClient
from sfera import chain
from sfera.crypto import desktop_cipher, IntegrityError
from sfera.model import canonical, new_response, submission
import os
from sfera.server import create_app, issue_device
from sfera.storage import Vault, DRAFT_AAD

def complete(vault, rating=4):
    record = new_response('city')
    record['answers'] = dict(consent=True, age='25–34 years', district='City centre', rating=rating,
                             priorities=['Public transport'], voice='Maybe', comment='')
    vault.save_draft(record)
    return vault.finish(record['id'])


def delete(vault, record):
    with vault.db:
        vault.db.execute('DELETE FROM records WHERE id=?', (record['id'],))
        vault.db.execute('DELETE FROM chain WHERE record=?', (record['id'],))


@pytest.fixture
def vault(tmp_path):
    return Vault(tmp_path / 'vault.sqlite3', desktop_cipher(tmp_path, 'long-test-passphrase'))


@pytest.fixture
def server(tmp_path):
    database = tmp_path / 'server.sqlite3'
    client = TestClient(create_app(database, os.urandom(32)))
    token = issue_device(database, 'phone')

    def post(data):
        return client.post('/v1/responses', json=data,
                           headers={'Authorization': 'Bearer ' + token, 'Idempotency-Key': data['id']})
    return post


# --- device side ---------------------------------------------------------

def test_completed_responses_form_a_linked_chain(vault, tmp_path):
    records = [complete(vault) for _ in range(3)]
    assert [r['chain']['seq'] for r in records] == [1, 2, 3]
    assert records[0]['chain']['prev'] == chain.genesis(vault.device)
    assert records[1]['chain']['prev'] == chain.entry_hash(records[0]['chain'])
    head = vault.verify_chain()
    assert head['head_seq'] == 3 and head['head_hash'] == chain.entry_hash(records[2]['chain'])
    vault.close()
    reopened = Vault(tmp_path / 'vault.sqlite3', desktop_cipher(tmp_path, 'long-test-passphrase'))
    assert reopened.verify_chain() == head
    assert [r['id'] for r in reopened.queue()] == [r['id'] for r in records]
    reopened.close()


def test_drafts_are_outside_the_chain(vault):
    draft = new_response('digital')
    vault.save_draft(draft)
    first = complete(vault)
    assert first['chain']['seq'] == 1
    assert vault.verify_chain()['head_seq'] == 1


def test_deleting_one_of_twenty_is_detected(vault):
    records = [complete(vault) for _ in range(20)]
    delete(vault, records[9])
    with pytest.raises(IntegrityError, match='entry 10'):
        vault.verify_chain()


def test_deleting_only_the_chain_entry_is_detected(vault):
    record = complete(vault)
    vault.db.execute('DELETE FROM chain WHERE record=?', (record['id'],))
    vault.db.commit()
    with pytest.raises(IntegrityError):
        vault.get(record['id'])
    with pytest.raises(IntegrityError):
        vault.verify_chain()


def test_swapping_two_responses_is_detected(vault):
    a, b = complete(vault), complete(vault)
    with vault.db:
        vault.db.execute('UPDATE chain SET seq=-1 WHERE seq=1')
        vault.db.execute('UPDATE chain SET seq=1 WHERE seq=2')
        vault.db.execute('UPDATE chain SET seq=2 WHERE seq=-1')
    with pytest.raises(IntegrityError):
        vault.verify_chain()


def test_editing_a_chain_header_is_detected(vault):
    record = complete(vault)
    header = dict(record['chain'], completed='2020-01-01T00:00:00+00:00')
    with vault.db:
        vault.db.execute('UPDATE chain SET header=?, hash=? WHERE seq=1',
                         (canonical(header), chain.entry_hash(header)))
    with pytest.raises(IntegrityError):
        vault.get(record['id'])


def test_completed_response_cannot_be_restored_as_unchained(vault):
    record = complete(vault)
    # Attacker re-encrypting is impossible without the key; simulate a v1-style
    # completed blob anyway: it must not be accepted outside the chain.
    blob = vault.cipher.encrypt(canonical(dict(record, chain=None)), DRAFT_AAD + record['id'])
    with vault.db:
        vault.db.execute('UPDATE records SET blob=? WHERE id=?', (blob, record['id']))
        vault.db.execute('DELETE FROM chain WHERE record=?', (record['id'],))
    with pytest.raises(IntegrityError):
        vault.get(record['id'])


def test_known_limit_truncating_the_newest_entries_is_not_detected_locally(vault):
    """Documented limitation: the chain alone cannot see a removed tail."""
    records = [complete(vault) for _ in range(5)]
    delete(vault, records[-1])
    assert vault.verify_chain()['head_seq'] == 4


def test_v1_vault_is_migrated_into_the_chain(tmp_path):
    vault = Vault(tmp_path / 'vault.sqlite3', desktop_cipher(tmp_path, 'long-test-passphrase'))
    legacy = []
    for status in ('ready', 'sent', 'ready'):
        record = new_response('city')
        record['answers'] = dict(consent=True, age='25–34 years', district='City centre', rating=3,
                                 priorities=['Public transport'], voice='Maybe', comment='')
        record.update(status=status, completed=record['created'])
        with vault.db:  # written exactly as vault v1 wrote completed responses
            vault.db.execute('INSERT INTO records VALUES (?,?)',
                             (record['id'], vault.cipher.encrypt(canonical(record), DRAFT_AAD + record['id'])))
        legacy.append(record)
    vault.close()
    migrated = Vault(tmp_path / 'vault.sqlite3', desktop_cipher(tmp_path, 'long-test-passphrase'))
    assert migrated.verify_chain()['head_seq'] == 2
    assert {r['id'] for r in migrated.queue()} == {legacy[0]['id'], legacy[2]['id']}
    assert migrated.get(legacy[1]['id'])['status'] == 'sent'
    migrated.close()


# --- server side ---------------------------------------------------------

def test_server_accepts_in_order_and_advances_head(vault, server):
    records = [complete(vault) for _ in range(3)]
    for record in records:
        answer = server(submission(record))
        assert answer.status_code == 200, answer.text
    state = answer.json()['chain']
    assert state['head_seq'] == 3 and state['missing'] == []
    assert state['head_hash'] == vault.verify_chain()['head_hash']


def test_server_reports_a_deleted_response_as_a_gap(vault, server):
    records = [complete(vault) for _ in range(5)]
    for index in (0, 1, 3, 4):  # response 3 was removed from the device
        answer = server(submission(records[index]))
        assert answer.status_code == 200
    state = answer.json()['chain']
    assert state['head_seq'] == 2 and state['missing'] == [3] and state['received_max'] == 5
    late = server(submission(records[2]))  # late delivery closes the gap
    assert late.json()['chain']['head_seq'] == 5 and late.json()['chain']['missing'] == []


def test_server_rejects_a_fork_at_the_same_sequence_number(tmp_path, server):
    first = Vault(tmp_path / 'a.sqlite3', desktop_cipher(tmp_path / 'a', 'long-test-passphrase'))
    original = complete(first)
    assert server(submission(original)).status_code == 200
    # Roll the vault back to an empty copy and complete a different response:
    # it takes the same sequence number on the same device.
    delete(first, original)
    replacement = complete(first, rating=1)
    assert replacement['chain']['seq'] == 1 and replacement['id'] != original['id']
    assert server(submission(replacement)).status_code == 409
    first.close()


def test_server_rejects_an_entry_that_does_not_link(vault, server):
    a, b = complete(vault), complete(vault)
    assert server(submission(a)).status_code == 200
    data = submission(b)
    data['chain'] = dict(data['chain'], prev='0' * 64)
    assert server(data).status_code == 409


def test_server_rejects_answers_that_do_not_match_the_header(vault, server):
    data = submission(complete(vault))
    data['answers'] = dict(data['answers'], rating=1)
    assert server(data).status_code == 422
    data = submission(complete(vault))
    data['salt'] = '00' * 32
    assert server(data).status_code == 422


def test_server_retry_returns_the_same_chain_state(vault, server):
    data = submission(complete(vault))
    first = server(data)
    assert server(data).json() == first.json()
    assert server(json.loads(json.dumps(data))).status_code == 200


def test_server_requires_the_chain_header(vault, server):
    data = submission(complete(vault))
    for key in ('chain', 'salt'):
        broken = copy.deepcopy(data)
        del broken[key]
        assert server(broken).status_code == 422


@pytest.mark.parametrize('field, value', [('device', 123), ('record', None), ('device', 'not-a-uuid'),
                                          ('seq', 2 ** 70), ('seq', 0), ('prev', 5)])
def test_server_rejects_malformed_headers_without_crashing(vault, server, field, value):
    data = submission(complete(vault))
    data['chain'] = dict(data['chain'], **{field: value})
    assert server(data).status_code == 422
