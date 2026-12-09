import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_templates = json.loads((ROOT / 'appdata/studies.json').read_text(encoding='utf-8'))
VERSIONS = {(s['id'], s['version']): s for s in _templates}
if len(VERSIONS) != len(_templates):
    raise ValueError('Duplicate study version')
BY_ID = {s['id']: s for s in sorted(_templates, key=lambda s: s['version'])}
STUDIES = list(BY_ID.values())


def study_for(record):
    # Records written before versioning used the original version 1.
    return VERSIONS[(record['study'], record.get('study_version', 1))]


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def new_response(study):
    if study not in BY_ID:
        raise ValueError('Unknown study')
    return dict(id=str(uuid.uuid4()), study=study, study_version=BY_ID[study]['version'], status='draft', step=0,
                answers={}, created=now(), updated=now(), completed=None, synced=None)


def validate_answer(question, value):
    kind = question['type']
    if kind == 'text':
        if not isinstance(value, str) or len(value) > 800:
            raise ValueError('Comments must contain no more than 800 characters.')
    elif kind == 'radio':
        if value not in question['options']:
            raise ValueError('Choose one answer to continue.')
    elif kind == 'multi':
        if not isinstance(value, list) or not value:
            raise ValueError('Choose at least one answer.')
        if any(v not in question['options'] for v in value) or len(set(value)) != len(value):
            raise ValueError('Invalid selection.')
        if 'None of these' in value and len(value) > 1:
            raise ValueError('Choose either services or None of these.')
    elif kind == 'scale':
        if type(value) is not int or not 1 <= value <= 5:
            raise ValueError('Choose a rating from 1 to 5.')


def validate_complete(record):
    uuid.UUID(record['id'])
    study = study_for(record)
    answers = record['answers']
    if answers.get('consent') is not True:
        raise ValueError('Participant consent is required.')
    allowed = {'consent'} | {q['id'] for q in study['questions']}
    if set(answers) - allowed:
        raise ValueError('Unknown answer fields.')
    for question in study['questions']:
        validate_answer(question, answers.get(question['id'], '' if question['type'] == 'text' else None))


def submission(record):
    validate_complete(record)
    if record['status'] not in ('ready', 'sent') or not record['completed']:
        raise ValueError('Only completed responses can be synced.')
    payload = {key: record[key] for key in ('id', 'study', 'answers', 'created', 'completed')}
    # Preserve the exact wire digest when retrying a pre-versioning submission.
    if 'study_version' in record:
        payload['study_version'] = record['study_version']
    if 'chain' in record:  # v2: the chain header and the salt of its payload hash
        payload.update(salt=record['salt'], chain=record['chain'])
    return payload
