"""Hash chain of completed responses, shared by the app and the reference server.

Each device keeps one append-only chain. A completed response gets the next
sequence number and the hash of the previous entry. The chain detects removal,
reordering or replacement of a response *inside* the chain. It cannot detect
removal of the newest entries before the server has seen them (see README).
"""
import hashlib
import hmac
import uuid

from .model import canonical

VERSION = 2
ENTRY_DOMAIN = b'sfera:v2:entry\x00'
GENESIS_DOMAIN = b'sfera:v2:genesis\x00'
PAYLOAD_DOMAIN = b'sfera:v2:payload\x00'
MAX_SEQ = 2 ** 53  # fits SQLite INTEGER and JSON numbers exactly
HEADER_FIELDS = ('v', 'device', 'seq', 'type', 'record', 'study', 'completed', 'payload', 'prev')


class ChainError(Exception):
    pass


def genesis(device):
    return hashlib.sha256(GENESIS_DOMAIN + device.encode('utf-8')).hexdigest()


def payload_core(record):
    """The exact fields the server receives and stores."""
    core = {key: record[key] for key in ('id', 'study', 'answers', 'created', 'completed')}
    if 'study_version' in record:  # questionnaire version is part of what was answered
        core['study_version'] = record['study_version']
    return core


def payload_hash(salt_hex, core):
    # The secret salt lives only inside the ciphertext and in the TLS upload,
    # so a copied database does not allow guessing short answers from the hash.
    salt = bytes.fromhex(salt_hex)
    if len(salt) != 32:
        raise ChainError('Invalid commitment salt.')
    return hashlib.sha256(PAYLOAD_DOMAIN + salt + canonical(core).encode('utf-8')).hexdigest()


def entry_hash(header):
    check_header(header)
    return hashlib.sha256(ENTRY_DOMAIN + canonical(header).encode('utf-8')).hexdigest()


def final_aad(digest):
    return 'sfera:v2:final:' + digest


def make_header(device, seq, record, salt_hex, prev):
    return dict(v=VERSION, device=device, seq=seq, type='final', record=record['id'],
                study=record['study'], completed=record['completed'],
                payload=payload_hash(salt_hex, payload_core(record)), prev=prev)


def _is_hex(value, length=64):
    return isinstance(value, str) and len(value) == length and all(c in '0123456789abcdef' for c in value)


def check_header(header):
    if not isinstance(header, dict) or tuple(sorted(header)) != tuple(sorted(HEADER_FIELDS)):
        raise ChainError('Invalid chain header fields.')
    if header['v'] != VERSION or header['type'] != 'final':
        raise ChainError('Unsupported chain entry.')
    if type(header['seq']) is not int or not 1 <= header['seq'] <= MAX_SEQ:
        raise ChainError('Invalid sequence number.')
    for key in ('device', 'record'):
        try:
            valid = isinstance(header[key], str) and str(uuid.UUID(header[key])) == header[key]
        except ValueError:
            valid = False
        if not valid:
            raise ChainError('Invalid identifier in chain header.')
    if not (_is_hex(header['payload']) and _is_hex(header['prev'])):
        raise ChainError('Invalid hash in chain header.')


def check_record_matches(header, record, salt_hex):
    """The header must describe exactly this response."""
    if (header['record'] != record['id'] or header['study'] != record['study'] or
            header['completed'] != record['completed'] or
            not hmac.compare_digest(header['payload'], payload_hash(salt_hex, payload_core(record)))):
        raise ChainError('Chain header does not match the response.')
