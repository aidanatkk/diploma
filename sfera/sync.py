import hashlib
import json
import os
import ssl
import certifi
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from .model import canonical, submission


def validate_url(base):
    parts = urlsplit(base)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError('Enter an HTTPS server URL without credentials, query or fragment.')
    return base.rstrip('/')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward a bearer token to a redirected host.
        raise ValueError('Server redirects are not allowed.')


def tls_context(base):
    ca = certifi.where()
    if base == 'https://127.0.0.1:18443' and os.environ.get('SFERA_DEMO_CA'):
        ca = os.environ['SFERA_DEMO_CA']
    return ssl.create_default_context(cafile=ca)


def send_response(base, token, record):
    base = validate_url(base)
    if not token or '\r' in token or '\n' in token:
        raise ValueError('A valid API token is required.')
    payload = canonical(submission(record)).encode('utf-8')
    expected = hashlib.sha256(payload).hexdigest()
    req = Request(base + '/v1/responses', data=payload, method='POST', headers={
        'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
        'Idempotency-Key': record['id'],
    })
    # Bundled CA roots also work in packaged Android Python. No insecure option.
    opener = build_opener(HTTPSHandler(context=tls_context(base)), NoRedirect())
    with opener.open(req, timeout=20) as response:
        raw = response.read(16385)
        if len(raw) > 16384:
            raise ValueError('Oversized server acknowledgement.')
        ack = json.loads(raw)
        if (response.status not in (200, 201) or ack.get('id') != record['id'] or
                ack.get('accepted') is not True or ack.get('digest') != expected):
            raise ValueError('The server did not confirm this exact response.')
        state = ack.get('chain')
        if 'chain' in record and (ack.get('seq') != record['chain']['seq'] or not isinstance(state, dict) or
                                  state.get('device') != record['chain']['device']):
            raise ValueError('The server did not confirm this chain entry.')
    return record['id']


def account_request(base, token, action, fields):
    from urllib.error import HTTPError
    url = validate_url(base) + '/v1/account/' + action
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    request = Request(url, data=canonical(fields).encode(), method='POST', headers=headers)
    client = build_opener(HTTPSHandler(context=tls_context(base)), NoRedirect())
    try:
        with client.open(request, timeout=20) as response:
            profile = json.loads(response.read(4096))
    except HTTPError as error:
        messages = {401: 'Check your username and password.', 403: 'Device access denied.',
                    409: 'Username or device already registered.', 422: 'Check the profile fields.',
                    429: 'Too many attempts. Retry in 15 minutes.'}
        raise ValueError(messages.get(error.code, 'Account server unavailable.')) from None
    from uuid import UUID
    UUID(profile['id'])
    result = {key: profile[key] for key in ('id', 'username', 'nickname')}
    if not token:
        result['device_token'] = profile['device_token']
    return result
