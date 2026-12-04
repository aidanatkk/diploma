"""Run the desktop demo and its private loopback HTTPS service on macOS/Linux."""
import base64
import datetime
import fcntl
import ipaddress
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import uvicorn

from sfera.server import create_app


def certificate(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Sfera local demo')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), False)
            .sign(key, hashes.SHA256()))
    public = directory / 'localhost.pem'
    private = directory / 'localhost.key'
    public.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return public, private


def main():
    os.umask(0o077)
    directory = Path.home() / '.sfera-local-demo'
    directory.mkdir(mode=0o700, exist_ok=True)
    with (directory / 'run.lock').open('a') as lock, socket.socket() as sock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', 18443))
        key_path = directory / 'server.key'
        if not key_path.exists():
            if (directory / 'server.sqlite3').exists():
                raise RuntimeError('Restore the demo server key before opening its database.')
            with key_path.open('xb') as stream:
                stream.write(secrets.token_bytes(32))
        os.environ.update(SFERA_SERVER_KEY=base64.b64encode(key_path.read_bytes()).decode(),
                          SFERA_SERVER_DB=str(directory / 'server.sqlite3'), SFERA_SELF_ENROLL='1')
        public, private = certificate(directory)
        server = uvicorn.Server(uvicorn.Config(create_app(), ssl_certfile=str(public), ssl_keyfile=str(private),
                                                log_level='warning', access_log=False))
        thread = threading.Thread(target=server.run, kwargs={'sockets': [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                if not thread.is_alive():
                    raise RuntimeError('Demo server failed to start.')
                time.sleep(.05)
            if not server.started:
                raise RuntimeError('Demo server startup timed out.')
            env = os.environ.copy()
            for var in ('SFERA_SERVER_KEY', 'SFERA_SERVER_DB', 'SFERA_SELF_ENROLL'):
                env.pop(var, None)
            env.update(SFERA_DATA_DIR=str(directory / 'client'), SFERA_SERVER_URL='https://127.0.0.1:18443',
                       SFERA_DEMO_CA=str(public))
            return subprocess.call([sys.executable, str(Path(__file__).resolve().parents[1] / 'main.py')], env=env)
        finally:
            server.should_exit = True
            thread.join(timeout=5)


if __name__ == '__main__':
    sys.exit(main())
