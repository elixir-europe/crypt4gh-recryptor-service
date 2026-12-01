"""Exercise the compute boundary over TLS with a controlled Keycloak server.

The Keycloak server is a local test double because the ordinary suite must not
depend on a running Keycloak instance. TLS and Crypt4GH operations stay real.
"""

import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import NamedTuple
from urllib.parse import parse_qs, quote_plus

from crypt4gh import header
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import httpx
from nacl.public import PrivateKey
import pytest


COMPUTE_LAUNCHER = ('from crypt4gh_recryptor_service import cert; '
                    'cert.setup_ssl_cert = lambda settings: None; '
                    'from crypt4gh_recryptor_service.main import app; app()')


class CertificateAuthority:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test CA')])
        now = datetime.now(timezone.utc)
        self.certificate = (
            x509.CertificateBuilder()
            .subject_name(self.name)
            .issuer_name(self.name)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()),
                           critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                         key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=True, crl_sign=True,
                                         encipher_only=False, decipher_only=False), critical=True)
            .sign(self.key, hashes.SHA256())
        )

    def issue_server(self):
        return self._issue('localhost', ExtendedKeyUsageOID.SERVER_AUTH)

    def issue_client(self, name, *, expired=False):
        return self._issue(name, ExtendedKeyUsageOID.CLIENT_AUTH, expired=expired)

    def _issue(self, name, usage, *, expired=False):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        valid_from = now - (timedelta(days=2) if expired else timedelta(minutes=1))
        valid_until = now - timedelta(days=1) if expired else now + timedelta(days=1)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(self.name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(valid_from)
            .not_valid_after(valid_until)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                critical=False)
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))
            ]), critical=False)
            .sign(self.key, hashes.SHA256())
        )
        return key, certificate


class ComputeListeners(NamedTuple):
    public_port: int
    pulsar_port: int
    ca: Path
    client_certificate: Path
    client_key: Path
    introspection: 'FakeKeycloak'
    state: Path

    @property
    def public_url(self):
        return f'https://127.0.0.1:{self.public_port}'

    @property
    def pulsar_url(self):
        return f'https://127.0.0.1:{self.pulsar_port}'

    def public_client(self):
        tls = ssl.create_default_context(cafile=str(self.ca))
        return httpx.Client(verify=tls, trust_env=False, timeout=10)

    def pulsar_client(self):
        tls = ssl.create_default_context(cafile=str(self.ca))
        tls.load_cert_chain(self.client_certificate, self.client_key)
        return httpx.Client(verify=tls, trust_env=False, timeout=10)


def _write_identity(directory, name, key, cert):
    cert_path = directory / f'{name}.pem'
    key_path = directory / f'{name}-key.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


class FakeKeycloak:
    """Local HTTPS introspection server with controlled test responses."""

    def __init__(self, authority, cert_dir, client_id, client_secret, server_cert, server_key):
        self.authority = authority
        self.cert_dir = cert_dir
        self.client_id = client_id
        self.client_secret = client_secret
        self.calls = 0
        self.overrides = {}
        self.response_status = 200
        self.omitted_claims = ()
        self.raw_payload = None
        self.server_instance = ThreadingHTTPServer(('127.0.0.1', 0), self._handler())
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(server_cert, server_key)
        self.server_instance.socket = context.wrap_socket(self.server_instance.socket,
                                                          server_side=True)
        self.thread = threading.Thread(target=self.server_instance.serve_forever, daemon=True)

    @property
    def port(self):
        return self.server_instance.server_port

    def start(self):
        self.thread.start()

    def close(self):
        self.server_instance.shutdown()
        self.server_instance.server_close()
        self.thread.join(timeout=5)

    def _handler(self):
        keycloak = self

        class IntrospectionHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                form = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
                keycloak.calls += 1
                encoded = f'{quote_plus(keycloak.client_id)}:{quote_plus(keycloak.client_secret)}'
                expected_basic = base64.b64encode(encoded.encode()).decode()
                if (self.path != '/introspect' or
                        self.headers.get('Authorization') != f'Basic {expected_basic}'):
                    self.send_response(401)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                claims = {'active': form.get('token') == ['synthetic-access-token'],
                          'iss': 'https://realm.test', 'aud': ['compute-service'],
                          'exp': int(time.time()) + 300}
                claims.update(keycloak.overrides)
                for claim in keycloak.omitted_claims:
                    claims.pop(claim, None)
                payload = keycloak.raw_payload
                if payload is None:
                    payload = json.dumps(claims).encode()
                self.send_response(keycloak.response_status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                pass

        return IntrospectionHandler


def _free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _public_key_pem(key):
    encoded = base64.b64encode(bytes(key.public_key)).decode('ascii')
    return f'-----BEGIN CRYPT4GH PUBLIC KEY-----\n{encoded}\n-----END CRYPT4GH PUBLIC KEY-----\n'


@contextmanager
def _running_compute(working_dir, env, public_port, ca_path):
    # Avoid changing a system trust store; HTTPS still uses real certificates.
    log_path = working_dir / 'compute.log'
    with log_path.open('w+') as log:
        process = subprocess.Popen([sys.executable, '-c', COMPUTE_LAUNCHER, 'compute'],
                                   cwd=working_dir,
                                   env=env, stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            last_error = None
            with httpx.Client(verify=ssl.create_default_context(cafile=str(ca_path)),
                              trust_env=False, timeout=1) as client:
                for _ in range(100):
                    if process.poll() is not None:
                        log.flush()
                        pytest.fail('compute service exited during startup: '
                                    f'{log_path.read_text()}')
                    try:
                        if client.get(f'https://127.0.0.1:{public_port}/info').status_code == 200:
                            break
                    except httpx.TransportError as error:
                        last_error = error
                    time.sleep(0.1)
                else:
                    log.flush()
                    pytest.fail(f'public HTTPS listener did not become ready: {last_error!r}; '
                                f'server log: {log_path.read_text()}')
            yield
        finally:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            process.wait(timeout=10)


@pytest.fixture
def compute_listeners(tmp_path, request):
    fixture_options = getattr(request, 'param', False)
    options = fixture_options if isinstance(fixture_options, dict) else {}
    client_id = options.get('client_id', 'test-compute-client')
    client_secret = options.get('client_secret', 'non-secret-test-client-secret')
    authority = CertificateAuthority()
    ca_path = tmp_path / 'ca.pem'
    ca_path.write_bytes(authority.certificate.public_bytes(serialization.Encoding.PEM))
    server_key, server_cert = authority.issue_server()
    expired_pin = isinstance(fixture_options, dict) and fixture_options.get('expired_pin', False)
    client_key, client_cert = authority.issue_client('pulsar', expired=expired_pin)
    client_cert_path, client_key_path = _write_identity(tmp_path, 'client', client_key, client_cert)

    server_cert_path, server_key_path = _write_identity(tmp_path, 'server', server_key, server_cert)
    keycloak = FakeKeycloak(authority, tmp_path, client_id, client_secret,
                            server_cert_path, server_key_path)

    public_port, pulsar_port = _free_port(), _free_port()
    while pulsar_port == public_port:
        pulsar_port = _free_port()
    state = tmp_path / 'c4gh_recryptor_compute'
    cert_dir = state / 'certs'
    cert_dir.mkdir(parents=True)
    _write_identity(cert_dir, 'server', server_key, server_cert)
    (state / 'c4gh_config.yml').write_text(
        f'host: 127.0.0.1\nport: {public_port}\nssl_certfile: server.pem\n'
        'ssl_keyfile: server-key.pem\n')
    env = os.environ.copy()
    env.update({
        'PATH': f'{Path(sys.executable).parent}{os.pathsep}{env.get("PATH", "")}',
        'PYTHONUNBUFFERED': '1',
        'C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE': 'non-secret-test-passphrase',
        'C4GH_RECRYPTOR_DEV_MODE': 'true' if fixture_options is True else 'false',
        'C4GH_RECRYPTOR_PULSAR_HOST': '127.0.0.1',
        'C4GH_RECRYPTOR_PULSAR_PORT': str(pulsar_port),
        'C4GH_RECRYPTOR_PULSAR_CLIENT_CERTIFICATE': str(client_cert_path),
        'C4GH_RECRYPTOR_KEYCLOAK_INTROSPECTION_URL':
            f'https://127.0.0.1:{keycloak.port}/introspect',
        'C4GH_RECRYPTOR_KEYCLOAK_CA': str(ca_path),
        'C4GH_RECRYPTOR_KEYCLOAK_ISSUER': 'https://realm.test',
        'C4GH_RECRYPTOR_KEYCLOAK_AUDIENCE': 'compute-service',
        'C4GH_RECRYPTOR_KEYCLOAK_CLIENT_ID': client_id,
        'C4GH_RECRYPTOR_KEYCLOAK_CLIENT_SECRET': client_secret,
    })
    keycloak.start()
    try:
        with _running_compute(tmp_path, env, public_port, ca_path):
            yield ComputeListeners(public_port, pulsar_port, ca_path, client_cert_path,
                                   client_key_path, keycloak, state)
    finally:
        keycloak.close()


def test_token_key_request_and_certified_recryption_share_state(compute_listeners):
    listeners = compute_listeners
    user_key = PrivateKey.generate()
    job_key = PrivateKey.generate()
    with listeners.public_client() as client:
        response = client.post(f'{listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key': _public_key_pem(user_key)})
    assert response.status_code == 200
    assert listeners.introspection.calls == 1, 'compute must check the access token with Keycloak'
    info = response.json()
    compute_public = base64.b64decode(''.join(
        info['crypt4gh_compute_public_key'].splitlines()[1:-1]))
    session_key = os.urandom(32)
    packet = header.make_packet_data_enc(0, session_key)
    synthetic = header.serialize(header.encrypt(packet, [(0, bytes(user_key), compute_public)]))
    with listeners.pulsar_client() as client:
        response = client.post(f'{listeners.pulsar_url}/recrypt_header_to_job_key',
                               json={'crypt4gh_header': base64.b64encode(synthetic).decode(),
                                     'crypt4gh_compute_keypair_id':
                                         info['crypt4gh_compute_keypair_id'],
                                     'crypt4gh_job_public_key': _public_key_pem(job_key)})
    assert response.status_code == 200
    result = response.json()
    assert result['crypt4gh_compute_keypair_id'] == info['crypt4gh_compute_keypair_id']
    result_header = io.BytesIO(base64.b64decode(result['crypt4gh_header']))
    keys, _ = header.deconstruct(result_header, [(0, bytes(job_key), None)])
    assert keys == [session_key]


@pytest.mark.parametrize('compute_listeners', [{
    'client_id': 'test:client id', 'client_secret': 'test:secret %'
}], indirect=True)
def test_oauth_client_credentials_with_reserved_characters(compute_listeners):
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key':
                                     _public_key_pem(PrivateKey.generate())})
    assert response.status_code == 200


def test_missing_token_cannot_create_compute_key(compute_listeners):
    user_key = PrivateKey.generate()
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               json={'crypt4gh_user_public_key': _public_key_pem(user_key)})
    assert response.status_code in (401, 403)
    assert not any(path.is_file() for path in (compute_listeners.state / 'compute_keys').rglob('*'))


def test_every_key_request_is_introspected_and_existing_key_is_reused(compute_listeners):
    user_key = _public_key_pem(PrivateKey.generate())
    with compute_listeners.public_client() as client:
        responses = [client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                                 headers={'Authorization': 'Bearer synthetic-access-token'},
                                 json={'crypt4gh_user_public_key': user_key}) for _ in range(2)]
    assert [response.status_code for response in responses] == [200, 200]
    assert compute_listeners.introspection.calls == 2
    assert responses[0].json()['crypt4gh_compute_keypair_id'] == responses[1].json()[
        'crypt4gh_compute_keypair_id']


def test_invalid_token_does_not_change_existing_key_store_or_index(compute_listeners):
    state = compute_listeners.state
    index = state / 'compute_keys' / 'index' / 'ab' / 'cnk:existing.json'
    index.parent.mkdir(parents=True)
    index.write_text('{"existing": "index"}')
    key = state / 'compute_keys' / 'existing-user' / 'existing-key.priv'
    key.parent.mkdir(parents=True)
    key.write_text('synthetic existing key')
    before = {path.relative_to(state): path.read_bytes()
              for path in (state / 'compute_keys').rglob('*') if path.is_file()}
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer altered-token'},
                               json={'crypt4gh_user_public_key':
                                     _public_key_pem(PrivateKey.generate())})
    after = {path.relative_to(state): path.read_bytes()
             for path in (state / 'compute_keys').rglob('*') if path.is_file()}
    assert response.status_code in (401, 403)
    assert after == before


def test_certified_recryption_returns_header_usable_by_user(compute_listeners):
    listeners = compute_listeners
    user_key = PrivateKey.generate()
    with listeners.public_client() as client:
        response = client.post(f'{listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key': _public_key_pem(user_key)})
    assert response.status_code == 200
    info = response.json()
    compute_public = base64.b64decode(''.join(
        info['crypt4gh_compute_public_key'].splitlines()[1:-1]))
    session_key = os.urandom(32)
    packet = header.make_packet_data_enc(0, session_key)
    synthetic = header.serialize(header.encrypt(packet, [(0, bytes(user_key), compute_public)]))
    with listeners.pulsar_client() as client:
        response = client.post(f'{listeners.pulsar_url}/recrypt_header_to_user_key',
                               json={'crypt4gh_header': base64.b64encode(synthetic).decode(),
                                     'crypt4gh_compute_keypair_id':
                                         info['crypt4gh_compute_keypair_id']})
    assert response.status_code == 200
    result = response.json()
    assert result['crypt4gh_compute_keypair_id'] == info['crypt4gh_compute_keypair_id']
    result_header = io.BytesIO(base64.b64decode(result['crypt4gh_header']))
    keys, _ = header.deconstruct(result_header, [(0, bytes(user_key), None)])
    assert keys == [session_key]


class StartupResult(NamedTuple):
    exit_code: int | None
    error_output: str


class ComputeStartup:
    """Run compute mode with one deliberately invalid security setting."""

    def __init__(self, tmp_path, listeners):
        self.tmp_path = tmp_path
        self.listeners = listeners
        self.working_dir = tmp_path / 'invalid-startup'
        cert_dir = self.working_dir / 'c4gh_recryptor_compute' / 'certs'
        cert_dir.mkdir(parents=True)
        for name in ('server.pem', 'server-key.pem'):
            shutil.copy(listeners.state / 'certs' / name, cert_dir / name)
        self.public_port = _free_port()
        (cert_dir.parent / 'c4gh_config.yml').write_text(
            f'host: 127.0.0.1\nport: {self.public_port}\nssl_certfile: server.pem\n'
            'ssl_keyfile: server-key.pem\n')

    def _environment(self, case):
        pulsar_port = {'same-port': self.public_port, 'negative-port': -1,
                       'too-large-port': 65536}.get(case)
        if pulsar_port is None:
            pulsar_port = _free_port()
            while pulsar_port == self.public_port:
                pulsar_port = _free_port()

        pin = self.listeners.client_certificate
        if case == 'missing-client-ca':
            pin = ''
        elif case == 'ca-as-client-pin':
            pin = self.listeners.ca
        elif case == 'certificate-bundle':
            pin = self.tmp_path / 'pinned-and-ca.pem'
            pin.write_bytes(self.listeners.client_certificate.read_bytes() +
                            self.listeners.ca.read_bytes())

        introspection_url = {
            'non-https': 'http://127.0.0.1/introspect',
            'url-credentials': 'https://client:synthetic-secret@127.0.0.1/introspect',
        }.get(case, 'https://127.0.0.1/introspect')
        keycloak_ca = (self.tmp_path / 'missing-ca.pem' if case == 'missing-ca'
                       else self.listeners.ca)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith('C4GH_RECRYPTOR_')}
        env.update({
            'C4GH_RECRYPTOR_PULSAR_HOST': '' if case == 'empty-pulsar-host' else '127.0.0.1',
            'C4GH_RECRYPTOR_PULSAR_PORT': str(pulsar_port),
            'C4GH_RECRYPTOR_PULSAR_CLIENT_CERTIFICATE': str(pin),
            'C4GH_RECRYPTOR_KEYCLOAK_INTROSPECTION_URL': introspection_url,
            'C4GH_RECRYPTOR_KEYCLOAK_CA': str(keycloak_ca),
            'C4GH_RECRYPTOR_KEYCLOAK_ISSUER': 'https://realm.test',
            'C4GH_RECRYPTOR_KEYCLOAK_AUDIENCE': 'compute-service',
            'C4GH_RECRYPTOR_KEYCLOAK_CLIENT_ID': 'test-client',
            'C4GH_RECRYPTOR_KEYCLOAK_CLIENT_SECRET':
                '' if case == 'missing-client-secret' else 'synthetic-secret',
        })
        return env

    def run(self, case):
        process = subprocess.Popen([sys.executable, '-c', COMPUTE_LAUNCHER, 'compute'],
                                   cwd=self.working_dir, env=self._environment(case),
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                   start_new_session=True)
        try:
            try:
                exit_code = process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                return StartupResult(None, '')
            assert process.stderr is not None
            return StartupResult(exit_code, process.stderr.read().decode())
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=10)
            if process.stderr is not None:
                process.stderr.close()


@pytest.fixture
def compute_startup(tmp_path, compute_listeners):
    return ComputeStartup(tmp_path, compute_listeners)


@pytest.mark.parametrize('case', ['non-https', 'missing-ca', 'same-port', 'negative-port',
                                  'too-large-port', 'url-credentials', 'empty-pulsar-host',
                                  'missing-client-secret', 'missing-client-ca', 'ca-as-client-pin',
                                  'certificate-bundle'])
def test_compute_startup_rejects_invalid_security_configuration(compute_startup, case):
    result = compute_startup.run(case)
    assert result.exit_code is not None and result.exit_code != 0
    expected_error = ('FileNotFoundError' if case == 'missing-ca' else
                      'Required compute authentication configuration is missing')
    assert expected_error in result.error_output
    assert 'synthetic-secret' not in result.error_output


def test_listener_boundaries_require_client_tls_and_isolate_routes(compute_listeners):
    public_port, pulsar_port = compute_listeners.public_port, compute_listeners.pulsar_port
    ca, cert, key = (compute_listeners.ca, compute_listeners.client_certificate,
                     compute_listeners.client_key)
    public_tls = ssl.create_default_context(cafile=str(ca))
    with httpx.Client(verify=public_tls, trust_env=False, timeout=5) as client:
        response = client.post(f'https://127.0.0.1:{public_port}/recrypt_header_to_job_key')
        assert response.status_code == 404
        with pytest.raises(httpx.TransportError):
            client.post(f'https://127.0.0.1:{pulsar_port}/recrypt_header_to_job_key')

    client_tls = ssl.create_default_context(cafile=str(ca))
    client_tls.load_cert_chain(cert, key)
    with httpx.Client(verify=client_tls, trust_env=False, timeout=5) as client:
        response = client.post(f'https://127.0.0.1:{pulsar_port}/get_compute_key_info')
        assert response.status_code == 404
        assert client.get(f'https://127.0.0.1:{pulsar_port}/info').status_code == 404


@pytest.mark.parametrize('credential', ['untrusted', 'expired', 'server'])
def test_unapproved_certificates_cannot_reach_internal_listener(compute_listeners, credential):
    pulsar_port, ca, fixture = (compute_listeners.pulsar_port, compute_listeners.ca,
                                compute_listeners.introspection)
    if credential == 'untrusted':
        client_key, client_cert = CertificateAuthority().issue_client('unauthorized')
        cert_path, key_path = _write_identity(fixture.cert_dir, credential, client_key, client_cert)
    elif credential == 'expired':
        client_key, client_cert = fixture.authority.issue_client('expired', expired=True)
        cert_path, key_path = _write_identity(fixture.cert_dir, credential, client_key, client_cert)
    else:
        cert_path = fixture.cert_dir / 'server.pem'
        key_path = fixture.cert_dir / 'server-key.pem'
    context = ssl.create_default_context(cafile=str(ca))
    context.load_cert_chain(cert_path, key_path)
    with httpx.Client(verify=context, trust_env=False, timeout=5) as client:
        with pytest.raises(httpx.TransportError):
            client.post(f'https://127.0.0.1:{pulsar_port}/recrypt_header_to_job_key')


def test_unapproved_client_from_same_ca_cannot_reach_internal_listener(compute_listeners):
    pulsar_port, ca, fixture = (compute_listeners.pulsar_port, compute_listeners.ca,
                                compute_listeners.introspection)
    other_key, other_cert = fixture.authority.issue_client('other-client')
    cert_path, key_path = _write_identity(fixture.cert_dir, 'other-client', other_key, other_cert)
    context = ssl.create_default_context(cafile=str(ca))
    context.load_cert_chain(cert_path, key_path)
    with httpx.Client(verify=context, trust_env=False, timeout=5) as client:
        try:
            response = client.post(f'https://127.0.0.1:{pulsar_port}/recrypt_header_to_job_key')
        except httpx.TransportError:
            return
    pytest.fail(f'unapproved client reached internal HTTP endpoint: {response.status_code}')


@pytest.mark.parametrize('compute_listeners', [{'expired_pin': True}], indirect=True)
def test_expired_pinned_certificate_cannot_reach_internal_listener(compute_listeners):
    pulsar_port, ca = compute_listeners.pulsar_port, compute_listeners.ca
    cert, key = compute_listeners.client_certificate, compute_listeners.client_key
    context = ssl.create_default_context(cafile=str(ca))
    context.load_cert_chain(cert, key)
    with httpx.Client(verify=context, trust_env=False, timeout=5) as client:
        with pytest.raises(httpx.TransportError):
            client.post(f'https://127.0.0.1:{pulsar_port}/recrypt_header_to_job_key')


@pytest.mark.parametrize('case', ['altered', 'keycloak-error'])
def test_bad_token_or_keycloak_failure_cannot_create_compute_key(compute_listeners, case):
    token = 'altered-token' if case == 'altered' else 'synthetic-access-token'
    if case == 'keycloak-error':
        compute_listeners.introspection.response_status = 503
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': f'Bearer {token}'},
                               json={'crypt4gh_user_public_key':
                                     _public_key_pem(PrivateKey.generate())})
    assert response.status_code in (401, 403, 503)
    assert not any(path.is_file() for path in (compute_listeners.state / 'compute_keys').rglob('*'))


def test_unreachable_keycloak_does_not_create_compute_key(compute_listeners):
    introspection = compute_listeners.introspection
    introspection.server_instance.shutdown()
    introspection.server_instance.server_close()
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key':
                                     _public_key_pem(PrivateKey.generate())})
    assert response.status_code == 503
    assert not any(path.is_file() for path in (compute_listeners.state / 'compute_keys').rglob('*'))


def test_recryption_failure_does_not_disclose_header_or_private_key(compute_listeners):
    state = compute_listeners.state
    user_key = PrivateKey.generate()
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key': _public_key_pem(user_key)})
    assert response.status_code == 200
    key_id = response.json()['crypt4gh_compute_keypair_id']
    private_key = next((state / 'compute_keys').rglob(f'{key_id}.priv')).read_text()
    marker_header = base64.b64encode(b'synthetic-sensitive-header-marker').decode()
    with compute_listeners.pulsar_client() as client:
        response = client.post(f'{compute_listeners.pulsar_url}/recrypt_header_to_user_key',
                               json={'crypt4gh_header': marker_header,
                                     'crypt4gh_compute_keypair_id': key_id})
    assert response.status_code == 422
    output = response.text + (state.parent / 'compute.log').read_text()
    assert marker_header not in output
    assert private_key not in output
    assert 'synthetic-access-token' not in output
    assert 'non-secret-test-client-secret' not in output


def test_overflowing_expiry_is_rejected_without_protected_work(compute_listeners):
    compute_listeners.introspection.overrides = {'exp': 10**400}
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key':
                                     _public_key_pem(PrivateKey.generate())})
    assert response.status_code in (401, 403, 503)
    assert not any(path.is_file() for path in (compute_listeners.state / 'compute_keys').rglob('*'))


def test_mixed_type_audience_is_rejected_without_protected_work(compute_listeners):
    compute_listeners.introspection.overrides = {'aud': ['compute-service', 42]}
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key':
                                     _public_key_pem(PrivateKey.generate())})
    assert response.status_code in (401, 403, 503)
    assert not any(path.is_file() for path in (compute_listeners.state / 'compute_keys').rglob('*'))


@pytest.mark.parametrize('case', ['invalid-json', 'json-list', 'json-null', 'missing-active',
                                  'missing-exp', 'missing-iss', 'missing-aud'])
def test_malformed_introspection_response_is_rejected(compute_listeners, case):
    introspection = compute_listeners.introspection
    raw_responses = {'invalid-json': b'{invalid', 'json-list': b'[]', 'json-null': b'null'}
    if case in raw_responses:
        introspection.raw_payload = raw_responses[case]
    else:
        introspection.omitted_claims = (case.removeprefix('missing-'),)
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key':
                                     _public_key_pem(PrivateKey.generate())})
    assert response.status_code in (401, 403, 503)
    assert 'synthetic-access-token' not in response.text
    assert 'non-secret-test-client-secret' not in response.text
    assert not any(path.is_file() for path in (compute_listeners.state / 'compute_keys').rglob('*'))


def test_introspection_errors_do_not_log_or_return_credentials(compute_listeners):
    introspection = compute_listeners.introspection
    introspection.raw_payload = b'{"details":"synthetic-access-token non-secret-test-client-secret"'
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key':
                                     _public_key_pem(PrivateKey.generate())})
    assert response.status_code in (401, 403, 503)
    output = response.text + (compute_listeners.state.parent / 'compute.log').read_text()
    assert 'synthetic-access-token' not in output
    assert 'non-secret-test-client-secret' not in output
    assert not any(path.is_file() for path in (compute_listeners.state / 'compute_keys').rglob('*'))


@pytest.mark.parametrize('compute_listeners', [True], indirect=True)
def test_development_output_does_not_disclose_compute_passphrase(compute_listeners):
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key':
                                     _public_key_pem(PrivateKey.generate())})
    assert response.status_code == 200
    log = (compute_listeners.state.parent / 'compute.log').read_text()
    assert 'non-secret-test-passphrase' not in log


@pytest.mark.parametrize('overrides', [
    {'active': False},
    {'exp': 1},
    {'exp': float('nan')},
    {'iss': 'https://wrong-realm.test'},
    {'aud': ['wrong-audience']},
    {'aud': None},
    {'iss': None},
    {'exp': None},
])
def test_invalid_introspection_claims_cannot_create_compute_key(compute_listeners, overrides):
    compute_listeners.introspection.overrides = overrides
    user_key = PrivateKey.generate()
    with compute_listeners.public_client() as client:
        response = client.post(f'{compute_listeners.public_url}/get_compute_key_info',
                               headers={'Authorization': 'Bearer synthetic-access-token'},
                               json={'crypt4gh_user_public_key': _public_key_pem(user_key)})
    assert response.status_code in (401, 403)
    assert not any(path.is_file() for path in (compute_listeners.state / 'compute_keys').rglob('*'))
