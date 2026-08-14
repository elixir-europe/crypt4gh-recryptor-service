"""Exercise the compute listeners over real TLS with a controlled Keycloak server.

The Keycloak server is a local test double because the ordinary suite must not
depend on a running Keycloak instance. TLS and Crypt4GH operations stay real.
Behaviour tests run compute_server in a background thread; the startup tests
launch the real `compute` command. Token, claim and configuration rules are
unit-tested in test_compute_auth and test_compute_server.
"""

import asyncio
import base64
from contextlib import contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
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
from typing import Annotated, Iterator, NamedTuple
from urllib.parse import parse_qs, quote_plus

from crypt4gh import header
from crypt4gh_recryptor_service import compute_server
from crypt4gh_recryptor_service.config import (ComputeSettings,
                                               get_compute_settings,
                                               ServerMode,
                                               setup_files)
import httpx
from nacl.public import PrivateKey
import pytest
import uvicorn

from tls_certificates import (CertificateAuthority,
                              TlsMaterial,
                              trusted_certificate_pem,
                              write_identity)

COMPUTE_LAUNCHER = ('from crypt4gh_recryptor_service import cert; '
                    'cert.setup_ssl_cert = lambda settings: None; '
                    'from crypt4gh_recryptor_service.main import app; app()')
ACCESS_TOKEN = 'synthetic-access-token'
AUTHORIZATION = {'Authorization': f'Bearer {ACCESS_TOKEN}'}
CLIENT_ID = 'test-compute-client'
CLIENT_SECRET = 'non-secret-test-client-secret'
PASSPHRASE = 'non-secret-test-passphrase'


class FakeKeycloak:
    """Local HTTPS introspection server that accepts only ACCESS_TOKEN."""
    def __init__(self, tls: TlsMaterial) -> None:
        self.calls = 0
        self.raw_payload: bytes | None = None
        self.claim_overrides: dict[str, object] = {}
        self.server_instance = ThreadingHTTPServer(('127.0.0.1', 0), self._handler())
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls.server_certificate, tls.server_key)
        self.server_instance.socket = context.wrap_socket(
            self.server_instance.socket, server_side=True)
        self.thread = threading.Thread(target=self.server_instance.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f'https://127.0.0.1:{self.server_instance.server_port}/introspect'

    def start(self) -> None:
        self.thread.start()

    def close(self) -> None:
        self.server_instance.shutdown()
        self.server_instance.server_close()
        self.thread.join(timeout=5)

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        keycloak = self

        class IntrospectionHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                form = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
                keycloak.calls += 1
                encoded = f'{quote_plus(CLIENT_ID)}:{quote_plus(CLIENT_SECRET)}'
                expected_basic = base64.b64encode(encoded.encode()).decode()
                if (self.path != '/introspect' or
                        self.headers.get('Authorization') != f'Basic {expected_basic}'):
                    self.send_response(401)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                payload = keycloak.raw_payload or json.dumps({
                    'active': form.get('token') == [ACCESS_TOKEN],
                    'iss': 'https://realm.test',
                    'aud': ['compute-service'],
                    'exp': int(time.time()) + 300,
                } | keycloak.claim_overrides).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:
                pass

        return IntrospectionHandler


class Ports(NamedTuple):
    public: int
    pulsar: int


class ComputeListeners(NamedTuple):
    ports: Ports
    tls: TlsMaterial
    keycloak: FakeKeycloak
    state: Path
    capfd: pytest.CaptureFixture[str]

    @property
    def public_url(self) -> str:
        return f'https://127.0.0.1:{self.ports.public}'

    @property
    def pulsar_url(self) -> str:
        return f'https://127.0.0.1:{self.ports.pulsar}'

    def public_client(self) -> httpx.Client:
        tls = ssl.create_default_context(cafile=str(self.tls.ca))
        return httpx.Client(verify=tls, trust_env=False, timeout=10)

    def pulsar_client(self,
                      certificate: Path | None = None,
                      key: Path | None = None) -> httpx.Client:
        tls = ssl.create_default_context(cafile=str(self.tls.ca))
        tls.load_cert_chain(certificate or self.tls.client_certificate, key or self.tls.client_key)
        return httpx.Client(verify=tls, trust_env=False, timeout=10)

    def request_compute_key(self,
                            user_key: PrivateKey | None = None,
                            headers: dict[str, str] = AUTHORIZATION) -> httpx.Response:
        user_key = user_key or PrivateKey.generate()
        with self.public_client() as client:
            return client.post(
                f'{self.public_url}/get_compute_key_info',
                headers=headers,
                json={'crypt4gh_user_public_key': _public_key_pem(user_key)})

    def output(self) -> str:
        captured = self.capfd.readouterr()
        output = captured.out + captured.err
        assert '--- Logging error ---' not in output
        return output

    def compute_key_files(self) -> dict[Path, bytes]:
        return {
            path.relative_to(self.state): path.read_bytes()
            for path in (self.state / 'compute_keys').rglob('*')
            if path.is_file()
        }

    def seed_existing_key_store(self) -> dict[Path, bytes]:
        """Write a synthetic compute key and index entry; return the resulting key files."""
        index = self.state / 'compute_keys' / 'index' / 'ab' / 'cnk:existing.json'
        index.parent.mkdir(parents=True)
        index.write_text('{"existing": "index"}')
        key = self.state / 'compute_keys' / 'existing-user' / 'existing-key.priv'
        key.parent.mkdir(parents=True)
        key.write_text('synthetic existing key')
        return self.compute_key_files()


class StartupResult(NamedTuple):
    exit_code: int | None
    error_output: str


def _free_port(*excluded: int) -> int:
    while True:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        if port not in excluded:
            return port


def _public_key_pem(key: PrivateKey) -> str:
    encoded = base64.b64encode(bytes(key.public_key)).decode('ascii')
    return f'-----BEGIN CRYPT4GH PUBLIC KEY-----\n{encoded}\n-----END CRYPT4GH PUBLIC KEY-----\n'


def _header_for_compute_key(key_info: dict[str, str], sender_key: PrivateKey,
                            session_key: bytes) -> str:
    compute_public = base64.b64decode(''.join(
        key_info['crypt4gh_compute_public_key'].splitlines()[1:-1]))
    packet = header.make_packet_data_enc(0, session_key)
    encrypted = header.encrypt(packet, [(0, bytes(sender_key), compute_public)])
    return base64.b64encode(header.serialize(encrypted)).decode()


def _session_keys(response: httpx.Response, recipient_key: PrivateKey) -> list[bytes]:
    result_header = io.BytesIO(base64.b64decode(response.json()['crypt4gh_header']))
    keys, _ = header.deconstruct(result_header, [(0, bytes(recipient_key), None)])
    return keys


def _start_compute_command(working_dir: Path, settings_env: dict[str, str],
                           output: int) -> subprocess.Popen[bytes]:
    env = {key: value for key, value in os.environ.items() if not key.startswith('C4GH_RECRYPTOR_')}
    return subprocess.Popen([sys.executable, '-c', COMPUTE_LAUNCHER, 'compute'],
                            cwd=working_dir,
                            env=env | settings_env,
                            stdout=output,
                            stderr=output,
                            start_new_session=True)


def _stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
    process.wait(timeout=10)


def _run_compute_until_exit(working_dir: Path, settings_env: dict[str, str]) -> StartupResult:
    process = _start_compute_command(working_dir, settings_env, subprocess.PIPE)
    try:
        _, error_output = process.communicate(timeout=10)
        return StartupResult(process.returncode, error_output.decode())
    except subprocess.TimeoutExpired:
        return StartupResult(None, '')
    finally:
        _stop(process)


@contextmanager
def _serving_in_thread(servers: list[uvicorn.Server]) -> Iterator[None]:
    thread = threading.Thread(
        target=asyncio.run, args=(compute_server.serve_until_either_stops(servers),))
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not all(server.started for server in servers):
            if not thread.is_alive() or time.monotonic() > deadline:
                pytest.fail('compute listeners did not start')
            time.sleep(0.01)
        yield
    finally:
        for server in servers:
            server.should_exit = True
        thread.join(timeout=10)


@pytest.fixture
def ports() -> Ports:
    public = _free_port()
    return Ports(public, _free_port(public))


@pytest.fixture
def compute_state(tmp_path: Annotated[Path, pytest.fixture],
                  tls: Annotated[TlsMaterial, pytest.fixture],
                  ports: Annotated[Ports, pytest.fixture]) -> Path:
    state = tmp_path / 'c4gh_recryptor_compute'
    cert_dir = state / 'certs'
    cert_dir.mkdir(parents=True)
    shutil.copy(tls.server_certificate, cert_dir / 'server.pem')
    shutil.copy(tls.server_key, cert_dir / 'server-key.pem')
    (state / 'c4gh_config.yml').write_text(
        f'host: 127.0.0.1\nport: {ports.public}\nssl_certfile: server.pem\n'
        'ssl_keyfile: server-key.pem\n')
    return state


@pytest.fixture
def fake_keycloak(tls: Annotated[TlsMaterial, pytest.fixture]) -> Iterator[FakeKeycloak]:
    keycloak = FakeKeycloak(tls)
    keycloak.start()
    yield keycloak
    keycloak.close()


@pytest.fixture
def settings_overrides() -> dict[str, str]:
    """Parametrize to change individual compute settings."""
    return {}


@pytest.fixture
def ca_beside_pinned_certificate() -> bool:
    """Parametrize to append the issuing CA, as OpenSSL trust material, to the pinned file."""
    return False


@pytest.fixture
def pinned_certificate(tls: Annotated[TlsMaterial, pytest.fixture],
                       ca_beside_pinned_certificate: Annotated[bool, pytest.fixture]) -> Path:
    if not ca_beside_pinned_certificate:
        return tls.client_certificate
    path = tls.directory / 'client-and-trusted-ca.pem'
    path.write_bytes(tls.client_certificate.read_bytes()
                     + trusted_certificate_pem(tls.authority.certificate))
    return path


@pytest.fixture
def settings_env(tls: Annotated[TlsMaterial, pytest.fixture],
                 ports: Annotated[Ports, pytest.fixture],
                 fake_keycloak: Annotated[FakeKeycloak, pytest.fixture],
                 pinned_certificate: Annotated[Path, pytest.fixture],
                 settings_overrides: Annotated[dict[str, str], pytest.fixture]) -> dict[str, str]:
    settings = {
        'private_key_passphrase': PASSPHRASE,
        'dev_mode': 'false',
        'pulsar_host': '127.0.0.1',
        'pulsar_port': str(ports.pulsar),
        'pulsar_client_certificate': str(pinned_certificate),
        'keycloak_introspection_url': fake_keycloak.url,
        'keycloak_ca': str(tls.ca),
        'keycloak_issuer': 'https://realm.test',
        'keycloak_audience': 'compute-service',
        'keycloak_client_id': CLIENT_ID,
        'keycloak_client_secret': CLIENT_SECRET,
    } | settings_overrides
    return {f'C4GH_RECRYPTOR_{key.upper()}': value for key, value in settings.items()}


@pytest.fixture
def compute_settings(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        compute_state: Annotated[Path, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture]) -> Iterator[ComputeSettings]:
    for name in [name for name in os.environ if name.startswith('C4GH_RECRYPTOR_')]:
        monkeypatch.delenv(name)
    for name, value in settings_env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(tmp_path)
    get_compute_settings.cache_clear()
    setup_files(ServerMode.COMPUTE)
    yield get_compute_settings()
    get_compute_settings.cache_clear()


@pytest.fixture
def compute_listeners(
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capfd: Annotated[pytest.CaptureFixture[str], pytest.fixture],
        ports: Annotated[Ports, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        fake_keycloak: Annotated[FakeKeycloak, pytest.fixture],
        compute_state: Annotated[Path, pytest.fixture],
        compute_settings: Annotated[ComputeSettings, pytest.fixture]) -> Iterator[ComputeListeners]:
    with monkeypatch.context() as streams:
        # pytest swaps sys.stdout/sys.stderr between test phases; bind uvicorn's log handlers
        # to the process streams, which capfd captures at file-descriptor level.
        streams.setattr(sys, 'stdout', sys.__stdout__)
        streams.setattr(sys, 'stderr', sys.__stderr__)
        servers = compute_server.create_servers(compute_settings)
    with _serving_in_thread(servers):
        yield ComputeListeners(ports, tls, fake_keycloak, compute_state, capfd)


def test_token_key_request_and_certified_recryption_share_state(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    user_key, job_key, session_key = PrivateKey.generate(), PrivateKey.generate(), os.urandom(32)

    response = compute_listeners.request_compute_key(user_key)

    assert response.status_code == 200
    assert compute_listeners.keycloak.calls == 1, 'compute must check the access token'
    info = response.json()
    with compute_listeners.pulsar_client() as client:
        response = client.post(
            f'{compute_listeners.pulsar_url}/recrypt_header_to_job_key',
            json={
                'crypt4gh_header': _header_for_compute_key(info, user_key, session_key),
                'crypt4gh_compute_keypair_id': info['crypt4gh_compute_keypair_id'],
                'crypt4gh_job_public_key': _public_key_pem(job_key)
            })
    assert response.status_code == 200
    assert response.json()['crypt4gh_compute_keypair_id'] == info['crypt4gh_compute_keypair_id']
    assert _session_keys(response, job_key) == [session_key]


def test_certified_recryption_returns_header_usable_by_user(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    user_key, session_key = PrivateKey.generate(), os.urandom(32)
    response = compute_listeners.request_compute_key(user_key)
    assert response.status_code == 200
    info = response.json()

    with compute_listeners.pulsar_client() as client:
        response = client.post(
            f'{compute_listeners.pulsar_url}/recrypt_header_to_user_key',
            json={
                'crypt4gh_header': _header_for_compute_key(info, user_key, session_key),
                'crypt4gh_compute_keypair_id': info['crypt4gh_compute_keypair_id']
            })

    assert response.status_code == 200
    assert response.json()['crypt4gh_compute_keypair_id'] == info['crypt4gh_compute_keypair_id']
    assert _session_keys(response, user_key) == [session_key]


def test_missing_token_cannot_create_compute_key(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    response = compute_listeners.request_compute_key(headers={})

    assert response.status_code == 401
    assert compute_listeners.compute_key_files() == {}


def test_every_key_request_is_introspected_and_existing_key_is_reused(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    user_key = PrivateKey.generate()

    responses = [compute_listeners.request_compute_key(user_key) for _ in range(2)]

    assert [response.status_code for response in responses] == [200, 200]
    assert compute_listeners.keycloak.calls == 2
    key_ids = {response.json()['crypt4gh_compute_keypair_id'] for response in responses}
    assert len(key_ids) == 1


def test_invalid_token_does_not_change_existing_key_store_or_index(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    before = compute_listeners.seed_existing_key_store()

    response = compute_listeners.request_compute_key(
        headers={'Authorization': 'Bearer altered-token'})

    assert response.status_code == 401
    assert compute_listeners.compute_key_files() == before


@pytest.mark.parametrize('claim_overrides',
                         [
                             {
                                 'exp': int(time.time()) - 1
                             },
                             {
                                 'iss': 'https://other-realm.test'
                             },
                             {
                                 'aud': ['other-service']
                             },
                             {
                                 'exp': str(int(time.time()) + 300)
                             },
                             {
                                 'aud': None
                             },
                         ])
def test_denied_claims_do_not_change_existing_key_store_or_index(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        claim_overrides: dict[str, object]) -> None:
    before = compute_listeners.seed_existing_key_store()
    compute_listeners.keycloak.claim_overrides = claim_overrides

    response = compute_listeners.request_compute_key()

    assert response.status_code == 401
    assert compute_listeners.compute_key_files() == before


def test_unreachable_keycloak_does_not_create_compute_key(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    compute_listeners.keycloak.close()

    response = compute_listeners.request_compute_key()

    assert response.status_code == 503
    assert compute_listeners.compute_key_files() == {}


def test_listener_boundaries_require_client_tls_and_isolate_routes(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    public_url, pulsar_url = compute_listeners.public_url, compute_listeners.pulsar_url
    with compute_listeners.public_client() as client:
        assert client.post(f'{public_url}/recrypt_header_to_job_key').status_code == 404
        with pytest.raises(httpx.TransportError):
            client.post(f'{pulsar_url}/recrypt_header_to_job_key')

    with compute_listeners.pulsar_client() as client:
        assert client.post(f'{pulsar_url}/get_compute_key_info').status_code == 404
        assert client.get(f'{pulsar_url}/info').status_code == 404


def test_public_listener_does_not_allow_cross_origin_browser_access(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    with compute_listeners.public_client() as client:
        response = client.options(
            f'{compute_listeners.public_url}/get_compute_key_info',
            headers={
                'Origin': 'https://galaxy.example.org',
                'Access-Control-Request-Method': 'POST',
                'Access-Control-Request-Headers': 'authorization,content-type',
            })

    assert 'access-control-allow-origin' not in response.headers


@pytest.mark.parametrize('credential', ['untrusted', 'expired', 'server', 'same-ca'])
def test_unapproved_certificates_cannot_reach_internal_listener(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture], credential: str) -> None:
    tls = compute_listeners.tls
    if credential == 'server':
        certificate, key = tls.server_certificate, tls.server_key
    else:
        authority = CertificateAuthority() if credential == 'untrusted' else tls.authority
        identity = authority.issue_client(credential, expired=credential == 'expired')
        certificate, key = write_identity(tls.directory, credential, *identity)

    with compute_listeners.pulsar_client(certificate, key) as client:
        with pytest.raises(httpx.TransportError):
            client.post(f'{compute_listeners.pulsar_url}/recrypt_header_to_job_key')


@pytest.mark.parametrize('expired_client', [True])
def test_expired_pinned_certificate_cannot_reach_internal_listener(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    with compute_listeners.pulsar_client() as client:
        with pytest.raises(httpx.TransportError):
            client.post(f'{compute_listeners.pulsar_url}/recrypt_header_to_job_key')


@pytest.mark.parametrize('ca_beside_pinned_certificate', [True])
def test_trust_material_beside_pinned_certificate_admits_only_the_pinned_client(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    tls = compute_listeners.tls
    other_client = write_identity(tls.directory, 'same-ca', *tls.authority.issue_client('same-ca'))
    endpoint = f'{compute_listeners.pulsar_url}/recrypt_header_to_job_key'

    with compute_listeners.pulsar_client(*other_client) as client:
        with pytest.raises(httpx.TransportError):
            client.post(endpoint)
    with compute_listeners.pulsar_client() as client:
        assert client.post(endpoint).status_code == 422


def test_recryption_failure_does_not_disclose_header_or_private_key(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    response = compute_listeners.request_compute_key()
    assert response.status_code == 200
    key_id = response.json()['crypt4gh_compute_keypair_id']
    private_key = next((compute_listeners.state / 'compute_keys').rglob(f'{key_id}.priv'))
    marker_header = base64.b64encode(b'synthetic-sensitive-header-marker').decode()

    with compute_listeners.pulsar_client() as client:
        response = client.post(
            f'{compute_listeners.pulsar_url}/recrypt_header_to_user_key',
            json={
                'crypt4gh_header': marker_header, 'crypt4gh_compute_keypair_id': key_id
            })

    assert response.status_code == 422
    output = response.text + compute_listeners.output()
    for secret in (marker_header, private_key.read_text(), ACCESS_TOKEN, CLIENT_SECRET):
        assert secret not in output


def test_introspection_errors_do_not_log_or_return_credentials(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    compute_listeners.keycloak.raw_payload = (
        f'{{"details":"{ACCESS_TOKEN} {CLIENT_SECRET}"'.encode())

    response = compute_listeners.request_compute_key()

    assert response.status_code == 503
    output = response.text + compute_listeners.output()
    assert ACCESS_TOKEN not in output
    assert CLIENT_SECRET not in output
    assert compute_listeners.compute_key_files() == {}


@pytest.mark.parametrize('settings_overrides', [{'dev_mode': 'true'}])
def test_development_output_does_not_disclose_compute_passphrase(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    response = compute_listeners.request_compute_key()

    assert response.status_code == 200
    assert PASSPHRASE not in compute_listeners.output()


@pytest.mark.usefixtures('compute_state')
@pytest.mark.parametrize(
    'settings_overrides',
    [
        {
            'keycloak_client_secret': ''
        },
        {
            'keycloak_introspection_url': f'https://client:{CLIENT_SECRET}@127.0.0.1/introspect'
        },
    ])
def test_startup_names_invalid_setting_without_disclosing_secrets(
        tmp_path: Annotated[Path, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture],
        settings_overrides: Annotated[dict[str, str], pytest.fixture]) -> None:
    [setting] = settings_overrides
    result = _run_compute_until_exit(tmp_path, settings_env)

    assert result.exit_code == 1
    assert 'Invalid compute configuration: ' in result.error_output
    assert setting in result.error_output
    assert CLIENT_SECRET not in result.error_output


@pytest.mark.usefixtures('compute_state')
def test_startup_fails_when_a_listener_cannot_bind(
        tmp_path: Annotated[Path, pytest.fixture],
        ports: Annotated[Ports, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture]) -> None:
    with socket.socket() as occupied:
        occupied.bind(('127.0.0.1', ports.pulsar))
        occupied.listen()

        result = _run_compute_until_exit(tmp_path, settings_env)

    assert result.exit_code not in (None, 0)


@pytest.mark.usefixtures('compute_state')
def test_command_serves_until_terminated(
        tmp_path: Annotated[Path, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        ports: Annotated[Ports, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture]) -> None:
    process = _start_compute_command(tmp_path, settings_env, subprocess.DEVNULL)
    tls_context = ssl.create_default_context(cafile=str(tls.ca))
    try:
        with httpx.Client(verify=tls_context, trust_env=False, timeout=1) as client:
            for _ in range(100):
                with suppress(httpx.TransportError):
                    if client.get(f'https://127.0.0.1:{ports.public}/info').status_code == 200:
                        break
                time.sleep(0.1)
            else:
                pytest.fail('compute command did not serve /info')
    finally:
        _stop(process)

    assert process.returncode == -signal.SIGTERM
