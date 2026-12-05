"""Exercise the compute listeners over real TLS with a controlled Keycloak server.

The Keycloak server is a local test double because the ordinary suite must not
depend on a running Keycloak instance. TLS and Crypt4GH operations stay real.
Behaviour tests run compute_server in a background thread; the startup tests
launch the real `compute` command. Token, claim and configuration rules are
unit-tested in test_compute_auth and test_compute_server.
"""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from email.message import Message
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Annotated, cast, Iterator, NamedTuple
from urllib.parse import parse_qs, quote_plus

from crypt4gh_recryptor_service import compute, compute_server, storage
from crypt4gh_recryptor_service.config import ComputeSettings, ServerMode
import httpx
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import header_for, public_key_from_pem, public_key_pem, session_keys
from local_services import (bound_to_process_streams,
                            captured_output,
                            cors_preflight,
                            free_port,
                            HttpsTestServer,
                            SERVICE_LAUNCHER,
                            serving_in_thread,
                            start_service_command,
                            stop_process_group,
                            tls_client)
from service_settings import (as_environment,
                              environment_without_settings,
                              loaded_settings,
                              write_service_state)
from tls_certificates import (CertificateAuthority,
                              TlsMaterial,
                              trusted_certificate_pem,
                              write_identity)

ACCESS_TOKEN = 'synthetic-access-token'
AUTHORIZATION = {'Authorization': f'Bearer {ACCESS_TOKEN}'}
CLIENT_ID = 'test-compute-client'
CLIENT_SECRET = 'non-secret-test-client-secret'
PASSPHRASE = 'non-secret-test-passphrase'
PASSPHRASE_VARIABLE = 'C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE'


class MockKeycloakTokenIntrospection(HttpsTestServer):
    """Local HTTPS introspection server that accepts only ACCESS_TOKEN."""
    def __init__(self, tls: TlsMaterial) -> None:
        super().__init__(tls)
        self.calls = 0
        self.raw_payload: bytes | None = None
        self.claim_overrides: dict[str, object] = {}
        self.subjects: dict[str, str] = {ACCESS_TOKEN: 'user-a'}

    @property
    def url(self) -> str:
        return f'{self.base_url}/introspect'

    def handle_post(self, path: str, headers: Message, body: bytes) -> tuple[int, bytes]:
        form = parse_qs(body.decode())
        self.calls += 1
        encoded = f'{quote_plus(CLIENT_ID)}:{quote_plus(CLIENT_SECRET)}'
        expected_basic = base64.b64encode(encoded.encode()).decode()
        if path != '/introspect' or headers.get('Authorization') != f'Basic {expected_basic}':
            return 401, b''
        return 200, self.raw_payload or json.dumps({
            'active': form.get('token', [''])[0] in self.subjects,
            'iss': 'https://realm.test',
            'aud': ['compute-service'],
            'exp': int(time.time()) + 300,
            'sub': self.subjects.get(form.get('token', [''])[0]),
        } | self.claim_overrides).encode()


class Ports(NamedTuple):
    public: int
    pulsar: int


class ComputeListeners(NamedTuple):
    ports: Ports
    tls: TlsMaterial
    keycloak: MockKeycloakTokenIntrospection
    state: Path
    capfd: pytest.CaptureFixture[str]

    @property
    def public_url(self) -> str:
        return f'https://127.0.0.1:{self.ports.public}'

    @property
    def pulsar_url(self) -> str:
        return f'https://127.0.0.1:{self.ports.pulsar}'

    def public_client(self) -> httpx.Client:
        return tls_client(self.tls)

    def pulsar_client(self,
                      certificate: Path | None = None,
                      key: Path | None = None) -> httpx.Client:
        return tls_client(self.tls,
                          certificate or self.tls.client_certificate,
                          key or self.tls.client_key)

    def request_compute_key(self,
                            user_key: PrivateKey | None = None,
                            headers: dict[str, str] = AUTHORIZATION) -> httpx.Response:
        user_key = user_key or PrivateKey.generate()
        with self.public_client() as client:
            return client.post(
                f'{self.public_url}/get_compute_key_info',
                headers=headers,
                json={'crypt4gh_user_public_key': public_key_pem(user_key)})

    def output(self) -> str:
        return captured_output(self.capfd)

    def compute_key_files(self) -> dict[Path, bytes]:
        return {
            path.relative_to(self.state): path.read_bytes()
            for path in (self.state / 'compute_keys').rglob('*')
            if path.is_file() and path.name not in ('claim_registry.json', 'claim_registry.lock')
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


def _header_for_compute_key(key_info: dict[str, str], sender_key: PrivateKey,
                            session_key: bytes) -> str:
    compute_public = public_key_from_pem(key_info['crypt4gh_compute_public_key'])
    return header_for(compute_public, session_key, sender=sender_key)


def _start_compute_command(working_dir: Path, settings_env: dict[str, str],
                           output: int) -> subprocess.Popen[bytes]:
    return start_service_command(working_dir,
                                 'compute',
                                 environment_without_settings() | settings_env,
                                 output)


def _run_compute_until_exit(working_dir: Path, settings_env: dict[str, str]) -> StartupResult:
    process = _start_compute_command(working_dir, settings_env, subprocess.PIPE)
    try:
        _, error_output = process.communicate(timeout=10)
        return StartupResult(process.returncode, error_output.decode())
    except subprocess.TimeoutExpired:
        return StartupResult(None, '')
    finally:
        stop_process_group(process)


@pytest.fixture
def ports() -> Ports:
    public = free_port()
    return Ports(public, free_port(public))


@pytest.fixture
def compute_state(tmp_path: Annotated[Path, pytest.fixture],
                  tls: Annotated[TlsMaterial, pytest.fixture],
                  ports: Annotated[Ports, pytest.fixture]) -> Path:
    state = write_service_state(tmp_path, ServerMode.COMPUTE, tls, {'port': ports.public})
    _provision_claim_registry(state)
    return state


@pytest.fixture
def mock_keycloak_token_introspection(
        tls: Annotated[TlsMaterial, pytest.fixture]) -> Iterator[MockKeycloakTokenIntrospection]:
    keycloak = MockKeycloakTokenIntrospection(tls)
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
def settings_values(
        tls: Annotated[TlsMaterial, pytest.fixture],
        ports: Annotated[Ports, pytest.fixture],
        mock_keycloak_token_introspection: Annotated[MockKeycloakTokenIntrospection,
                                                     pytest.fixture],
        pinned_certificate: Annotated[Path, pytest.fixture],
        settings_overrides: Annotated[dict[str, str], pytest.fixture]) -> dict[str, str]:
    return {
        'dev_mode': 'false',
        'pulsar_host': '127.0.0.1',
        'pulsar_port': str(ports.pulsar),
        'pulsar_client_certificate': str(pinned_certificate),
        'keycloak_introspection_url': mock_keycloak_token_introspection.url,
        'keycloak_ca': str(tls.ca),
        'keycloak_issuer': 'https://realm.test',
        'keycloak_audience': 'compute-service',
        'keycloak_client_id': CLIENT_ID,
        'keycloak_client_secret': CLIENT_SECRET,
    } | settings_overrides


@pytest.fixture
def settings_env(settings_values: Annotated[dict[str, str], pytest.fixture]) -> dict[str, str]:
    """The settings as C4GH_RECRYPTOR_ variables, and the passphrase from its environment source."""
    return as_environment(settings_values) | {PASSPHRASE_VARIABLE: PASSPHRASE}


@pytest.fixture
def compute_settings(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        compute_state: Annotated[Path, pytest.fixture],
        settings_values: Annotated[dict[str, str], pytest.fixture]) -> Iterator[ComputeSettings]:
    with loaded_settings(tmp_path, ServerMode.COMPUTE, monkeypatch, settings_values) as settings:
        yield cast(ComputeSettings, settings)


@pytest.fixture
def compute_listeners(
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capfd: Annotated[pytest.CaptureFixture[str], pytest.fixture],
        ports: Annotated[Ports, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        mock_keycloak_token_introspection: Annotated[MockKeycloakTokenIntrospection,
                                                     pytest.fixture],
        compute_state: Annotated[Path, pytest.fixture],
        compute_settings: Annotated[ComputeSettings, pytest.fixture]) -> Iterator[ComputeListeners]:
    with bound_to_process_streams(monkeypatch):
        servers = compute_server.create_servers(compute_settings, PASSPHRASE)
    with serving_in_thread(
            compute_server.serve_until_either_stops(servers),
            servers,
            ready=lambda: all(server.started for server in servers),
            description='compute listeners'):
        yield ComputeListeners(ports, tls, mock_keycloak_token_introspection, compute_state, capfd)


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
                'crypt4gh_job_public_key': public_key_pem(job_key)
            })
    assert response.status_code == 200
    assert response.json()['crypt4gh_compute_keypair_id'] == info['crypt4gh_compute_keypair_id']
    assert session_keys(response.json()['crypt4gh_header'], job_key) == [session_key]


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
    assert session_keys(response.json()['crypt4gh_header'], user_key) == [session_key]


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


def _provision_claim_registry(state: Path) -> tuple[Path, Path]:
    directory = state / 'compute_keys'
    directory.mkdir(exist_ok=True)
    registry, lock = directory / 'claim_registry.json', directory / 'claim_registry.lock'
    registry.write_text('{}')
    registry.chmod(0o600)
    lock.touch(mode=0o600)
    return registry, lock


def _state_files(state: Path) -> dict[Path, bytes]:
    return {
        path.relative_to(state): path.read_bytes() for path in state.rglob('*') if path.is_file()
    }


def test_first_claim_same_identity_reuse_and_different_identity_conflict(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    registry, _ = _provision_claim_registry(compute_listeners.state)
    compute_listeners.keycloak.subjects.update({'fresh-token-a': 'user-a', 'token-b': 'user-b'})
    user_key = PrivateKey.generate()

    first = compute_listeners.request_compute_key(user_key)
    repeat = compute_listeners.request_compute_key(
        user_key, headers={'Authorization': 'Bearer fresh-token-a'})
    assert first.status_code == repeat.status_code == 200
    assert (
        first.json()['crypt4gh_compute_keypair_id'] == repeat.json()['crypt4gh_compute_keypair_id'])
    before, binding = _state_files(compute_listeners.state), registry.read_bytes()
    denied = compute_listeners.request_compute_key(
        user_key, headers={'Authorization': 'Bearer token-b'})

    assert denied.status_code == 409
    assert denied.json()['detail']['code'] == 'key_claim_conflict'
    assert 'crypt4gh_compute_keypair_id' not in denied.text
    assert 'crypt4gh_compute_public_key' not in denied.text
    assert 'user-a' not in denied.text
    assert registry.read_bytes() == binding
    assert _state_files(compute_listeners.state) == before
    assert compute_listeners.request_compute_key(PrivateKey.generate()).status_code == 200


def test_equivalent_public_key_encodings_reuse_the_same_claim_and_key(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    _provision_claim_registry(compute_listeners.state)
    key = public_key_pem(PrivateKey.generate())
    alternate = key.replace('\n', '\r\n')
    with compute_listeners.public_client() as client:
        first = client.post(
            f'{compute_listeners.public_url}/get_compute_key_info',
            headers=AUTHORIZATION,
            json={'crypt4gh_user_public_key': key})
        second = client.post(
            f'{compute_listeners.public_url}/get_compute_key_info',
            headers=AUTHORIZATION,
            json={'crypt4gh_user_public_key': alternate})
    assert first.status_code == second.status_code == 200
    assert (
        first.json()['crypt4gh_compute_keypair_id'] == second.json()['crypt4gh_compute_keypair_id'])


@pytest.mark.parametrize(
    'invalid_key',
    [
        '',
        'not a Crypt4GH key',
        '-----BEGIN CRYPT4GH PUBLIC KEY-----\nAAAA\n'
        '-----END CRYPT4GH PUBLIC KEY-----',
        *[
            '-----BEGIN CRYPT4GH PUBLIC KEY-----\n' + base64.b64encode(material).decode('ascii')
            + '\n-----END CRYPT4GH PUBLIC KEY-----\n'
            for material in (bytes(32), b'\x01' + bytes(31))
        ]
    ])
def test_invalid_public_key_does_not_claim_or_create_key(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture], invalid_key: str) -> None:
    _provision_claim_registry(compute_listeners.state)
    before = _state_files(compute_listeners.state)
    with compute_listeners.public_client() as client:
        response = client.post(
            f'{compute_listeners.public_url}/get_compute_key_info',
            headers=AUTHORIZATION,
            json={'crypt4gh_user_public_key': invalid_key})
    assert 400 <= response.status_code < 500
    assert 'crypt4gh_compute_public_key' not in response.text
    assert _state_files(compute_listeners.state) == before


@pytest.mark.parametrize('claim',
                         [{
                             'sub': None
                         }, {
                             'sub': ''
                         }, {
                             'sub': '  '
                         }, {
                             'sub': 42
                         }, {
                             'iss': 'https://other-realm.test'
                         }])
def test_invalid_identity_does_not_claim_or_create_key(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        claim: dict[str, object]) -> None:  # noqa: E126
    _provision_claim_registry(compute_listeners.state)
    compute_listeners.keycloak.claim_overrides = claim
    before = _state_files(compute_listeners.state)
    response = compute_listeners.request_compute_key()
    assert response.status_code == 401
    assert 'crypt4gh_compute_public_key' not in response.text
    assert _state_files(compute_listeners.state) == before


@pytest.mark.parametrize('registry_state', ['empty', 'malformed'])
def test_unavailable_registry_fails_closed(compute_listeners: Annotated[ComputeListeners,
                                                                        pytest.fixture],
                                           registry_state: str) -> None:
    registry, lock = _provision_claim_registry(compute_listeners.state)
    if registry_state == 'malformed':
        registry.write_text('{invalid')
    else:
        registry.write_text('')
    before = _state_files(compute_listeners.state)
    response = compute_listeners.request_compute_key()
    assert response.status_code >= 500
    assert 'crypt4gh_compute_public_key' not in response.text
    assert _state_files(compute_listeners.state) == before


def test_missing_registry_is_created_automatically_on_first_claim(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    registry, lock = _provision_claim_registry(compute_listeners.state)
    registry.unlink()
    lock.unlink()
    response = compute_listeners.request_compute_key()
    assert response.status_code == 200
    assert registry.is_file() and lock.is_file()
    assert json.loads(registry.read_text())


def test_failed_compute_generation_does_not_release_a_confirmed_claim(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    _provision_claim_registry(compute_listeners.state)
    compute_listeners.keycloak.subjects['token-b'] = 'user-b'
    key = PrivateKey.generate()
    generate = compute.crypt4gh_generate_keypair

    async def fail_generation(*args: object, **kwargs: object) -> None:
        raise RuntimeError('synthetic generation failure')

    monkeypatch.setattr(compute, 'crypt4gh_generate_keypair', fail_generation)
    failed = compute_listeners.request_compute_key(key)
    assert failed.status_code >= 500
    monkeypatch.setattr(compute, 'crypt4gh_generate_keypair', generate)
    denied = compute_listeners.request_compute_key(key, headers={'Authorization': 'Bearer token-b'})
    assert denied.status_code == 409
    assert 'crypt4gh_compute_public_key' not in denied.text
    assert compute_listeners.request_compute_key(key).status_code == 200


def test_claim_survives_compute_key_renewal(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    _provision_claim_registry(compute_listeners.state)
    compute_listeners.keycloak.subjects['token-b'] = 'user-b'
    key = PrivateKey.generate()
    first = compute_listeners.request_compute_key(key)
    assert first.status_code == 200
    monkeypatch.setattr(storage, 'timestamp_is_expired_or_near_expiry', lambda *args: True)
    renewed = compute_listeners.request_compute_key(key)
    assert renewed.status_code == 200
    assert (first.json()['crypt4gh_compute_keypair_id']
            != renewed.json()['crypt4gh_compute_keypair_id'])
    denied = compute_listeners.request_compute_key(key, headers={'Authorization': 'Bearer token-b'})
    assert denied.status_code == 409
    assert 'crypt4gh_compute_public_key' not in denied.text


def test_lock_failure_does_not_create_a_claim_or_compute_key(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    _provision_claim_registry(compute_listeners.state)
    before = _state_files(compute_listeners.state)

    def fail_lock(*args: object) -> None:
        raise OSError('synthetic lock failure')

    monkeypatch.setattr(fcntl, 'flock', fail_lock)
    response = compute_listeners.request_compute_key()
    assert response.status_code >= 500
    assert 'crypt4gh_compute_public_key' not in response.text
    assert _state_files(compute_listeners.state) == before


def test_uncertain_directory_sync_fails_closed_without_replacing_visible_claim(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    _provision_claim_registry(compute_listeners.state)
    compute_listeners.keycloak.subjects['token-b'] = 'user-b'
    key = PrivateKey.generate()
    sync = os.fsync
    directory = (compute_listeners.state / 'compute_keys').stat()

    def fail_directory_sync(fd: int) -> None:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == (directory.st_dev, directory.st_ino):
            raise OSError('synthetic directory sync failure')
        sync(fd)

    monkeypatch.setattr(os, 'fsync', fail_directory_sync)
    first = compute_listeners.request_compute_key(key)
    retry = compute_listeners.request_compute_key(key)
    assert first.status_code >= 500 and retry.status_code >= 500
    assert 'crypt4gh_compute_public_key' not in first.text + retry.text
    monkeypatch.setattr(os, 'fsync', sync)
    denied = compute_listeners.request_compute_key(key, headers={'Authorization': 'Bearer token-b'})
    assert denied.status_code == 409
    assert compute_listeners.request_compute_key(key).status_code == 200


def test_registry_replacement_failure_does_not_start_compute_key_work(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    registry, _ = _provision_claim_registry(compute_listeners.state)
    before_registry = registry.read_bytes()
    before_keys = compute_listeners.compute_key_files()
    replace = os.replace

    def fail_registry_replacement(src: str | bytes | os.PathLike,
                                  dst: str | bytes | os.PathLike) -> None:
        if Path(os.fsdecode(dst)) == registry:
            raise OSError('synthetic replacement failure')
        replace(src, dst)

    monkeypatch.setattr(os, 'replace', fail_registry_replacement)
    response = compute_listeners.request_compute_key()
    assert response.status_code >= 500
    assert 'crypt4gh_compute_public_key' not in response.text
    assert registry.read_bytes() == before_registry
    assert compute_listeners.compute_key_files() == before_keys


def _wait_for_public_listener(process: subprocess.Popen[bytes], port: int,
                              tls: TlsMaterial) -> None:
    deadline = time.monotonic() + 10
    with tls_client(tls, timeout=0.5) as client:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                pytest.fail(f'compute process exited with {process.returncode}')
            try:
                if client.get(f'https://127.0.0.1:{port}/info').status_code == 200:
                    return
            except httpx.TransportError:
                time.sleep(0.05)
    pytest.fail('compute process did not start')


def test_same_subject_from_another_issuer_cannot_claim_after_restart(
        tmp_path: Annotated[Path, pytest.fixture],
        compute_state: Annotated[Path, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture],
        mock_keycloak_token_introspection: Annotated[MockKeycloakTokenIntrospection,
                                                     pytest.fixture],
        ports: Annotated[Ports, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture]) -> None:
    _provision_claim_registry(compute_state)
    key = public_key_pem(PrivateKey.generate())
    process: subprocess.Popen[bytes] | None = None

    def request() -> httpx.Response:
        with tls_client(tls) as client:
            return client.post(
                f'https://127.0.0.1:{ports.public}/get_compute_key_info',
                headers=AUTHORIZATION,
                json={'crypt4gh_user_public_key': key})

    try:
        process = _start_compute_command(tmp_path, settings_env, subprocess.DEVNULL)
        _wait_for_public_listener(process, ports.public, tls)
        assert request().status_code == 200
        stop_process_group(process)
        mock_keycloak_token_introspection.claim_overrides['iss'] = 'https://other-realm.test'
        other_env = settings_env | {'C4GH_RECRYPTOR_KEYCLOAK_ISSUER': 'https://other-realm.test'}
        process = _start_compute_command(tmp_path, other_env, subprocess.DEVNULL)
        _wait_for_public_listener(process, ports.public, tls)
        denied = request()
        assert denied.status_code == 409
        assert 'crypt4gh_compute_public_key' not in denied.text
    finally:
        if process is not None:
            stop_process_group(process)


def test_lost_registry_allows_a_new_first_claim_after_restart(
        tmp_path: Annotated[Path, pytest.fixture],
        compute_state: Annotated[Path, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture],
        mock_keycloak_token_introspection: Annotated[MockKeycloakTokenIntrospection,
                                                     pytest.fixture],
        ports: Annotated[Ports, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture]) -> None:
    registry, _ = _provision_claim_registry(compute_state)
    mock_keycloak_token_introspection.subjects['token-b'] = 'user-b'
    key = public_key_pem(PrivateKey.generate())
    process: subprocess.Popen[bytes] | None = None

    def request(token: str) -> httpx.Response:
        with tls_client(tls) as client:
            return client.post(
                f'https://127.0.0.1:{ports.public}/get_compute_key_info',
                headers={'Authorization': f'Bearer {token}'},
                json={'crypt4gh_user_public_key': key})

    try:
        process = _start_compute_command(tmp_path, settings_env, subprocess.DEVNULL)
        _wait_for_public_listener(process, ports.public, tls)
        assert request(ACCESS_TOKEN).status_code == 200
        stop_process_group(process)
        registry.unlink()
        process = _start_compute_command(tmp_path, settings_env, subprocess.DEVNULL)
        _wait_for_public_listener(process, ports.public, tls)
        assert request('token-b').status_code == 200
        assert request(ACCESS_TOKEN).status_code == 409
    finally:
        if process is not None:
            stop_process_group(process)


@pytest.mark.parametrize('same_key', [True, False])
def test_two_processes_preserve_concurrent_claims_across_restart(
        tmp_path: Annotated[Path, pytest.fixture],
        compute_state: Annotated[Path, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture],
        mock_keycloak_token_introspection: Annotated[MockKeycloakTokenIntrospection,
                                                     pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        same_key: bool) -> None:
    registry, lock = _provision_claim_registry(compute_state)
    registry.unlink()
    lock.unlink()
    mock_keycloak_token_introspection.subjects.update({'token-a': 'user-a', 'token-b': 'user-b'})
    ports: list[int] = []
    for _ in range(4):
        ports.append(free_port(*ports))
    processes: list[subprocess.Popen[bytes]] = []

    def start(index: int) -> subprocess.Popen[bytes]:
        env = settings_env | {
            'C4GH_RECRYPTOR_PORT': str(ports[index]),
            'C4GH_RECRYPTOR_PULSAR_PORT': str(ports[index + 2])
        }
        process = _start_compute_command(tmp_path, env, subprocess.DEVNULL)
        processes.append(process)
        _wait_for_public_listener(process, ports[index], tls)
        return process

    def request(index: int, token: str, barrier: threading.Barrier | None = None) -> httpx.Response:
        with tls_client(tls) as client:
            if barrier is not None:
                barrier.wait(timeout=10)
            return client.post(
                f'https://127.0.0.1:{ports[index]}/get_compute_key_info',
                headers={'Authorization': f'Bearer {token}'},
                json={'crypt4gh_user_public_key': keys[index]})

    key = public_key_pem(PrivateKey.generate())
    keys = [key, key if same_key else public_key_pem(PrivateKey.generate())]
    try:
        start(0)
        start(1)
        barrier = threading.Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(request, 0, 'token-a', barrier),
                pool.submit(request, 1, 'token-b', barrier)
            ]
            responses = [future.result(timeout=30) for future in futures]
        if not same_key:
            assert [response.status_code for response in responses] == [200, 200]
            for process in processes:
                stop_process_group(process)
            processes.clear()
            start(0)
            # Both claims must survive, even though the writes overlapped.
            assert request(0, 'token-b').status_code == 409
            keys[0] = keys[1]
            assert request(0, 'token-a').status_code == 409
            assert request(0, 'token-b').status_code == 200
            return
        assert sorted(response.status_code for response in responses) == [200, 409]
        winner = 'token-a' if responses[0].status_code == 200 else 'token-b'
        loser = 'token-b' if winner == 'token-a' else 'token-a'
        assert 'crypt4gh_compute_keypair_id' not in next(
            response.text for response in responses if response.status_code == 409)
        for process in processes:
            stop_process_group(process)
        processes.clear()
        start(0)
        assert request(0, loser).status_code == 409
        assert request(0, winner).status_code == 200
    finally:
        for process in processes:
            stop_process_group(process)


@pytest.mark.parametrize('stop_at', ['before_replace', 'after_replace', 'after_directory_sync'])
def test_interrupted_registry_writer_preserves_committed_bindings(
        tmp_path: Annotated[Path, pytest.fixture],
        compute_state: Annotated[Path, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture],
        mock_keycloak_token_introspection: Annotated[MockKeycloakTokenIntrospection,
                                                     pytest.fixture],
        ports: Annotated[Ports, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        stop_at: str) -> None:
    registry, _ = _provision_claim_registry(compute_state)
    mock_keycloak_token_introspection.subjects.update({'token-a': 'user-a', 'token-b': 'user-b'})
    marker = tmp_path / 'writer-stopped'
    old_key, new_key = (public_key_pem(PrivateKey.generate()) for _ in range(2))
    env = environment_without_settings() | settings_env
    process: subprocess.Popen[bytes] | None = None

    def start(instrumented: bool = False) -> subprocess.Popen[bytes]:
        nonlocal process
        if not instrumented:
            process = _start_compute_command(tmp_path, settings_env, subprocess.DEVNULL)
        else:
            # Stop the real writer at its filesystem boundary; no production hook is needed.
            instrument = f"""
import os, signal, stat
target, marker, stop_at = {str(registry)!r}, {str(marker)!r}, {stop_at!r}
replace, fsync = os.replace, os.fsync
replaced = False
def pause():
    open(marker, 'w').close()
    os.kill(os.getpid(), signal.SIGSTOP)
def replace_at_boundary(src, dst, *args, **kwargs):
    global replaced
    is_registry = os.path.abspath(os.fsdecode(dst)) == target
    if is_registry and stop_at == 'before_replace': pause()
    result = replace(src, dst, *args, **kwargs)
    if is_registry:
        replaced = True
        if stop_at == 'after_replace': pause()
    return result
def sync_at_boundary(fd):
    result = fsync(fd)
    if replaced and stat.S_ISDIR(os.fstat(fd).st_mode) and stop_at == 'after_directory_sync':
        pause()
    return result
os.replace, os.fsync = replace_at_boundary, sync_at_boundary
"""
            process = subprocess.Popen(
                [sys.executable, '-c', instrument + SERVICE_LAUNCHER, 'compute'],
                cwd=tmp_path,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True)
        _wait_for_public_listener(process, ports.public, tls)
        return process

    def request(key: str, token: str) -> httpx.Response:
        with tls_client(tls, timeout=15) as client:
            return client.post(
                f'https://127.0.0.1:{ports.public}/get_compute_key_info',
                headers={'Authorization': f'Bearer {token}'},
                json={'crypt4gh_user_public_key': key})

    try:
        running = start()
        assert request(old_key, 'token-a').status_code == 200
        stop_process_group(running)
        running = start(instrumented=True)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(request, new_key, 'token-a')
            deadline = time.monotonic() + 10
            while not marker.exists() and not pending.done() and time.monotonic() < deadline:
                time.sleep(0.02)
            if not marker.exists():
                pytest.fail('writer did not reach the requested registry filesystem boundary')
            os.killpg(running.pid, signal.SIGKILL)
            running.wait(timeout=10)
            with suppress(httpx.TransportError):
                pending.result(timeout=10)
        start()
        assert request(old_key, 'token-b').status_code == 409
        assert request(old_key, 'token-a').status_code == 200
        if stop_at != 'before_replace':
            assert request(new_key, 'token-b').status_code == 409
            assert request(new_key, 'token-a').status_code == 200
    finally:
        if process is not None:
            stop_process_group(process)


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
        response = cors_preflight(client,
                                  f'{compute_listeners.public_url}/get_compute_key_info',
                                  'https://galaxy.example.org',
                                  'authorization,content-type')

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
    try:
        with tls_client(tls, timeout=1) as client:
            for _ in range(100):
                with suppress(httpx.TransportError):
                    if client.get(f'https://127.0.0.1:{ports.public}/info').status_code == 200:
                        break
                time.sleep(0.1)
            else:
                pytest.fail('compute command did not serve /info')
    finally:
        stop_process_group(process)

    assert process.returncode == -signal.SIGTERM
