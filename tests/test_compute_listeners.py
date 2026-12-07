"""Exercise the compute listeners over real TLS with controlled Keycloak and OpenBao servers.

Keycloak and OpenBao are local HTTPS test doubles because the ordinary suite must not depend
on running instances (see compute_harness and openbao_double). TLS and Crypt4GH operations
stay real. Behaviour tests run the listeners in a background thread; the startup tests launch
the real `compute` command. Claim and record rules are unit-tested in test_compute_store; real
OpenBao behaviour, separate processes and restarts are in tests/integration.
"""

import asyncio
import base64
from contextlib import suppress
import os
from pathlib import Path
import signal
import socket
import subprocess
import time
from typing import Annotated, Callable, cast, Iterator, NamedTuple

from crypt4gh_recryptor_service import compute_server
from crypt4gh_recryptor_service.config import ComputeSettings, environment_name, ServerMode
from crypt4gh_recryptor_service.passphrase_check import check_compute_passphrase, CHECK_RECORD_PATH
from crypt4gh_recryptor_service.secret_sources import passphrase_variable
import httpx
from nacl.public import PrivateKey
import pytest

from compute_harness import (ACCESS_TOKEN,
                             AUTHORIZATION,
                             CLIENT_SECRET,
                             keycloak_settings,
                             MockKeycloakTokenIntrospection,
                             PASSPHRASE,
                             request_compute_key,
                             serving_compute)
from crypt4gh_test_data import header_for, public_key_from_pem, public_key_pem, session_keys
from fenced_service import mkcert_calls, run_service_command
from local_services import (bound_to_process_streams,
                            captured_output,
                            cors_preflight,
                            free_port,
                            start_service_command,
                            stop_process_group,
                            tls_client)
from observation import file_contents
from openbao_double import MockOpenBao, MOUNT, PATH_PREFIX, SERVICE_TOKEN
from service_settings import (as_environment,
                              environment_without_settings,
                              loaded_settings,
                              update_yaml,
                              write_service_state)
from tls_certificates import (CertificateAuthority,
                              TlsMaterial,
                              trusted_certificate_pem,
                              write_identity)

PASSPHRASE_VARIABLE = passphrase_variable(ServerMode.COMPUTE)


class Ports(NamedTuple):
    public: int
    pulsar: int


class ComputeListeners(NamedTuple):
    ports: Ports
    tls: TlsMaterial
    keycloak: MockKeycloakTokenIntrospection
    openbao: MockOpenBao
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
        return request_compute_key(self.tls,
                                   self.public_url,
                                   user_key or PrivateKey.generate(),
                                   headers)

    def output(self) -> str:
        return captured_output(self.capfd)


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
    return write_service_state(tmp_path, ServerMode.COMPUTE, tls, {'port': ports.public})


@pytest.fixture
def mock_keycloak_token_introspection(
        tls: Annotated[TlsMaterial, pytest.fixture]) -> Iterator[MockKeycloakTokenIntrospection]:
    keycloak = MockKeycloakTokenIntrospection(tls)
    keycloak.start()
    yield keycloak
    keycloak.close()


@pytest.fixture
def mock_openbao(tls: Annotated[TlsMaterial, pytest.fixture]) -> Iterator[MockOpenBao]:
    openbao = MockOpenBao(tls)
    openbao.provision_keycloak_secret({'client_secret': CLIENT_SECRET})
    openbao.start()
    yield openbao
    openbao.close()


@pytest.fixture
def token_file(tmp_path: Annotated[Path, pytest.fixture]) -> Path:
    path = tmp_path / 'openbao-token'
    path.write_text(SERVICE_TOKEN + '\n')
    path.chmod(0o600)
    return path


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
        mock_openbao: Annotated[MockOpenBao, pytest.fixture],
        token_file: Annotated[Path, pytest.fixture],
        pinned_certificate: Annotated[Path, pytest.fixture],
        settings_overrides: Annotated[dict[str, str], pytest.fixture]) -> dict[str, str]:
    return {
        'pulsar.host': '127.0.0.1',
        'pulsar.port': str(ports.pulsar),
        'pulsar.client_certificate_path': str(pinned_certificate),
        'openbao.address': mock_openbao.base_url,
        'openbao.ca_path': str(tls.ca),
        'openbao.token_path': str(token_file),
        'openbao.mount': MOUNT,
        'openbao.path_prefix': PATH_PREFIX,
    } | keycloak_settings(mock_keycloak_token_introspection, tls) | settings_overrides


@pytest.fixture
def settings_env(settings_values: Annotated[dict[str, str], pytest.fixture]) -> dict[str, str]:
    """The settings as C4GH_RECRYPTOR_ variables, and the passphrase from its environment source."""
    return as_environment(ServerMode.COMPUTE, settings_values) | {PASSPHRASE_VARIABLE: PASSPHRASE}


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
        mock_openbao: Annotated[MockOpenBao, pytest.fixture],
        compute_state: Annotated[Path, pytest.fixture],
        compute_settings: Annotated[ComputeSettings, pytest.fixture]) -> Iterator[ComputeListeners]:
    with bound_to_process_streams(monkeypatch), serving_compute(compute_settings):
        yield ComputeListeners(ports,
                               tls,
                               mock_keycloak_token_introspection,
                               mock_openbao,
                               compute_state,
                               capfd)


def _claim_records(compute_listeners: ComputeListeners) -> dict[str, object]:
    """The claim records; startup also writes the passphrase check record."""
    return {
        path: stored
        for path, stored in compute_listeners.openbao.kv.records.items()
        if path.startswith('claims/')
    }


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
    assert _claim_records(compute_listeners) == {}


def test_every_key_request_is_introspected_and_existing_key_is_reused(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    user_key = PrivateKey.generate()

    responses = [compute_listeners.request_compute_key(user_key) for _ in range(2)]

    assert [response.status_code for response in responses] == [200, 200]
    assert compute_listeners.keycloak.calls == 2
    key_ids = {response.json()['crypt4gh_compute_keypair_id'] for response in responses}
    assert len(key_ids) == 1


def test_first_claim_same_identity_reuse_and_different_identity_conflict(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    compute_listeners.keycloak.subjects.update({'fresh-token-a': 'user-a', 'token-b': 'user-b'})
    user_key = PrivateKey.generate()

    first = compute_listeners.request_compute_key(user_key)
    repeat = compute_listeners.request_compute_key(
        user_key, headers={'Authorization': 'Bearer fresh-token-a'})
    assert first.status_code == repeat.status_code == 200
    assert (
        first.json()['crypt4gh_compute_keypair_id'] == repeat.json()['crypt4gh_compute_keypair_id'])
    writes = compute_listeners.openbao.kv.writes
    denied = compute_listeners.request_compute_key(
        user_key, headers={'Authorization': 'Bearer token-b'})

    assert denied.status_code == 409
    assert denied.json()['detail']['code'] == 'key_claim_conflict'
    assert 'crypt4gh_compute_keypair_id' not in denied.text
    assert 'crypt4gh_compute_public_key' not in denied.text
    assert 'user-a' not in denied.text
    assert compute_listeners.openbao.kv.writes == writes
    assert compute_listeners.request_compute_key(PrivateKey.generate()).status_code == 200


def test_equivalent_public_key_encodings_reuse_the_same_claim_and_key(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    key = public_key_pem(PrivateKey.generate())

    first = request_compute_key(compute_listeners.tls, compute_listeners.public_url, key)
    second = request_compute_key(compute_listeners.tls,
                                 compute_listeners.public_url,
                                 key.replace('\n', '\r\n'))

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
    response = request_compute_key(compute_listeners.tls, compute_listeners.public_url, invalid_key)

    assert 400 <= response.status_code < 500
    assert 'crypt4gh_compute_public_key' not in response.text
    assert _claim_records(compute_listeners) == {}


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
    compute_listeners.keycloak.claim_overrides = claim
    response = compute_listeners.request_compute_key()
    assert response.status_code == 401
    assert 'crypt4gh_compute_public_key' not in response.text
    assert _claim_records(compute_listeners) == {}


@pytest.mark.parametrize('failure', ['sealed', 'denied', 'lost response'])
def test_openbao_failure_fails_closed_without_disclosure_or_local_state(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        token_file: Annotated[Path, pytest.fixture],
        failure: str) -> None:
    info = compute_listeners.request_compute_key().json()
    before = file_contents(compute_listeners.state)
    if failure == 'sealed':
        compute_listeners.openbao.sealed = True
    elif failure == 'denied':
        token_file.write_text('revoked-token')
    else:
        compute_listeners.openbao.drop_next_write_response = True

    issued = compute_listeners.request_compute_key()
    with compute_listeners.pulsar_client() as client:
        lookup = client.post(
            f'{compute_listeners.pulsar_url}/recrypt_header_to_user_key',
            json={
                'crypt4gh_header': base64.b64encode(b'header').decode(),
                'crypt4gh_compute_keypair_id': info['crypt4gh_compute_keypair_id']
            })

    if failure == 'lost response':
        # The claim committed despite the lost response; a fresh read confirms it.
        assert issued.status_code == 200
        assert lookup.status_code == 422
    else:
        assert issued.status_code == lookup.status_code == 503
    output = issued.text + lookup.text + compute_listeners.output()
    for secret in (SERVICE_TOKEN, 'revoked-token', CLIENT_SECRET):
        assert secret not in output
    assert file_contents(compute_listeners.state) == before


def test_renewed_openbao_token_is_used_without_a_restart(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        token_file: Annotated[Path, pytest.fixture]) -> None:
    key = PrivateKey.generate()
    info = compute_listeners.request_compute_key(key).json()
    compute_listeners.openbao.tokens = {'renewed-token'}
    assert compute_listeners.request_compute_key(key).status_code == 503

    token_file.write_text('renewed-token\n')
    renewed = compute_listeners.request_compute_key(key)
    with compute_listeners.pulsar_client() as client:
        lookup = client.post(
            f'{compute_listeners.pulsar_url}/recrypt_header_to_user_key',
            json={
                'crypt4gh_header': base64.b64encode(b'header').decode(),
                'crypt4gh_compute_keypair_id': info['crypt4gh_compute_keypair_id']
            })

    assert renewed.status_code == 200
    assert renewed.json()['crypt4gh_compute_keypair_id'] == info['crypt4gh_compute_keypair_id']
    assert lookup.status_code == 422


def test_failed_compute_generation_does_not_release_a_confirmed_claim(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    from crypt4gh_recryptor_service import crypt
    compute_listeners.keycloak.subjects['token-b'] = 'user-b'
    key = PrivateKey.generate()
    run_runner = crypt._run_crypt_runner

    # The generator is bound at startup. During a key issue, only key generation runs the runner.
    async def fail_generation(*args: object, **kwargs: object) -> None:
        raise RuntimeError('synthetic generation failure')

    monkeypatch.setattr(crypt, '_run_crypt_runner', fail_generation)
    failed = compute_listeners.request_compute_key(key)
    assert failed.status_code >= 500
    monkeypatch.setattr(crypt, '_run_crypt_runner', run_runner)
    denied = compute_listeners.request_compute_key(key, headers={'Authorization': 'Bearer token-b'})
    assert denied.status_code == 409
    assert 'crypt4gh_compute_public_key' not in denied.text
    assert compute_listeners.request_compute_key(key).status_code == 200


@pytest.mark.parametrize('settings_overrides', [{
    'keys.lifetime_secs': '2', 'keys.min_remaining_secs': '1'
}])
def test_claim_survives_compute_key_renewal(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    # A pair expires 2 s (whole seconds) after it is made. After 1.5 s, less than the minimum
    # of 1 s remains, so the next request renews the pair.
    compute_listeners.keycloak.subjects['token-b'] = 'user-b'
    key = PrivateKey.generate()
    first = compute_listeners.request_compute_key(key)
    assert first.status_code == 200
    time.sleep(1.5)
    renewed = compute_listeners.request_compute_key(key)
    assert renewed.status_code == 200
    assert (first.json()['crypt4gh_compute_keypair_id']
            != renewed.json()['crypt4gh_compute_keypair_id'])
    denied = compute_listeners.request_compute_key(key, headers={'Authorization': 'Bearer token-b'})
    assert denied.status_code == 409
    assert 'crypt4gh_compute_public_key' not in denied.text


def test_legacy_key_files_are_never_read_or_written(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    state = compute_listeners.state
    legacy_id = 'cnk:legacyab'
    legacy_key_dir = state / 'compute_keys' / 'u' / '2099-01-01T00:00:00+00:00' / legacy_id
    legacy = {
        state / 'compute_keys' / 'claim_registry.json': '{}',
        state / 'compute_keys' / 'index' / 'le' / f'{legacy_id}.json':
            '{"user_public_key_hash":'
            ' "u", "expiration_date": "2099-01-01T00:00:00+00:00"}',
        legacy_key_dir / f'{legacy_id}.priv': 'synthetic legacy private key',
        state / 'user_keys' / 'u': 'synthetic legacy user key',
    }
    for path, content in legacy.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(0)
    before = _state_files_metadata(state)

    with compute_listeners.pulsar_client() as client:
        old = client.post(
            f'{compute_listeners.pulsar_url}/recrypt_header_to_user_key',
            json={
                'crypt4gh_header': base64.b64encode(b'header').decode(),
                'crypt4gh_compute_keypair_id': legacy_id
            })
    issued = compute_listeners.request_compute_key()
    compute_listeners.openbao.sealed = True
    unavailable = compute_listeners.request_compute_key()

    assert (old.status_code, issued.status_code, unavailable.status_code) == (404, 200, 503)
    assert _state_files_metadata(state) == before


def _state_files_metadata(state: Path) -> dict[Path, tuple[int, int]]:
    return {
        path.relative_to(state): (path.stat().st_mtime_ns, path.stat().st_size)
        for path in state.rglob('*')
        if path.is_file()
    }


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
    key = public_key_pem(PrivateKey.generate())
    process: subprocess.Popen[bytes] | None = None

    def request() -> httpx.Response:
        return request_compute_key(tls, f'https://127.0.0.1:{ports.public}', key)

    try:
        process = _start_compute_command(tmp_path, settings_env, subprocess.DEVNULL)
        _wait_for_public_listener(process, ports.public, tls)
        assert request().status_code == 200
        stop_process_group(process)
        mock_keycloak_token_introspection.claim_overrides['iss'] = 'https://other-realm.test'
        other_env = settings_env | as_environment(ServerMode.COMPUTE,
                                                  {'keycloak.issuer': 'https://other-realm.test'})
        process = _start_compute_command(tmp_path, other_env, subprocess.DEVNULL)
        _wait_for_public_listener(process, ports.public, tls)
        denied = request()
        assert denied.status_code == 409
        assert 'crypt4gh_compute_public_key' not in denied.text
    finally:
        if process is not None:
            stop_process_group(process)


def test_invalid_token_does_not_change_compute_key_records(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    response = compute_listeners.request_compute_key(
        headers={'Authorization': 'Bearer altered-token'})

    assert response.status_code == 401
    assert _claim_records(compute_listeners) == {}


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
def test_denied_claims_do_not_change_compute_key_records(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture],
        claim_overrides: dict[str, object]) -> None:
    compute_listeners.keycloak.claim_overrides = claim_overrides

    response = compute_listeners.request_compute_key()

    assert response.status_code == 401
    assert _claim_records(compute_listeners) == {}


def test_unreachable_keycloak_does_not_create_compute_key(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    compute_listeners.keycloak.close()

    response = compute_listeners.request_compute_key()

    assert response.status_code == 503
    assert _claim_records(compute_listeners) == {}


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
    user_key = PrivateKey.generate()
    response = compute_listeners.request_compute_key(user_key)
    assert response.status_code == 200
    key_id = response.json()['crypt4gh_compute_keypair_id']
    [record] = [
        stored.versions[-1]
        for path, stored in compute_listeners.openbao.kv.records.items()
        if path.startswith('claims/')
    ]
    private_key = record['pairs'][key_id.rsplit('.', 1)[1]]['private_key']
    marker_header = base64.b64encode(b'synthetic-sensitive-header-marker').decode()

    with compute_listeners.pulsar_client() as client:
        response = client.post(
            f'{compute_listeners.pulsar_url}/recrypt_header_to_user_key',
            json={
                'crypt4gh_header': marker_header, 'crypt4gh_compute_keypair_id': key_id
            })

    assert response.status_code == 422
    output = response.text + compute_listeners.output()
    for secret in (marker_header,
                   private_key.splitlines()[1],
                   ACCESS_TOKEN,
                   CLIENT_SECRET,
                   SERVICE_TOKEN,
                   PASSPHRASE):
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
    assert _claim_records(compute_listeners) == {}


def test_output_does_not_disclose_compute_passphrase(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    response = compute_listeners.request_compute_key()

    assert response.status_code == 200
    assert PASSPHRASE not in compute_listeners.output()


@pytest.mark.usefixtures('compute_state')
@pytest.mark.parametrize(
    'settings_overrides',
    [
        {
            'keycloak.introspection_url': f'https://client:{CLIENT_SECRET}@127.0.0.1/introspect'
        },
        {
            'openbao.address': f'https://token:{CLIENT_SECRET}@127.0.0.1:1'
        },
        {
            'openbao.token_path': '/nonexistent/openbao-token'
        },
        {
            'openbao.path_prefix': '../other'
        },
    ])
def test_startup_names_invalid_setting_without_disclosing_secrets(
        tmp_path: Annotated[Path, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture],
        settings_overrides: Annotated[dict[str, str], pytest.fixture]) -> None:
    [setting] = settings_overrides
    result = _run_compute_until_exit(tmp_path, settings_env)

    assert result.exit_code == 1
    assert 'Invalid compute configuration:' in result.error_output
    assert setting in result.error_output
    assert CLIENT_SECRET not in result.error_output


@pytest.mark.parametrize('source', ['yaml', 'environment'])
def test_local_client_secret_is_refused_rather_than_used(tmp_path: Annotated[Path, pytest.fixture],
                                                         compute_state: Annotated[Path,
                                                                                  pytest.fixture],
                                                         settings_env: Annotated[dict[str, str],
                                                                                 pytest.fixture],
                                                         source: str) -> None:
    # Only OpenBao supplies the client secret. A local value is an undeclared name.
    if source == 'yaml':
        update_yaml(compute_state, {'keycloak.client_secret': CLIENT_SECRET})
        name = 'keycloak.client_secret'
    else:
        name = environment_name(ServerMode.COMPUTE, ('keycloak', 'client_secret'))
        settings_env = settings_env | {name: CLIENT_SECRET}

    result = _run_compute_until_exit(tmp_path, settings_env)

    assert result.exit_code == 1
    assert name in result.error_output
    assert CLIENT_SECRET not in result.error_output


@pytest.mark.usefixtures('compute_state')
@pytest.mark.parametrize('openbao_state', ['unreachable', 'secret missing', 'denied'])
def test_startup_fails_closed_when_openbao_cannot_supply_the_client_secret(
        tmp_path: Annotated[Path, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture],
        mock_openbao: Annotated[MockOpenBao, pytest.fixture],
        token_file: Annotated[Path, pytest.fixture],
        openbao_state: str) -> None:
    if openbao_state == 'unreachable':
        mock_openbao.close()
    elif openbao_state == 'secret missing':
        mock_openbao.provision_keycloak_secret({})
    else:
        token_file.write_text('revoked-token')

    result = _run_compute_until_exit(tmp_path, settings_env)

    assert result.exit_code == 1
    assert ('Compute startup failed: Unable to read the Keycloak client secret from OpenBao'
            in result.error_output)
    for secret in (SERVICE_TOKEN, 'revoked-token', CLIENT_SECRET):
        assert secret not in result.error_output


@pytest.mark.usefixtures('compute_state')
def test_startup_stops_when_the_passphrase_does_not_unlock_the_check_record(
        tmp_path: Annotated[Path, pytest.fixture],
        settings_env: Annotated[dict[str, str], pytest.fixture],
        mock_openbao: Annotated[MockOpenBao, pytest.fixture]) -> None:
    asyncio.run(check_compute_passphrase(mock_openbao.kv, 'non-secret-earlier-passphrase'))
    record = mock_openbao.kv.latest(CHECK_RECORD_PATH)

    result = _run_compute_until_exit(tmp_path, settings_env)

    assert result.exit_code == 1
    assert ('Compute startup failed: The compute passphrase does not unlock the passphrase '
            'check record in OpenBao' in result.error_output)
    for secret in (PASSPHRASE, 'non-secret-earlier-passphrase', CLIENT_SECRET):
        assert secret not in result.error_output
    assert mock_openbao.kv.latest(CHECK_RECORD_PATH) == record


def test_first_startup_creates_the_passphrase_check_record(
        compute_listeners: Annotated[ComputeListeners, pytest.fixture]) -> None:
    record = compute_listeners.openbao.kv.latest(CHECK_RECORD_PATH)

    assert record['private_key'].startswith('-----BEGIN CRYPT4GH PRIVATE KEY-----')
    assert compute_listeners.request_compute_key().status_code == 200


def _close_openbao(openbao: MockOpenBao) -> None:
    openbao.close()


def _record_an_earlier_passphrase(openbao: MockOpenBao) -> None:
    asyncio.run(check_compute_passphrase(openbao.kv, 'non-secret-earlier-passphrase'))


@pytest.mark.parametrize('break_openbao, expected',
                         [
                             pytest.param(
                                 _close_openbao,
                                 'Unable to read the Keycloak client secret from OpenBao',
                                 id='unreachable'),
                             pytest.param(
                                 _record_an_earlier_passphrase,
                                 'does not unlock the passphrase check record',
                                 id='wrong passphrase'),
                         ])
def test_openbao_failure_stops_compute_before_tls_setup(tmp_path: Annotated[Path, pytest.fixture],
                                                        settings_env: Annotated[dict[str, str],
                                                                                pytest.fixture],
                                                        mock_openbao: Annotated[MockOpenBao,
                                                                                pytest.fixture],
                                                        break_openbao: Callable[[MockOpenBao],
                                                                                None],
                                                        expected: str) -> None:
    # The real command, without settings files or certificates.
    break_openbao(mock_openbao)

    exit_code, output = run_service_command('compute', tmp_path, settings_env)

    assert exit_code == 1
    assert expected in output
    assert mkcert_calls(tmp_path) == []
    assert not list((tmp_path / 'c4gh_recryptor_compute' / 'certs').glob('*.pem'))


def test_tls_setup_runs_after_the_openbao_checks_and_before_the_listeners_are_built(
        compute_settings: Annotated[ComputeSettings, pytest.fixture],
        mock_openbao: Annotated[MockOpenBao, pytest.fixture]) -> None:
    events: list[str] = []
    certificate = compute_settings.cert_path
    saved = certificate.read_bytes()
    certificate.unlink()

    def prepare_tls() -> None:
        events.append('tls')
        assert CHECK_RECORD_PATH in mock_openbao.kv.records
        certificate.write_bytes(saved)

    async def start() -> None:
        async with compute_server.compute_servers(compute_settings, PASSPHRASE, prepare_tls):
            events.append('servers')

    asyncio.run(start())
    mock_openbao.close()
    with pytest.raises(compute_server.ComputeStartupError):
        asyncio.run(start())

    assert events == ['tls', 'servers']


def test_startup_stops_when_tls_setup_leaves_no_certificate(
        compute_settings: Annotated[ComputeSettings, pytest.fixture]) -> None:
    compute_settings.cert_path.unlink()

    async def start() -> None:
        async with compute_server.compute_servers(compute_settings, PASSPHRASE, lambda: None):
            pytest.fail('the listeners were built')

    with pytest.raises(compute_server.ComputeStartupError, match='TLS files are missing'):
        asyncio.run(start())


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
