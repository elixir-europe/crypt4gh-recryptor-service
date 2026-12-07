"""Opt-in compute tests against a real, disposable, TLS-verified OpenBao server.

These tests establish what test doubles cannot: OpenBao KV v2 check-and-set, durable storage
across restarts, TLS server verification, token authentication and the service policy. They
run the production compute listeners with a local Keycloak double (see compute_harness) and
real Crypt4GH operations. Set RUN_OPENBAO_TEST=1 to run them. They use an OpenBao container
from the pinned image, or the image that C4GH_TEST_OPENBAO_IMAGE names. C4GH_TEST_OPENBAO_BIN
selects a local `bao` binary instead. If neither Docker nor a binary is available, the tests
fail rather than skip.
"""

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from datetime import datetime
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Annotated, cast, Iterator, NamedTuple

from crypt4gh_recryptor_service.compute_store import claim_record_path, record_locator
from crypt4gh_recryptor_service.compute_server import compute_servers, ComputeStartupError
from crypt4gh_recryptor_service.config import ComputeSettings, ServerMode
from crypt4gh_recryptor_service.passphrase_check import CHECK_RECORD_PATH
from crypt4gh_recryptor_service.secret_sources import passphrase_variable
from cryptography.hazmat.primitives import serialization
import httpx
from nacl.public import PrivateKey
import pytest

from compute_harness import (keycloak_settings,
                             MockKeycloakTokenIntrospection,
                             PASSPHRASE,
                             request_compute_key,
                             serving_compute)
from crypt4gh_test_data import header_for, public_key_from_pem, public_key_pem, session_keys
from local_services import (free_port,
                            PrerequisiteError,
                            start_service_command,
                            stop_process_group,
                            tls_client)
from openbao_server import MOUNT, OpenBaoServer, PATH_PREFIX, running_openbao
from service_settings import (as_environment,
                              environment_without_settings,
                              loaded_settings,
                              write_service_state)
from tls_certificates import CertificateAuthority, TlsMaterial

pytestmark = pytest.mark.skipif(
    os.environ.get('RUN_OPENBAO_TEST') != '1', reason='set RUN_OPENBAO_TEST=1 to run')

KEYCLOAK_CLIENT_SECRET = 'non-secret-test-client-secret'


class RunningCompute(NamedTuple):
    tls: TlsMaterial
    state: Path
    public_url: str
    pulsar_url: str
    keycloak: MockKeycloakTokenIntrospection


@pytest.fixture
def openbao(tmp_path: Annotated[Path, pytest.fixture],
            tls: Annotated[TlsMaterial, pytest.fixture]) -> Iterator[OpenBaoServer]:
    try:
        with running_openbao(tmp_path / 'openbao', tls) as server:
            yield server
    except PrerequisiteError as error:
        pytest.fail(f'OpenBao: {error}', pytrace=False)


@pytest.fixture
def service_token_file(openbao: Annotated[OpenBaoServer, pytest.fixture]) -> Path:
    return openbao.provision(KEYCLOAK_CLIENT_SECRET)


@pytest.fixture
def keycloak(
        tls: Annotated[TlsMaterial, pytest.fixture]) -> Iterator[MockKeycloakTokenIntrospection]:
    server = MockKeycloakTokenIntrospection(tls)
    server.start()
    yield server
    server.close()


def openbao_settings(openbao: OpenBaoServer, token_file: Path) -> dict[str, str]:
    return {
        'openbao.address': openbao.address,
        'openbao.ca_path': str(openbao.tls.ca),
        'openbao.token_path': str(token_file),
        'openbao.mount': MOUNT,
        'openbao.path_prefix': PATH_PREFIX,
    }


@pytest.fixture
def compute(
    tmp_path: Annotated[Path, pytest.fixture],
    monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
    tls: Annotated[TlsMaterial, pytest.fixture],
    openbao: Annotated[OpenBaoServer, pytest.fixture],
    service_token_file: Annotated[Path, pytest.fixture],
    keycloak: Annotated[MockKeycloakTokenIntrospection,
                        pytest.fixture]) -> Iterator[RunningCompute]:
    public, pulsar = free_port(), free_port(openbao.port)
    state = write_service_state(tmp_path, ServerMode.COMPUTE, tls, {'port': public})
    values = {
        'pulsar.host': '127.0.0.1',
        'pulsar.port': str(pulsar),
        'pulsar.client_certificate_path': str(tls.client_certificate),
    } | keycloak_settings(keycloak, tls) | openbao_settings(openbao, service_token_file)
    with loaded_settings(tmp_path, ServerMode.COMPUTE, monkeypatch, values) as settings:
        with serving_compute(cast(ComputeSettings, settings)):
            yield RunningCompute(tls,
                                 state,
                                 f'https://127.0.0.1:{public}',
                                 f'https://127.0.0.1:{pulsar}',
                                 keycloak)


def _claim_path(user_key: PrivateKey) -> str:
    return claim_record_path(public_key_pem(user_key))


def test_issued_compute_key_is_committed_in_openbao_and_reused(
        compute: Annotated[RunningCompute, pytest.fixture],
        openbao: Annotated[OpenBaoServer, pytest.fixture]) -> None:
    user_key = PrivateKey.generate()

    first = request_compute_key(compute.tls, compute.public_url, user_key)
    repeat = request_compute_key(compute.tls, compute.public_url, user_key)

    assert first.status_code == repeat.status_code == 200
    info = first.json()
    assert repeat.json() == info
    record = openbao.read_record(_claim_path(user_key))['data']
    assert record['claimant'] == {'issuer': 'https://realm.test', 'subject': 'user-a'}
    assert record['user_public_key'] == public_key_pem(user_key)
    pair_id = record['current_pair_id']
    key_locator = record_locator(public_key_pem(user_key))
    assert info['crypt4gh_compute_keypair_id'] == f'cnk:{key_locator}.{pair_id}'
    pair = record['pairs'][pair_id]
    assert pair['public_key'] == info['crypt4gh_compute_public_key']
    assert pair['private_key'].startswith('-----BEGIN CRYPT4GH PRIVATE KEY-----')
    expiration = datetime.fromisoformat(pair['expiration'])
    assert expiration.tzinfo is not None
    assert expiration == datetime.fromisoformat(info['crypt4gh_compute_keypair_expiration_date'])
    assert not [path for path in compute.state.rglob('*') if path.suffix in ('.priv', '.pub')]


def _compute_values(tls: TlsMaterial,
                    public: int,
                    pulsar: int,
                    keycloak: MockKeycloakTokenIntrospection,
                    openbao: OpenBaoServer,
                    token_file: Path) -> dict[str, str]:
    return {
        'port': str(public),
        'pulsar.host': '127.0.0.1',
        'pulsar.port': str(pulsar),
        'pulsar.client_certificate_path': str(tls.client_certificate),
    } | keycloak_settings(keycloak, tls) | openbao_settings(openbao, token_file)


def _startup_error(tmp_path: Path,
                   monkeypatch: pytest.MonkeyPatch,
                   tls: TlsMaterial,
                   values: dict[str, str]) -> str:
    write_service_state(tmp_path, ServerMode.COMPUTE, tls, {})
    with loaded_settings(tmp_path, ServerMode.COMPUTE, monkeypatch, values) as settings:

        async def start() -> None:
            async with compute_servers(cast(ComputeSettings, settings), PASSPHRASE, lambda: None):
                pytest.fail('compute started without the Keycloak client secret')

        with pytest.raises(ComputeStartupError) as error:
            asyncio.run(start())
    return str(error.value)


def test_restart_with_another_passphrase_stops_and_keeps_the_check_record(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        openbao: Annotated[OpenBaoServer, pytest.fixture],
        service_token_file: Annotated[Path, pytest.fixture],
        keycloak: Annotated[MockKeycloakTokenIntrospection, pytest.fixture]) -> None:
    values = _compute_values(tls, free_port(), free_port(), keycloak, openbao, service_token_file)
    write_service_state(tmp_path, ServerMode.COMPUTE, tls, {})
    first_passphrase = 'non-secret-first-compute-passphrase'

    with loaded_settings(tmp_path, ServerMode.COMPUTE, monkeypatch, values) as settings:

        async def start(passphrase: str) -> None:
            async with compute_servers(cast(ComputeSettings, settings), passphrase, lambda: None):
                pass

        asyncio.run(start(first_passphrase))
        record = openbao.read_record(CHECK_RECORD_PATH)['data']
        asyncio.run(start(first_passphrase))
        with pytest.raises(ComputeStartupError) as error:
            asyncio.run(start(PASSPHRASE))

    assert 'does not unlock the passphrase check record' in str(error.value)
    for secret in (first_passphrase, PASSPHRASE, KEYCLOAK_CLIENT_SECRET):
        assert secret not in str(error.value)
    assert openbao.read_record(CHECK_RECORD_PATH)['data'] == record
    assert _metadata(openbao, CHECK_RECORD_PATH)['current_version'] == 1


@pytest.mark.parametrize('secret_state', ['missing', 'denied', 'malformed', 'untrusted_server'])
def test_startup_fails_closed_without_the_keycloak_client_secret(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        openbao: Annotated[OpenBaoServer, pytest.fixture],
        service_token_file: Annotated[Path, pytest.fixture],
        keycloak: Annotated[MockKeycloakTokenIntrospection, pytest.fixture],
        secret_state: str) -> None:
    token_file = service_token_file
    values = _compute_values(tls, free_port(), free_port(), keycloak, openbao, token_file)
    if secret_state == 'missing':
        openbao.delete_latest_version('keycloak')
    elif secret_state == 'denied':
        token_file = tmp_path / 'unprivileged-token'
        with openbao.client() as client:
            token = client.post(
                '/v1/auth/token/create', json={
                    'policies': ['default']
                }).json()['auth']['client_token']
        token_file.write_text(token)
        values['openbao.token_path'] = str(token_file)
    elif secret_state == 'malformed':
        assert openbao.write_secret('keycloak', {'other_field': 'value'}).status_code == 200
    else:
        other_ca = tmp_path / 'other-ca.pem'
        other_ca.write_bytes(CertificateAuthority().certificate.public_bytes(
            serialization.Encoding.PEM))
        values['openbao.ca_path'] = str(other_ca)

    message = _startup_error(tmp_path, monkeypatch, tls, values)

    assert message == 'Unable to read the Keycloak client secret from OpenBao'
    for secret in (KEYCLOAK_CLIENT_SECRET, token_file.read_text().strip(), openbao.root_token):
        assert secret not in message


def _service_status(openbao: OpenBaoServer,
                    token: str,
                    method: str,
                    path: str,
                    body: dict | None = None) -> int:
    with openbao.client(token) as client:
        return client.request(method, f'/v1/{path}', json=body).status_code


def test_service_policy_allows_only_claim_records_the_passphrase_check_and_the_client_secret(
        openbao: Annotated[OpenBaoServer, pytest.fixture],
        service_token_file: Annotated[Path, pytest.fixture]) -> None:
    token = service_token_file.read_text().strip()
    claims, data = f'{MOUNT}/data/{PATH_PREFIX}/claims', f'{MOUNT}/data/{PATH_PREFIX}'
    record = {'options': {'cas': 0}, 'data': {'synthetic': 'record'}}

    assert _service_status(openbao, token, 'POST', f'{claims}/{"a" * 64}', record) == 200
    assert _service_status(openbao, token, 'GET', f'{claims}/{"a" * 64}') == 200
    assert _service_status(openbao, token, 'GET', f'{MOUNT}/metadata/{PATH_PREFIX}/claims/x') == 404
    assert _service_status(openbao, token, 'GET', f'{data}/keycloak') == 200
    assert _service_status(openbao, token, 'POST', f'{data}/{CHECK_RECORD_PATH}', record) == 200
    assert _service_status(openbao, token, 'GET', f'{data}/{CHECK_RECORD_PATH}') == 200
    assert _service_status(openbao,
                           token,
                           'GET',
                           f'{MOUNT}/metadata/{PATH_PREFIX}/{CHECK_RECORD_PATH}') == 200

    denied = [
        ('POST', f'{data}/keycloak', {
            'data': {
                'client_secret': 'replaced'
            }
        }),
        ('GET', f'{MOUNT}/data/other-deployment/claims/{"a" * 64}', None),
        ('POST', f'{MOUNT}/data/other-deployment/claims/{"a" * 64}', record),
        ('GET', f'{data}/other', None),
        ('POST',
         f'{data}/{CHECK_RECORD_PATH}', {
             'options': {
                 'cas': 1
             }, 'data': {
                 'synthetic': 'replacement'
             }
         }),
        ('DELETE', f'{data}/{CHECK_RECORD_PATH}', None),
        ('DELETE', f'{MOUNT}/metadata/{PATH_PREFIX}/{CHECK_RECORD_PATH}', None),
        ('DELETE', f'{claims}/{"a" * 64}', None),
        ('POST', f'{MOUNT}/delete/{PATH_PREFIX}/claims/{"a" * 64}', {
            'versions': [1]
        }),
        ('PUT', f'{MOUNT}/destroy/{PATH_PREFIX}/claims/{"a" * 64}', {
            'versions': [1]
        }),
        ('DELETE', f'{MOUNT}/metadata/{PATH_PREFIX}/claims/{"a" * 64}', None),
        ('POST', f'{MOUNT}/metadata/{PATH_PREFIX}/claims/{"a" * 64}', {
            'max_versions': 1
        }),
        ('PUT', 'sys/policies/acl/crypt4gh-recryptor-compute', {
            'policy': 'path "*" {}'
        }),
        ('POST', f'sys/mounts/{MOUNT}/tune', {
            'description': 'changed'
        }),
    ]
    assert [(method, path, _service_status(openbao, token, method, path, body))
            for method, path, body in denied] == [(method, path, 403) for method, path, _ in denied]


def _pulsar_post(compute: RunningCompute, route: str, body: dict[str, str]) -> httpx.Response:
    with tls_client(compute.tls, compute.tls.client_certificate, compute.tls.client_key) as client:
        return client.post(f'{compute.pulsar_url}/{route}', json=body)


def test_both_recryption_routes_use_the_committed_pair(
        compute: Annotated[RunningCompute, pytest.fixture]) -> None:
    user_key, job_key, session_key = PrivateKey.generate(), PrivateKey.generate(), os.urandom(32)
    info = request_compute_key(compute.tls, compute.public_url, user_key).json()
    key_id = info['crypt4gh_compute_keypair_id']
    header = header_for(
        public_key_from_pem(info['crypt4gh_compute_public_key']), session_key, sender=user_key)

    to_job = _pulsar_post(
        compute,
        'recrypt_header_to_job_key',
        {
            'crypt4gh_header': header,
            'crypt4gh_compute_keypair_id': key_id,
            'crypt4gh_job_public_key': public_key_pem(job_key)
        })
    to_user = _pulsar_post(compute,
                           'recrypt_header_to_user_key', {
                               'crypt4gh_header': header, 'crypt4gh_compute_keypair_id': key_id
                           })

    assert to_job.status_code == to_user.status_code == 200
    assert session_keys(to_job.json()['crypt4gh_header'], job_key) == [session_key]
    assert session_keys(to_user.json()['crypt4gh_header'], user_key) == [session_key]
    assert to_job.json()['crypt4gh_compute_public_key'] == info['crypt4gh_compute_public_key']
    for unknown in ('cnk:legacy_ab12cd34', f'{key_id[:-32]}{"0" * 32}', f'{key_id}/../x'):
        response = _pulsar_post(
            compute,
            'recrypt_header_to_user_key', {
                'crypt4gh_header': header, 'crypt4gh_compute_keypair_id': unknown
            })
        assert response.status_code == 404


def _metadata(openbao: OpenBaoServer, path: str) -> dict:
    with openbao.client() as client:
        return client.get(f'/v1/{MOUNT}/metadata/{PATH_PREFIX}/{path}').json()['data']


@pytest.mark.parametrize('damage', ['deleted', 'destroyed'])
def test_deleted_or_destroyed_record_fails_closed_and_is_not_recreated(
        compute: Annotated[RunningCompute, pytest.fixture],
        openbao: Annotated[OpenBaoServer, pytest.fixture],
        damage: str) -> None:
    compute.keycloak.subjects['token-b'] = 'user-b'
    user_key = PrivateKey.generate()
    info = request_compute_key(compute.tls, compute.public_url, user_key).json()
    path = _claim_path(user_key)
    if damage == 'deleted':
        openbao.delete_latest_version(path)
    else:
        openbao.destroy_versions(path, [1, 2])
    before = _metadata(openbao, path)['current_version']

    owner = request_compute_key(compute.tls, compute.public_url, user_key)
    other = request_compute_key(
        compute.tls, compute.public_url, user_key, headers={'Authorization': 'Bearer token-b'})
    lookup = _pulsar_post(
        compute,
        'recrypt_header_to_user_key',
        {
            'crypt4gh_header': base64.b64encode(b'header').decode(),
            'crypt4gh_compute_keypair_id': info['crypt4gh_compute_keypair_id']
        })

    assert [owner.status_code, other.status_code, lookup.status_code] == [503, 503, 503]
    assert _metadata(openbao, path)['current_version'] == before


def test_known_limitation_complete_record_loss_allows_a_new_first_claim(
        compute: Annotated[RunningCompute, pytest.fixture],
        openbao: Annotated[OpenBaoServer, pytest.fixture]) -> None:
    # The README tells operators to recover from this; see "Backup, restore and loss".
    compute.keycloak.subjects['token-b'] = 'user-b'
    user_key = PrivateKey.generate()
    lost = request_compute_key(compute.tls, compute.public_url, user_key).json()
    openbao.delete_metadata(_claim_path(user_key))

    other = request_compute_key(
        compute.tls, compute.public_url, user_key, headers={'Authorization': 'Bearer token-b'})
    owner = request_compute_key(compute.tls, compute.public_url, user_key)
    lookup = _pulsar_post(
        compute,
        'recrypt_header_to_user_key',
        {
            'crypt4gh_header': base64.b64encode(b'header').decode(),
            'crypt4gh_compute_keypair_id': lost['crypt4gh_compute_keypair_id']
        })

    assert [other.status_code, owner.status_code, lookup.status_code] == [200, 409, 404]
    assert other.json()['crypt4gh_compute_keypair_id'] != lost['crypt4gh_compute_keypair_id']
    record = openbao.read_record(_claim_path(user_key))['data']
    assert record['claimant'] == {'issuer': 'https://realm.test', 'subject': 'user-b'}


def test_sealed_openbao_fails_closed_without_local_fallback(
        compute: Annotated[RunningCompute, pytest.fixture],
        openbao: Annotated[OpenBaoServer, pytest.fixture]) -> None:
    info = request_compute_key(compute.tls, compute.public_url, PrivateKey.generate()).json()
    before = _state_files(compute.state)
    openbao.seal()

    issued = request_compute_key(compute.tls, compute.public_url, PrivateKey.generate())
    lookup = _pulsar_post(
        compute,
        'recrypt_header_to_user_key',
        {
            'crypt4gh_header': base64.b64encode(b'header').decode(),
            'crypt4gh_compute_keypair_id': info['crypt4gh_compute_keypair_id']
        })

    assert issued.status_code == lookup.status_code == 503
    assert _state_files(compute.state) == before


def _state_files(state: Path) -> dict[Path, bytes]:
    return {path: path.read_bytes() for path in state.rglob('*') if path.is_file()}


class ComputeProcesses:
    """Separate compute service processes that share one working directory and OpenBao."""
    def __init__(self, tmp_path: Path, tls: TlsMaterial, values: dict[str, str]) -> None:
        self.tmp_path, self.tls, self.values = tmp_path, tls, values
        self.processes: list[subprocess.Popen[bytes]] = []
        self.urls: list[str] = []

    def start(self, count: int) -> None:
        for _ in range(count):
            public = free_port()
            ports = {'port': str(public), 'pulsar.port': str(free_port(public))}
            settings = as_environment(ServerMode.COMPUTE, self.values | ports)
            passphrase = {passphrase_variable(ServerMode.COMPUTE): PASSPHRASE}
            env = environment_without_settings() | settings | passphrase
            process = start_service_command(self.tmp_path, 'compute', env, subprocess.DEVNULL)
            self.processes.append(process)
            self.urls.append(f'https://127.0.0.1:{public}')
            _wait_until_serving(process, self.urls[-1], self.tls)

    def stop(self) -> None:
        for process in self.processes:
            stop_process_group(process)
        self.processes.clear()
        self.urls.clear()

    def race(self, requests: list[tuple[int, str, str]]) -> list[httpx.Response]:
        """Send (process index, token, public key) requests together, after a barrier."""
        barrier = threading.Barrier(len(requests))

        def send(index: int, token: str, key: str) -> httpx.Response:
            with tls_client(self.tls, timeout=30) as client:
                barrier.wait(timeout=10)
                return client.post(
                    f'{self.urls[index]}/get_compute_key_info',
                    headers={'Authorization': f'Bearer {token}'},
                    json={'crypt4gh_user_public_key': key})

        with ThreadPoolExecutor(max_workers=len(requests)) as pool:
            futures = [pool.submit(send, *request) for request in requests]
            return [future.result(timeout=60) for future in futures]


def _wait_until_serving(process: subprocess.Popen[bytes], url: str, tls: TlsMaterial) -> None:
    deadline = time.monotonic() + 30
    with tls_client(tls, timeout=0.5) as client:
        while time.monotonic() < deadline:
            assert process.poll() is None, f'compute process exited with {process.returncode}'
            with suppress(httpx.TransportError):
                if client.get(f'{url}/info').status_code == 200:
                    return
            time.sleep(0.05)
    pytest.fail('compute process did not start')


@pytest.fixture
def processes(
    tmp_path: Annotated[Path, pytest.fixture],
    tls: Annotated[TlsMaterial, pytest.fixture],
    openbao: Annotated[OpenBaoServer, pytest.fixture],
    service_token_file: Annotated[Path, pytest.fixture],
    keycloak: Annotated[MockKeycloakTokenIntrospection,
                        pytest.fixture]) -> Iterator[ComputeProcesses]:
    keycloak.subjects.update({'token-a': 'user-a', 'token-b': 'user-b'})
    write_service_state(tmp_path, ServerMode.COMPUTE, tls, {})
    values = _compute_values(tls, 0, 0, keycloak, openbao, service_token_file)
    running = ComputeProcesses(tmp_path, tls, values)
    try:
        yield running
    finally:
        running.stop()


def test_processes_racing_different_identities_leave_one_durable_claim(
        processes: Annotated[ComputeProcesses, pytest.fixture],
        openbao: Annotated[OpenBaoServer, pytest.fixture]) -> None:
    key = public_key_pem(PrivateKey.generate())
    processes.start(2)

    responses = processes.race([(0, 'token-a', key), (1, 'token-b', key)])

    assert sorted(response.status_code for response in responses) == [200, 409]
    winner, loser = ('token-a', 'token-b') if responses[0].status_code == 200 else ('token-b',
                                                                                    'token-a')
    issued = next(response.json() for response in responses if response.status_code == 200)
    processes.stop()
    openbao.restart()
    processes.start(1)
    [denied, accepted] = processes.race([(0, loser, key), (0, winner, key)])
    assert denied.status_code == 409
    assert accepted.status_code == 200
    assert accepted.json() == issued


def test_processes_racing_one_identity_agree_on_one_committed_pair(
        processes: Annotated[ComputeProcesses, pytest.fixture],
        openbao: Annotated[OpenBaoServer, pytest.fixture]) -> None:
    key = public_key_pem(PrivateKey.generate())
    processes.start(2)

    responses = processes.race([(0, 'token-a', key), (1, 'token-a', key)] * 2)

    assert [response.status_code for response in responses] == [200] * 4
    assert len({response.json()['crypt4gh_compute_keypair_id'] for response in responses}) == 1
    processes.stop()
    openbao.restart()
    processes.start(1)
    [again] = processes.race([(0, 'token-a', key)])
    assert again.json() == responses[0].json()


def test_concurrent_rotation_keeps_every_issued_pair_and_its_expiration(
        processes: Annotated[ComputeProcesses, pytest.fixture],
        openbao: Annotated[OpenBaoServer, pytest.fixture]) -> None:
    # Pairs meet the 60 s minimum for their first 2 s, so a later request rotates.
    processes.values |= {'keys.lifetime_secs': '62', 'keys.min_remaining_secs': '60'}
    user_key = PrivateKey.generate()
    key = public_key_pem(user_key)
    processes.start(2)
    [first] = processes.race([(0, 'token-a', key)])
    time.sleep(3)

    rotated = processes.race([(0, 'token-a', key), (1, 'token-a', key)] * 2)

    assert [response.status_code for response in rotated] == [200] * 4
    processes.stop()
    openbao.restart()
    record = openbao.read_record(_claim_path(user_key))['data']
    issued = [first.json()] + [response.json() for response in rotated]
    for info in issued:
        pair = record['pairs'][info['crypt4gh_compute_keypair_id'].rsplit('.', 1)[1]]
        assert pair['public_key'] == info['crypt4gh_compute_public_key']
        assert (datetime.fromisoformat(pair['expiration']) == datetime.fromisoformat(
            info['crypt4gh_compute_keypair_expiration_date']))
    assert first.json()['crypt4gh_compute_keypair_id'] not in {
        info['crypt4gh_compute_keypair_id'] for info in issued[1:]
    }
    assert record['current_pair_id'] in {
        info['crypt4gh_compute_keypair_id'].rsplit('.', 1)[1] for info in issued[1:]
    }
