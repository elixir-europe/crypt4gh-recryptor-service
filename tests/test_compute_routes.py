"""Compute route contracts with the OpenBao-backed store; no route writes a request file.

The store uses InMemoryKv (see openbao_double) and a controlled clock. Authentication and
TLS are exercised in test_compute_auth and test_compute_listeners; these tests isolate the
route behaviour. Tests that replace the Crypt4GH command say so.
"""

import asyncio
from datetime import datetime, timedelta
from functools import partial
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Annotated, Any, Iterator, NamedTuple, NoReturn

import crypt4gh.keys
from crypt4gh_recryptor_service import compute_server
from crypt4gh_recryptor_service.compute import ComputeKeys
import crypt4gh_recryptor_service.compute as compute_module
from crypt4gh_recryptor_service.compute_store import claim_record_path, Claimant, ComputeStore
from crypt4gh_recryptor_service.config import ServerMode, setup_files, VERSION
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair_material
from crypt4gh_recryptor_service.crypt_runner import generate_keypair_material
from crypt4gh_recryptor_service.key_text import KeypairMaterial
from crypt4gh_recryptor_service.secret_sources import (passphrase_variable,
                                                       require_compute_passphrase)
from fastapi.testclient import TestClient
import httpx
from nacl.public import PrivateKey
import pytest

from compute_harness import Clock, in_process_apps, in_process_transport, KEY_POLICY
from crypt4gh_test_data import (encode_header,
                                header_for,
                                MALFORMED_HEADER_DETAIL,
                                NON_STRICT_HEADERS,
                                public_key_from_pem,
                                public_key_pem,
                                session_keys)
from observation import file_contents
from openbao_double import InMemoryKv

MIN_REMAINING_SECS = int(KEY_POLICY.minimum_remaining.total_seconds())

VALID_HEADER_BYTES = b'header-bytes'
RECRYPTED_HEADER_BYTES = b'rewritten-header'
VALID_HEADER = encode_header(VALID_HEADER_BYTES)
RECRYPTED_HEADER = encode_header(RECRYPTED_HEADER_BYTES)
PASSPHRASE = 'non-secret-test-passphrase'


class ComputeClients(NamedTuple):
    public: TestClient
    internal: TestClient
    kv: InMemoryKv
    clock: Clock
    working_dir: Path
    keys: ComputeKeys

    def post(self, path: str, **kwargs: Any) -> httpx.Response:
        client = self.public if path == '/get_compute_key_info' else self.internal
        return client.post(path, **kwargs)

    def issue(self, user_public_key: str) -> dict:
        response = self.post(
            '/get_compute_key_info', json={'crypt4gh_user_public_key': user_public_key})
        assert response.status_code == 200
        return response.json()


async def _generate_in_process() -> KeypairMaterial:
    return generate_keypair_material(PASSPHRASE, 'test')


@pytest.fixture
def client(tmp_path: Annotated[Path, pytest.fixture],
           monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> Iterator[ComputeClients]:
    monkeypatch.chdir(tmp_path)
    working_dir = setup_files(ServerMode.COMPUTE)
    kv, clock = InMemoryKv(), Clock()
    store = ComputeStore(kv, KEY_POLICY, _generate_in_process, clock)

    keys = ComputeKeys(store, PASSPHRASE)
    public_app, internal_app = in_process_apps(
        keys, SimpleNamespace(iss='https://realm.test', sub='user-a'))

    with TestClient(public_app) as public, TestClient(internal_app) as internal:
        yield ComputeClients(public, internal, kv, clock, working_dir, keys)


@pytest.fixture
def user_public_key() -> str:
    return public_key_pem(PrivateKey.generate())


@pytest.fixture
def job_public_key() -> str:
    return public_key_pem(PrivateKey.generate())


Recryption = tuple[bytes, KeypairMaterial, str]


@pytest.fixture
def recryptions(client: Annotated['ComputeClients', pytest.fixture],
                monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> list[Recryption]:
    """Replace the Crypt4GH command; record what the route gives it and check for files."""
    calls: list[Recryption] = []
    before = file_contents(client.working_dir)

    async def record_recryption(header: bytes,
                                compute_keypair: KeypairMaterial,
                                encryption_public_key: str,
                                passphrase: str) -> bytes:
        assert file_contents(client.working_dir) == before
        assert passphrase == PASSPHRASE
        calls.append((header, compute_keypair, encryption_public_key))
        return RECRYPTED_HEADER_BYTES

    monkeypatch.setattr(compute_module,
                        'crypt4gh_recrypt_header_with_key_material',
                        record_recryption)
    return calls


def _job_request(key_id: str, job_public_key: str, header: str = VALID_HEADER) -> dict:
    return {
        'crypt4gh_header': header,
        'crypt4gh_compute_keypair_id': key_id,
        'crypt4gh_job_public_key': job_public_key,
    }


def _user_request(key_id: str, header: str = VALID_HEADER) -> dict:
    return {'crypt4gh_header': header, 'crypt4gh_compute_keypair_id': key_id}


def test_internal_app_recrypts_without_a_passphrase_in_its_state() -> None:
    # The passphrase comes with the compute keys, not from the application state.
    keys = ComputeKeys(ComputeStore(InMemoryKv(), KEY_POLICY, _generate_in_process), PASSPHRASE)
    user_key = PrivateKey.generate()
    issued = asyncio.run(
        keys.store.issue(
            public_key_pem(user_key), Claimant(issuer='https://issuer.test', subject='user')))
    session_key = os.urandom(32)
    app = compute_server.internal_app(keys)

    assert not hasattr(app.state, 'private_key_passphrase')
    with TestClient(app) as test_client:
        response = test_client.post(
            '/recrypt_header_to_user_key',
            json=_user_request(
                issued.key_id,
                header_for(public_key_from_pem(issued.keypair.public_key), session_key)))

    assert response.status_code == 200
    assert session_keys(response.json()['crypt4gh_header'], user_key) == [session_key]


def test_compute_key_is_reused_and_leaves_no_local_key_state(
        client: Annotated[ComputeClients, pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture]) -> None:
    before = file_contents(client.working_dir)

    first = client.issue(user_public_key)
    second = client.issue(user_public_key)

    assert first == second
    assert first['crypt4gh_compute_keypair_min_remaining_secs'] == MIN_REMAINING_SECS
    expiration = datetime.fromisoformat(first['crypt4gh_compute_keypair_expiration_date'])
    assert expiration.utcoffset() is not None
    assert file_contents(client.working_dir) == before
    assert not (client.working_dir / 'compute_keys').exists()
    assert not (client.working_dir / 'user_keys').exists()


def test_info_reports_service_name_version_and_mode(
        client: Annotated[ComputeClients, pytest.fixture]) -> None:
    response = client.public.get('/info')

    assert response.status_code == 200
    assert response.json() == {
        'name': 'crypt4gh-recryptor-service',
        'version': VERSION,
        'mode': 'compute',
    }


def test_job_recryption_contract_uses_the_issued_pair_and_job_key(
        client: Annotated[ComputeClients, pytest.fixture],
        recryptions: Annotated[list[Recryption], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture]) -> None:
    info = client.issue(user_public_key)

    response = client.post(
        '/recrypt_header_to_job_key',
        json=_job_request(info['crypt4gh_compute_keypair_id'], job_public_key))

    assert response.status_code == 200
    assert response.json() == {
        'crypt4gh_header':
            RECRYPTED_HEADER,
        'crypt4gh_compute_public_key':
            info['crypt4gh_compute_public_key'],
        'crypt4gh_compute_keypair_id':
            info['crypt4gh_compute_keypair_id'],
        'crypt4gh_compute_keypair_expiration_date':
            info['crypt4gh_compute_keypair_expiration_date'],
        'crypt4gh_compute_keypair_min_remaining_secs':
            MIN_REMAINING_SECS,
    }
    [(header, keypair, encryption_key)] = recryptions
    assert header == VALID_HEADER_BYTES
    assert keypair.public_key == info['crypt4gh_compute_public_key']
    assert encryption_key == job_public_key


def test_user_recryption_contract_encrypts_for_the_claimed_user_key(
        client: Annotated[ComputeClients, pytest.fixture],
        recryptions: Annotated[list[Recryption], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture]) -> None:
    info = client.issue(user_public_key.replace('\n', '\r\n'))

    response = client.post(
        '/recrypt_header_to_user_key', json=_user_request(info['crypt4gh_compute_keypair_id']))

    assert response.status_code == 200
    assert response.json() == {
        'crypt4gh_header':
            RECRYPTED_HEADER,
        'crypt4gh_compute_keypair_id':
            info['crypt4gh_compute_keypair_id'],
        'crypt4gh_compute_keypair_expiration_date':
            info['crypt4gh_compute_keypair_expiration_date'],
        'crypt4gh_compute_keypair_min_remaining_secs':
            MIN_REMAINING_SECS,
    }
    [(header, keypair, encryption_key)] = recryptions
    assert header == VALID_HEADER_BYTES
    assert encryption_key == user_public_key


@pytest.mark.parametrize('route', ['/recrypt_header_to_job_key', '/recrypt_header_to_user_key'])
@pytest.mark.parametrize('key_id',
                         [
                             'cnk:does-not-exist',
                             'cnk:legacy_ab12cd34',
                             'cnk:../../escape',
                             f'cnk:{"a" * 64}.{"b" * 32}',
                         ])
def test_unknown_malformed_or_legacy_id_is_404(client: Annotated[ComputeClients, pytest.fixture],
                                               job_public_key: Annotated[str, pytest.fixture],
                                               route: str,
                                               key_id: str) -> None:
    response = client.post(route, json=_job_request(key_id, job_public_key))

    assert response.status_code == 404
    assert response.json() == {'detail': 'Unknown crypt4gh_compute_keypair_id'}


@pytest.mark.parametrize('route', ['/recrypt_header_to_job_key', '/recrypt_header_to_user_key'])
def test_pair_id_missing_from_its_record_is_404(client: Annotated[ComputeClients, pytest.fixture],
                                                user_public_key: Annotated[str, pytest.fixture],
                                                job_public_key: Annotated[str, pytest.fixture],
                                                route: str) -> None:
    key_id = client.issue(user_public_key)['crypt4gh_compute_keypair_id']

    response = client.post(route, json=_job_request(key_id[:-32] + 'f' * 32, job_public_key))

    assert response.status_code == 404


def test_job_recryption_with_id_below_minimum_remaining_lifetime_is_410(
        client: Annotated[ComputeClients, pytest.fixture],
        recryptions: Annotated[list[Recryption], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture]) -> None:
    info = client.issue(user_public_key)
    expiration = datetime.fromisoformat(info['crypt4gh_compute_keypair_expiration_date'])
    client.clock.now = expiration - timedelta(seconds=59)

    response = client.post(
        '/recrypt_header_to_job_key',
        json=_job_request(info['crypt4gh_compute_keypair_id'], job_public_key))

    assert response.status_code == 410
    assert response.json() == {'detail': 'Expired crypt4gh_compute_keypair_id'}
    assert recryptions == []


def test_user_recryption_is_accepted_below_the_minimum_until_the_pair_expires(
        client: Annotated[ComputeClients, pytest.fixture],
        recryptions: Annotated[list[Recryption], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture]) -> None:
    # A job that started in time must get its outputs recrypted for the user key pair.
    info = client.issue(user_public_key)
    key_id = info['crypt4gh_compute_keypair_id']
    expiration = datetime.fromisoformat(info['crypt4gh_compute_keypair_expiration_date'])

    client.clock.now = expiration - timedelta(seconds=1)
    accepted = client.post('/recrypt_header_to_user_key', json=_user_request(key_id))
    client.clock.now = expiration
    refused = client.post('/recrypt_header_to_user_key', json=_user_request(key_id))

    assert accepted.status_code == 200
    assert accepted.json()['crypt4gh_header'] == RECRYPTED_HEADER
    assert refused.status_code == 410
    assert refused.json() == {'detail': 'Expired crypt4gh_compute_keypair_id'}
    [(_, _, encryption_key)] = recryptions
    assert encryption_key == user_public_key


@pytest.mark.parametrize('route', ['/recrypt_header_to_job_key', '/recrypt_header_to_user_key'])
def test_malformed_header_is_422(client: Annotated[ComputeClients, pytest.fixture],
                                 recryptions: Annotated[list[Recryption], pytest.fixture],
                                 user_public_key: Annotated[str, pytest.fixture],
                                 job_public_key: Annotated[str, pytest.fixture],
                                 route: str) -> None:
    key_id = client.issue(user_public_key)['crypt4gh_compute_keypair_id']

    response = client.post(route, json=_job_request(key_id, job_public_key, 'not-base64!!!'))

    assert response.status_code == 422
    assert response.json() == {'detail': MALFORMED_HEADER_DETAIL}
    assert recryptions == []


@pytest.mark.parametrize('route', ['/recrypt_header_to_job_key', '/recrypt_header_to_user_key'])
def test_validation_error_does_not_repeat_the_header(client: Annotated[ComputeClients,
                                                                       pytest.fixture],
                                                     route: str) -> None:
    # The key pair ID is missing. FastAPI's default 422 body repeats the whole request body.
    response = client.post(route, json={'crypt4gh_header': VALID_HEADER})

    assert response.status_code == 422
    assert VALID_HEADER not in response.text


@pytest.mark.parametrize('header', NON_STRICT_HEADERS.values(), ids=NON_STRICT_HEADERS)
@pytest.mark.parametrize('route', ['/recrypt_header_to_job_key', '/recrypt_header_to_user_key'])
def test_header_that_is_not_strict_base64_is_422(client: Annotated[ComputeClients, pytest.fixture],
                                                 recryptions: Annotated[list[Recryption],
                                                                        pytest.fixture],
                                                 user_public_key: Annotated[str, pytest.fixture],
                                                 job_public_key: Annotated[str, pytest.fixture],
                                                 route: str,
                                                 header: str) -> None:
    key_id = client.issue(user_public_key)['crypt4gh_compute_keypair_id']

    response = client.post(route, json=_job_request(key_id, job_public_key, header))

    assert response.status_code == 422
    assert response.json() == {'detail': MALFORMED_HEADER_DETAIL}
    assert recryptions == []


@pytest.mark.parametrize('route', ['/recrypt_header_to_job_key', '/recrypt_header_to_user_key'])
def test_unavailable_or_invalid_store_is_503_not_404(client: Annotated[ComputeClients,
                                                                       pytest.fixture],
                                                     user_public_key: Annotated[str,
                                                                                pytest.fixture],
                                                     job_public_key: Annotated[str, pytest.fixture],
                                                     route: str) -> None:
    key_id = client.issue(user_public_key)['crypt4gh_compute_keypair_id']
    path = claim_record_path(user_public_key)
    client.kv.replace_latest(path, client.kv.latest(path) | {'schema_version': 99})

    invalid = client.post(route, json=_job_request(key_id, job_public_key))
    client.kv.unavailable = True
    unavailable = client.post(route, json=_job_request(key_id, job_public_key))
    issue = client.post('/get_compute_key_info', json={'crypt4gh_user_public_key': user_public_key})

    for response in (invalid, unavailable, issue):
        assert response.status_code == 503
        assert response.json() == {'detail': 'Compute key store unavailable'}


def test_accepted_recryption_finishes_with_its_pair_while_the_old_id_expires_and_rotates(
        client: Annotated[ComputeClients, pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    # Replace the command with one that holds the accepted request in flight.
    info = client.issue(user_public_key)
    old_id = info['crypt4gh_compute_keypair_id']
    expiration = datetime.fromisoformat(info['crypt4gh_compute_keypair_expiration_date'])
    client.clock.now = expiration - timedelta(seconds=60)

    async def exercise() -> None:
        accepted, release = asyncio.Event(), asyncio.Event()
        used: list[KeypairMaterial] = []

        async def hold(header: bytes, compute_keypair: KeypairMaterial, *args: Any,
                       **kwargs: Any) -> bytes:
            used.append(compute_keypair)
            accepted.set()
            await release.wait()
            return RECRYPTED_HEADER_BYTES

        monkeypatch.setattr(compute_module, 'crypt4gh_recrypt_header_with_key_material', hold)
        transport = in_process_transport(client.internal.app, client.keys)
        async with httpx.AsyncClient(transport=transport, base_url='http://test') as internal:
            in_flight = asyncio.create_task(
                internal.post(
                    '/recrypt_header_to_job_key', json=_job_request(old_id, job_public_key)))
            await asyncio.wait_for(accepted.wait(), timeout=5)
            client.clock.now += timedelta(seconds=1)
            rotated = await asyncio.to_thread(client.issue, user_public_key)
            late = await internal.post(
                '/recrypt_header_to_job_key', json=_job_request(old_id, job_public_key))
            release.set()
            finished = await asyncio.wait_for(in_flight, timeout=5)

        assert rotated['crypt4gh_compute_keypair_id'] != old_id
        assert late.status_code == 410
        assert finished.status_code == 200
        assert finished.json()['crypt4gh_compute_keypair_id'] == old_id
        assert used[0].public_key == info['crypt4gh_compute_public_key']

    asyncio.run(exercise())


@pytest.mark.parametrize('cancel', [False, True])
def test_failed_or_cancelled_job_recryption_leaves_no_file(
        client: Annotated[ComputeClients, pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        cancel: bool) -> None:
    key_id = client.issue(user_public_key)['crypt4gh_compute_keypair_id']
    before = file_contents(client.working_dir)

    async def exercise() -> None:
        started = asyncio.Event()

        # Control command failure and cancellation.
        async def failing_command(*args: Any, **kwargs: Any) -> NoReturn:
            started.set()
            if cancel:
                await asyncio.Event().wait()
            raise RuntimeError('command failed')

        monkeypatch.setattr(compute_module,
                            'crypt4gh_recrypt_header_with_key_material',
                            failing_command)
        transport = in_process_transport(client.internal.app, client.keys)
        async with httpx.AsyncClient(transport=transport, base_url='http://test') as async_client:
            task = asyncio.create_task(
                async_client.post(
                    '/recrypt_header_to_job_key', json=_job_request(key_id, job_public_key)))
            await asyncio.wait_for(started.wait(), timeout=5)
            if cancel:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                with pytest.raises(RuntimeError, match='command failed'):
                    await task
        assert file_contents(client.working_dir) == before

    asyncio.run(exercise())


def test_cancelling_real_runner_stops_the_child(
        client: Annotated[ComputeClients, pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture],
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    # Replace the runner program with a blocking child; keep the process and route lifecycles.
    info = client.issue(user_public_key)
    key_id = info['crypt4gh_compute_keypair_id']
    private_key = client.kv.latest(claim_record_path(user_public_key))['pairs'][key_id.rsplit(
        '.', 1)[1]]['private_key']
    ready = tmp_path / 'child-ready'
    original_exec = asyncio.create_subprocess_exec

    async def exercise() -> None:
        processes: list[asyncio.subprocess.Process] = []
        launched = asyncio.Event()

        async def launch_child(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
            assert private_key not in repr(args) + repr(kwargs.get('env'))
            script = ('import pathlib,sys,time; '
                      'sys.stdin.read(); '
                      'pathlib.Path(sys.argv[1]).write_bytes(b"child-ready"); '
                      'time.sleep(60)')
            process = await original_exec(sys.executable, '-c', script, str(ready), **kwargs)
            processes.append(process)
            launched.set()
            return process

        monkeypatch.setattr(asyncio, 'create_subprocess_exec', launch_child)
        transport = in_process_transport(client.internal.app, client.keys)
        async with httpx.AsyncClient(transport=transport, base_url='http://test') as async_client:
            task = asyncio.create_task(
                async_client.post(
                    '/recrypt_header_to_job_key', json=_job_request(key_id, job_public_key)))
            try:
                await asyncio.wait_for(launched.wait(), timeout=5)

                async def wait_for_child() -> None:
                    while not ready.exists():
                        await asyncio.sleep(0.01)

                await asyncio.wait_for(wait_for_child(), timeout=5)
                assert processes[0].returncode is None
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                assert processes[0].returncode is not None
                assert await asyncio.wait_for(processes[0].wait(), timeout=5) != 0
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                for process in processes:
                    if process.returncode is None:
                        process.kill()
                    await process.wait()

    asyncio.run(exercise())


def test_recryption_command_failure_propagates_as_server_error(
        client: Annotated[ComputeClients, pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    key_id = client.issue(user_public_key)['crypt4gh_compute_keypair_id']

    async def _boom(*_args: Any, **_kwargs: Any) -> NoReturn:
        raise RuntimeError('boom')

    monkeypatch.setattr(compute_module, 'crypt4gh_recrypt_header_with_key_material', _boom)

    with pytest.raises(RuntimeError):
        client.post('/recrypt_header_to_job_key', json=_job_request(key_id, job_public_key))


@pytest.mark.parametrize('source', ['environment', 'file'])
def test_real_compute_keys_work_with_an_unattended_passphrase_source(
        client: Annotated[ComputeClients, pytest.fixture],
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        source: str) -> None:
    secret = f'non-secret-compute-passphrase-from-{source}'
    passphrase_file = None
    variable = passphrase_variable(ServerMode.COMPUTE)
    if source == 'environment':
        monkeypatch.setenv(variable, secret)
    else:
        monkeypatch.delenv(variable, raising=False)
        passphrase_file = tmp_path / 'compute-passphrase'
        passphrase_file.write_text(secret + '\n')
    passphrase = require_compute_passphrase(passphrase_file).value
    store = ComputeStore(client.kv,
                         KEY_POLICY,
                         partial(crypt4gh_generate_keypair_material, passphrase, 'test'),
                         client.clock)
    for test_client in (client.public, client.internal):
        test_client.app.dependency_overrides[
            compute_module.get_compute_keys] = lambda: ComputeKeys(store, passphrase)
    user, job, session_key = PrivateKey.generate(), PrivateKey.generate(), os.urandom(32)

    key_info = client.issue(public_key_pem(user))
    header = header_for(public_key_from_pem(key_info['crypt4gh_compute_public_key']), session_key)
    key_id = key_info['crypt4gh_compute_keypair_id']
    to_job = client.post(
        '/recrypt_header_to_job_key', json=_job_request(key_id, public_key_pem(job), header))
    to_user = client.post('/recrypt_header_to_user_key', json=_user_request(key_id, header))

    assert to_job.status_code == 200 and to_user.status_code == 200
    assert session_keys(to_job.json()['crypt4gh_header'], job) == [session_key]
    assert session_keys(to_user.json()['crypt4gh_header'], user) == [session_key]
    pair = client.kv.latest(claim_record_path(public_key_pem(user)))['pairs'][key_id.rsplit('.',
                                                                                            1)[1]]
    private_key_file = tmp_path / 'stored-compute-key'
    private_key_file.write_text(pair['private_key'])
    crypt4gh.keys.get_private_key(private_key_file, lambda: secret)
