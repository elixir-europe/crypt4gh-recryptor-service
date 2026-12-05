import asyncio
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import sys
import traceback
from types import SimpleNamespace
from typing import Annotated, Any, Awaitable, Callable, Iterator, NamedTuple, NoReturn

import crypt4gh.keys
import crypt4gh_recryptor_service.compute as compute_module
from crypt4gh_recryptor_service.compute_auth import require_compute_token
from crypt4gh_recryptor_service.config import (ComputeSettings,
                                               get_compute_settings,
                                               ServerMode,
                                               setup_files,
                                               VERSION)
import crypt4gh_recryptor_service.crypt as crypt_module
from crypt4gh_recryptor_service.passphrase import (get_private_key_passphrase,
                                                   require_configured_passphrase)
from crypt4gh_recryptor_service.storage import ComputeKeyPairIndexFile
from crypt4gh_recryptor_service.util import ensure_dirs
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import httpx
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import (encode_header,
                                header_for,
                                MALFORMED_HEADER_DETAIL,
                                public_key_from_pem,
                                public_key_pem,
                                session_keys)

FIXTURE_PASSPHRASE = 'non-secret-compute-route-passphrase'
VALID_HEADER_BYTES = b'header-bytes'
RECRYPTED_HEADER_BYTES = b'rewritten-header'
VALID_HEADER = encode_header(VALID_HEADER_BYTES)
RECRYPTED_HEADER = encode_header(RECRYPTED_HEADER_BYTES)

RecryptionObserver = Callable[[bytes, Path, Path], Awaitable[None]]


def _compute_key_index_path(settings: ComputeSettings, key_id: str) -> Path:
    key_id_suffix = key_id.split(':', 1)[1] if ':' in key_id else key_id
    shard = key_id_suffix[:2] if len(key_id_suffix) >= 2 else (key_id_suffix or '__')
    return settings.compute_keys_dir.joinpath('index', shard, f'{key_id}.json')


def _create_expired_keypair(settings: ComputeSettings, user_public_key: str, key_id: str) -> None:
    user_hash = sha256(user_public_key.encode('utf8')).hexdigest()
    user_key_path = settings.user_keys_dir.joinpath(user_hash)
    user_key_path.write_text(user_public_key)

    expired_at = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(timespec='seconds')
    key_dir = settings.compute_keys_dir.joinpath(user_hash, expired_at, key_id)
    ensure_dirs(key_dir)
    key_dir.joinpath(f'{key_id}.pub').write_text('expired-public-key')
    key_dir.joinpath(f'{key_id}.priv').write_text('expired-private-key')


def _issue_compute_key(client: 'ComputeClients', user_public_key: str) -> dict:
    response = client.post(
        '/get_compute_key_info',
        json={'crypt4gh_user_public_key': user_public_key},
    )
    assert response.status_code == 200
    return response.json()


@pytest.fixture(autouse=True)
def fake_generate_keypair(monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    async def _fake_generate_keypair(
        private_key_path: Path,
        public_key_path: Path,
        _passphrase: str,
        _comment: str,
        verbose: bool = False,
    ) -> None:
        private_key_path.write_text('compute-private-key')
        public_key_path.write_text('compute-public-key')
        if verbose:
            pass

    monkeypatch.setattr(compute_module, 'crypt4gh_generate_keypair', _fake_generate_keypair)


def stub_recryption(monkeypatch: pytest.MonkeyPatch,
                    observe: RecryptionObserver | None = None) -> None:
    """Replace the recryption command; it calls observe, then returns RECRYPTED_HEADER_BYTES."""
    async def recrypt(header: bytes,
                      decryption_key_path: Path,
                      encryption_key_path: Path,
                      **_options: Any) -> bytes:
        if observe is not None:
            await observe(header, decryption_key_path, encryption_key_path)
        return RECRYPTED_HEADER_BYTES

    monkeypatch.setattr(compute_module, 'crypt4gh_recrypt_header', recrypt)


@pytest.fixture
def fake_recrypt_header(monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    stub_recryption(monkeypatch)


class ComputeClients(NamedTuple):
    public: TestClient
    internal: TestClient

    def post(self, path: str, **kwargs: Any) -> httpx.Response:
        client = self.public if path == '/get_compute_key_info' else self.internal
        return client.post(path, **kwargs)


@pytest.fixture
def configured_client(
    tmp_path: Annotated[Path, pytest.fixture],
    monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
) -> Iterator[tuple[ComputeClients, ComputeSettings]]:
    monkeypatch.chdir(tmp_path)
    setup_files(ServerMode.COMPUTE)
    settings = ComputeSettings()
    for path in (settings.user_keys_dir, settings.compute_keys_dir, settings.headers_dir):
        ensure_dirs(path)

    public_app, internal_app = FastAPI(), FastAPI()
    public_app.include_router(compute_module.public_router)
    internal_app.include_router(compute_module.internal_router)
    for app in (public_app, internal_app):
        app.dependency_overrides[get_compute_settings] = lambda: settings
        app.state.private_key_passphrase = FIXTURE_PASSPHRASE
    # Authentication and TLS are exercised in test_compute_auth and
    # test_compute_listeners; these tests isolate the existing route behavior.
    public_app.dependency_overrides[require_compute_token] = lambda: SimpleNamespace(
        iss='https://realm.test', sub='user-a')

    with TestClient(public_app) as public, TestClient(internal_app) as internal:
        yield ComputeClients(public, internal), settings


@pytest.fixture
def user_public_key() -> str:
    return public_key_pem(PrivateKey.generate())


@pytest.fixture
def job_public_key() -> str:
    return '-----BEGIN CRYPT4GH PUBLIC KEY-----\njob-key\n-----END CRYPT4GH PUBLIC KEY-----'


def test_get_compute_key_info_reuses_keypair_and_persists_hashed_user_key(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, settings = configured_client

    first = _issue_compute_key(client, user_public_key)
    second = _issue_compute_key(client, user_public_key)

    assert first['crypt4gh_compute_keypair_id'] == second['crypt4gh_compute_keypair_id']
    assert first['crypt4gh_compute_keypair_expiration_date'] == second[
        'crypt4gh_compute_keypair_expiration_date']

    user_hash = sha256(user_public_key.encode('utf8')).hexdigest()
    assert settings.user_keys_dir.joinpath(user_hash).exists()
    assert settings.compute_keys_dir.joinpath(user_hash).exists()


def test_get_compute_key_info_persists_key_id_index(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture]) -> None:
    client, settings = configured_client

    key_info = _issue_compute_key(client, user_public_key)
    key_id = key_info['crypt4gh_compute_keypair_id']
    index_path = _compute_key_index_path(settings, key_id)
    user_hash = sha256(user_public_key.encode('utf8')).hexdigest()

    assert index_path.exists()
    assert json.loads(index_path.read_text()) == {
        'user_public_key_hash': user_hash,
        'expiration_date': key_info['crypt4gh_compute_keypair_expiration_date'],
    }


def test_job_recryption_removes_request_files_but_keeps_compute_key_state(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    # Control the command so the test can inspect the real staging files before cleanup.
    client, settings = configured_client
    key_info = _issue_compute_key(client, user_public_key)
    key_id = key_info['crypt4gh_compute_keypair_id']
    staged_paths: list[Path] = []

    async def inspect_staging(in_header: bytes,
                              decryption_key_path: Path,
                              encryption_key_path: Path) -> None:
        assert in_header == VALID_HEADER_BYTES
        assert encryption_key_path.is_file()
        assert decryption_key_path.is_file()
        staged_paths.append(encryption_key_path)

    stub_recryption(monkeypatch, inspect_staging)
    response = client.post(
        '/recrypt_header_to_job_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_id,
            'crypt4gh_job_public_key': job_public_key,
        })

    assert response.status_code == 200
    assert response.json()['crypt4gh_header'] == RECRYPTED_HEADER
    assert len(staged_paths) == 1 and not staged_paths[0].exists()
    assert _compute_key_index_path(settings, key_id).is_file()


def test_overlapping_job_requests_have_independent_private_staging(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    # Control command timing while retaining real request files and cleanup.
    client, settings = configured_client
    key_id = _issue_compute_key(client, user_public_key)['crypt4gh_compute_keypair_id']

    async def exercise() -> None:
        started = asyncio.Event()
        releases = [asyncio.Event(), asyncio.Event()]
        directories: list[Path] = []

        async def hold_command(in_header: bytes,
                               decryption_key_path: Path,
                               encryption_key_path: Path) -> None:
            index = len(directories)
            directory = encryption_key_path.parent
            assert directory.stat().st_mode & 0o777 == 0o700
            assert encryption_key_path.is_file()
            directories.append(directory)
            if len(directories) == 2:
                started.set()
            await releases[index].wait()
            assert encryption_key_path.is_file()

        stub_recryption(monkeypatch, hold_command)
        payload = {
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_id,
            'crypt4gh_job_public_key': job_public_key
        }
        transport = httpx.ASGITransport(app=client.internal.app)
        async with httpx.AsyncClient(transport=transport, base_url='http://test') as async_client:
            tasks = [
                asyncio.create_task(async_client.post('/recrypt_header_to_job_key', json=payload))
                for _ in range(2)
            ]
            try:
                await asyncio.wait_for(started.wait(), timeout=5)
                assert directories[0] != directories[1]
                releases[0].set()
                assert (await tasks[0]).status_code == 200
                assert not directories[0].exists()
                assert directories[1].is_dir()
                releases[1].set()
                assert (await tasks[1]).status_code == 200
                assert not directories[1].exists()
                assert _compute_key_index_path(settings, key_id).is_file()
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(exercise())


def test_user_key_recryption_stages_no_request_files_and_keeps_key_state(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    client, settings = configured_client
    key_id = _issue_compute_key(client, user_public_key)['crypt4gh_compute_keypair_id']
    staged_during_command: list[Path] = []

    # Control the command to inspect request staging while the command runs.
    async def inspect_staging(in_header: bytes,
                              decryption_key_path: Path,
                              encryption_key_path: Path) -> None:
        assert in_header == VALID_HEADER_BYTES
        assert decryption_key_path.is_file() and encryption_key_path.is_file()
        staged_during_command.extend(settings.headers_dir.rglob('*'))

    stub_recryption(monkeypatch, inspect_staging)
    response = client.post(
        '/recrypt_header_to_user_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_id,
        })
    assert response.status_code == 200
    assert response.json()['crypt4gh_header'] == RECRYPTED_HEADER
    assert staged_during_command == []
    assert _compute_key_index_path(settings, key_id).is_file()
    assert (settings.user_keys_dir / sha256(user_public_key.encode()).hexdigest()).is_file()


def test_cleanup_failure_does_not_expose_sensitive_details(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    # Control the command and removal failure while retaining real staging files.
    client, _settings = configured_client
    key_id = _issue_compute_key(client, user_public_key)['crypt4gh_compute_keypair_id']
    staged: list[Path] = []
    original_rmtree = shutil.rmtree

    async def record_staging(header: bytes, private: Path, public: Path) -> None:
        staged.append(public)

    def fail_removal(path: Any, *args: Any, **kwargs: Any) -> None:
        if staged and Path(path) == staged[0].parent:
            raise OSError('sensitive-cleanup-marker')
        original_rmtree(path, *args, **kwargs)

    stub_recryption(monkeypatch, record_staging)
    try:
        with monkeypatch.context() as patch:
            patch.setattr(shutil, 'rmtree', fail_removal)
            with pytest.raises(RuntimeError) as error:
                client.post(
                    '/recrypt_header_to_job_key',
                    json={
                        'crypt4gh_header': VALID_HEADER,
                        'crypt4gh_compute_keypair_id': key_id,
                        'crypt4gh_job_public_key': job_public_key,
                    })
        assert len(staged) == 1 and staged[0].is_file()
        rendered = ''.join(traceback.format_exception(error.value))
        assert 'cleanup' in rendered.lower()
        assert 'sensitive-cleanup-marker' not in rendered
    finally:
        if staged and staged[0].parent.exists():
            original_rmtree(staged[0].parent)


@pytest.mark.parametrize('cancel', [False, True])
def test_failed_or_cancelled_job_recryption_cleans_only_its_files(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        cancel: bool) -> None:
    client, settings = configured_client
    key_id = _issue_compute_key(client, user_public_key)['crypt4gh_compute_keypair_id']

    async def exercise() -> None:
        started = asyncio.Event()
        staged: list[Path] = []

        # Control command failure and cancellation; the route owns real files.
        async def failing_command(header: bytes, private: Path, public: Path) -> None:
            staged.append(public)
            assert public.is_file()
            started.set()
            if cancel:
                await asyncio.Event().wait()
            raise RuntimeError('command failed')

        stub_recryption(monkeypatch, failing_command)
        transport = httpx.ASGITransport(app=client.internal.app)
        async with httpx.AsyncClient(transport=transport, base_url='http://test') as async_client:
            task = asyncio.create_task(
                async_client.post(
                    '/recrypt_header_to_job_key',
                    json={
                        'crypt4gh_header': VALID_HEADER,
                        'crypt4gh_compute_keypair_id': key_id,
                        'crypt4gh_job_public_key': job_public_key,
                    }))
            await asyncio.wait_for(started.wait(), timeout=5)
            if cancel:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                with pytest.raises(RuntimeError, match='command failed'):
                    await task
        assert len(staged) == 1 and not staged[0].exists()
        assert _compute_key_index_path(settings, key_id).is_file()

    asyncio.run(exercise())


def test_cancelling_real_runner_stops_child_before_removing_staging(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        job_public_key: Annotated[str, pytest.fixture],
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    # Replace the runner program with a blocking child; keep process and route lifecycles real.
    # The child signals readiness through a file outside the service working directory.
    client, settings = configured_client
    key_id = _issue_compute_key(client, user_public_key)['crypt4gh_compute_keypair_id']
    original_exec = asyncio.create_subprocess_exec
    original_rmtree = shutil.rmtree

    async def exercise() -> None:
        processes: list[asyncio.subprocess.Process] = []
        staging_dirs: list[Path] = []
        child_status_at_cleanup: list[int | None] = []
        launched = asyncio.Event()
        ready_marker = tmp_path / 'child-ready'

        async def launch_child(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
            encryption_key = Path(args[args.index('--encryption-key') + 1])
            script = ('import pathlib,sys,time; '
                      'sys.stdin.read(); '
                      'pathlib.Path(sys.argv[1]).write_bytes(b"child-ready"); '
                      'time.sleep(60)')
            process = await original_exec(sys.executable, '-c', script, str(ready_marker), **kwargs)
            processes.append(process)
            staging_dirs.append(encryption_key.parent)
            launched.set()
            return process

        monkeypatch.setattr(asyncio, 'create_subprocess_exec', launch_child)

        def observe_cleanup(path: Any, *args: Any, **kwargs: Any) -> None:
            if staging_dirs and Path(path) == staging_dirs[0]:
                child_status_at_cleanup.append(processes[0].returncode)
            original_rmtree(path, *args, **kwargs)

        monkeypatch.setattr(shutil, 'rmtree', observe_cleanup)
        transport = httpx.ASGITransport(app=client.internal.app)
        async with httpx.AsyncClient(transport=transport, base_url='http://test') as async_client:
            task = asyncio.create_task(
                async_client.post(
                    '/recrypt_header_to_job_key',
                    json={
                        'crypt4gh_header': VALID_HEADER,
                        'crypt4gh_compute_keypair_id': key_id,
                        'crypt4gh_job_public_key': job_public_key,
                    }))
            try:
                await asyncio.wait_for(launched.wait(), timeout=5)

                async def wait_for_child() -> None:
                    while not ready_marker.is_file():
                        await asyncio.sleep(0.01)

                await asyncio.wait_for(wait_for_child(), timeout=5)
                directory = staging_dirs[0]
                assert directory.is_dir() and processes[0].returncode is None
                assert not any(marker in path.read_bytes()
                               for path in settings.working_dir.rglob('*') if path.is_file()
                               for marker in (VALID_HEADER_BYTES, VALID_HEADER.encode()))
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                assert processes[0].returncode is not None
                assert await asyncio.wait_for(processes[0].wait(), timeout=5) != 0
                assert len(child_status_at_cleanup) == 1 and child_status_at_cleanup[0] is not None
                assert not directory.exists()
                assert _compute_key_index_path(settings, key_id).is_file()
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                for process in processes:
                    if process.returncode is None:
                        process.kill()
                    await process.wait()

    asyncio.run(exercise())


def test_get_compute_key_info_returns_timezone_aware_expiration(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, _settings = configured_client

    key_info = _issue_compute_key(client, user_public_key)
    expiration = datetime.fromisoformat(key_info['crypt4gh_compute_keypair_expiration_date'])

    assert expiration.tzinfo is not None
    assert expiration.utcoffset() is not None


def test_info_reports_service_name_version_and_mode(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings],
                                     pytest.fixture]) -> None:
    client, settings = configured_client

    response = client.public.get('/info')

    assert response.status_code == 200
    assert response.json() == {
        'name': 'crypt4gh-recryptor-service',
        'version': VERSION,
        'mode': settings.dev_mode,
    }


@pytest.mark.parametrize(('missing_suffix', 'remaining_suffix'), [('priv', 'pub'), ('pub', 'priv')])
def test_get_compute_key_info_fails_closed_when_only_one_key_file_exists(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
        user_public_key: Annotated[str, pytest.fixture],
        missing_suffix: str,
        remaining_suffix: str) -> None:
    # An incomplete key pair must not be served or leak its key pair id.
    client, settings = configured_client
    info = _issue_compute_key(client, user_public_key)
    key_id = info['crypt4gh_compute_keypair_id']
    missing_key = next(settings.compute_keys_dir.rglob(f'{key_id}.{missing_suffix}'))
    missing_key.unlink()
    assert missing_key.parent.joinpath(f'{key_id}.{remaining_suffix}').is_file()

    response = client.post(
        '/get_compute_key_info', json={'crypt4gh_user_public_key': user_public_key})

    assert response.status_code == 500
    assert 'crypt4gh_compute_public_key' not in response.text
    assert key_id not in response.text


def test_recrypt_header_to_user_key_backfills_key_id_index(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    fake_recrypt_header: Annotated[None, pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, settings = configured_client
    key_info = _issue_compute_key(client, user_public_key)
    key_id = key_info['crypt4gh_compute_keypair_id']
    index_path = _compute_key_index_path(settings, key_id)

    assert index_path.exists()
    index_path.unlink()
    assert not index_path.exists()

    response = client.post(
        '/recrypt_header_to_user_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_id,
        },
    )

    assert response.status_code == 200
    assert index_path.exists()


def test_recrypt_header_to_user_key_deletes_stale_index_entry(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings],
                                     pytest.fixture]) -> None:
    client, settings = configured_client
    key_id = 'cnk:stale'
    index_path = _compute_key_index_path(settings, key_id)
    ensure_dirs(index_path.parent)
    index_path.write_text(
        json.dumps({
            'user_hash': 'deadbeef',
            'expiration': '2099-01-01T00:00:00',
        }))
    assert index_path.exists()

    response = client.post(
        '/recrypt_header_to_user_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_id,
        },
    )

    assert response.status_code == 404
    assert not index_path.exists()


def test_recrypt_header_to_user_key_rejects_path_traversal_key_id(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings],
                                     pytest.fixture]) -> None:
    client, settings = configured_client
    key_id = 'cnk:../../escape'
    victim_file = settings.compute_keys_dir.joinpath('escape.json')
    victim_file.write_text('{}')
    assert victim_file.exists()

    response = client.post(
        '/recrypt_header_to_user_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_id,
        },
    )

    assert response.status_code == 404
    assert response.json() == {'detail': 'Unknown crypt4gh_compute_keypair_id'}

    assert victim_file.exists()


def test_delete_index_entry_ignores_invalid_key_id_path_traversal(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings],
                                     pytest.fixture]) -> None:
    _client, settings = configured_client
    victim_file = settings.compute_keys_dir.joinpath('escape.json')
    victim_file.write_text('{}')

    ComputeKeyPairIndexFile.delete_index_entry(settings.compute_keys_dir, 'cnk:../../escape')

    assert victim_file.exists()


def test_recrypt_header_to_job_key_returns_expected_contract(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    fake_recrypt_header: Annotated[None, pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
    job_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, _settings = configured_client
    key_info = _issue_compute_key(client, user_public_key)

    response = client.post(
        '/recrypt_header_to_job_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_info['crypt4gh_compute_keypair_id'],
            'crypt4gh_job_public_key': job_public_key,
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload['crypt4gh_header'] == RECRYPTED_HEADER
    assert payload['crypt4gh_compute_keypair_id'] == key_info['crypt4gh_compute_keypair_id']
    assert payload['crypt4gh_compute_keypair_expiration_date'] == key_info[
        'crypt4gh_compute_keypair_expiration_date']
    assert payload['crypt4gh_compute_public_key'] == key_info['crypt4gh_compute_public_key']


def test_recrypt_header_to_job_key_returns_500_when_recrypt_runtime_fails(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
    job_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, _settings = configured_client
    key_info = _issue_compute_key(client, user_public_key)

    async def _boom(*_args: Any, **_kwargs: Any) -> NoReturn:
        raise RuntimeError('boom')

    monkeypatch.setattr(compute_module, 'crypt4gh_recrypt_header', _boom)

    with pytest.raises(RuntimeError):
        client.post(
            '/recrypt_header_to_job_key',
            json={
                'crypt4gh_header': VALID_HEADER,
                'crypt4gh_compute_keypair_id': key_info['crypt4gh_compute_keypair_id'],
                'crypt4gh_job_public_key': job_public_key,
            },
        )


def test_crypt4gh_recrypt_header_maps_decode_failures_to_422(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    async def _fail_decode(*_args: Any, **_kwargs: Any) -> NoReturn:
        raise crypt_module.CryptCommandError('recrypt', 3)

    monkeypatch.setattr(crypt_module, '_run_crypt_runner', _fail_decode)

    with pytest.raises(HTTPException) as excinfo:
        asyncio.run(
            crypt_module.crypt4gh_recrypt_header(
                VALID_HEADER_BYTES,
                tmp_path.joinpath('decryption.key'),
                tmp_path.joinpath('encryption.key'),
                verbose=False,
            ))

    assert excinfo.value.status_code == 422
    assert excinfo.value.detail == MALFORMED_HEADER_DETAIL


def test_crypt4gh_recrypt_header_does_not_mask_unexpected_runtime_errors(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    async def _runtime_failure(*_args: Any, **_kwargs: Any) -> NoReturn:
        raise RuntimeError('subprocess unavailable')

    monkeypatch.setattr(crypt_module, '_run_crypt_runner', _runtime_failure)

    with pytest.raises(RuntimeError, match='subprocess unavailable'):
        asyncio.run(
            crypt_module.crypt4gh_recrypt_header(
                VALID_HEADER_BYTES,
                tmp_path.joinpath('decryption.key'),
                tmp_path.joinpath('encryption.key'),
                verbose=False,
            ))


def test_recrypt_header_to_job_key_returns_404_for_unknown_key_id(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    job_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, _settings = configured_client

    response = client.post(
        '/recrypt_header_to_job_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': 'cnk:does-not-exist',
            'crypt4gh_job_public_key': job_public_key,
        },
    )

    assert response.status_code == 404
    assert response.json() == {'detail': 'Unknown crypt4gh_compute_keypair_id'}


def test_recrypt_header_to_job_key_returns_410_for_expired_key_id(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
    job_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, settings = configured_client
    key_id = 'cnk:expired'
    _create_expired_keypair(settings, user_public_key, key_id)

    response = client.post(
        '/recrypt_header_to_job_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_id,
            'crypt4gh_job_public_key': job_public_key,
        },
    )

    assert response.status_code == 410
    assert response.json() == {'detail': 'Expired crypt4gh_compute_keypair_id'}


def test_recrypt_header_to_job_key_returns_422_for_malformed_header(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    fake_recrypt_header: Annotated[None, pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
    job_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, _settings = configured_client
    key_info = _issue_compute_key(client, user_public_key)

    response = client.post(
        '/recrypt_header_to_job_key',
        json={
            'crypt4gh_header': 'not-base64!!!',
            'crypt4gh_compute_keypair_id': key_info['crypt4gh_compute_keypair_id'],
            'crypt4gh_job_public_key': job_public_key,
        },
    )

    assert response.status_code == 422
    assert response.json() == {'detail': MALFORMED_HEADER_DETAIL}


def test_recrypt_header_to_user_key_returns_expected_contract(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    fake_recrypt_header: Annotated[None, pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, _settings = configured_client
    key_info = _issue_compute_key(client, user_public_key)

    response = client.post(
        '/recrypt_header_to_user_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_info['crypt4gh_compute_keypair_id'],
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload['crypt4gh_header'] == RECRYPTED_HEADER
    assert payload['crypt4gh_compute_keypair_id'] == key_info['crypt4gh_compute_keypair_id']
    assert payload['crypt4gh_compute_keypair_expiration_date'] == key_info[
        'crypt4gh_compute_keypair_expiration_date']


def test_recrypt_header_to_user_key_returns_404_for_unknown_key_id(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings],
                                     pytest.fixture]) -> None:
    client, _settings = configured_client

    response = client.post(
        '/recrypt_header_to_user_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': 'cnk:does-not-exist',
        },
    )

    assert response.status_code == 404
    assert response.json() == {'detail': 'Unknown crypt4gh_compute_keypair_id'}


def test_recrypt_header_to_user_key_returns_410_for_expired_key_id(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, settings = configured_client
    key_id = 'cnk:expired'
    _create_expired_keypair(settings, user_public_key, key_id)

    response = client.post(
        '/recrypt_header_to_user_key',
        json={
            'crypt4gh_header': VALID_HEADER,
            'crypt4gh_compute_keypair_id': key_id,
        },
    )

    assert response.status_code == 410
    assert response.json() == {'detail': 'Expired crypt4gh_compute_keypair_id'}


def test_recrypt_header_to_user_key_returns_422_for_malformed_header(
    configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
    fake_recrypt_header: Annotated[None, pytest.fixture],
    user_public_key: Annotated[str, pytest.fixture],
) -> None:
    client, _settings = configured_client
    key_info = _issue_compute_key(client, user_public_key)

    response = client.post(
        '/recrypt_header_to_user_key',
        json={
            'crypt4gh_header': 'not-base64!!!',
            'crypt4gh_compute_keypair_id': key_info['crypt4gh_compute_keypair_id'],
        },
    )

    assert response.status_code == 422
    assert response.json() == {'detail': MALFORMED_HEADER_DETAIL}


@pytest.mark.parametrize('source', ['environment', 'file'])
def test_real_compute_keys_work_with_an_unattended_passphrase_source(
        configured_client: Annotated[tuple[ComputeClients, ComputeSettings], pytest.fixture],
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        source: str) -> None:
    secret = f'non-secret-compute-passphrase-from-{source}'
    passphrase_file = ''
    if source == 'environment':
        monkeypatch.setenv('C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE', secret)
    else:
        monkeypatch.delenv('C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE', raising=False)
        passphrase_file = str(tmp_path / 'compute-passphrase')
        Path(passphrase_file).write_text(secret + '\n')
    passphrase = require_configured_passphrase(passphrase_file)
    client, settings = configured_client
    for test_client in client:
        test_client.app.dependency_overrides[get_private_key_passphrase] = lambda: passphrase.value
    monkeypatch.setattr(compute_module,
                        'crypt4gh_generate_keypair',
                        crypt_module.crypt4gh_generate_keypair)
    monkeypatch.setattr(compute_module,
                        'crypt4gh_recrypt_header',
                        crypt_module.crypt4gh_recrypt_header)
    user = PrivateKey.generate()
    job = PrivateKey.generate()
    session_key = os.urandom(32)

    key_info = _issue_compute_key(client, public_key_pem(user))
    compute_public = public_key_from_pem(key_info['crypt4gh_compute_public_key'])
    header = header_for(compute_public, session_key)
    key_id = key_info['crypt4gh_compute_keypair_id']
    to_job = client.post(
        '/recrypt_header_to_job_key',
        json={
            'crypt4gh_header': header,
            'crypt4gh_compute_keypair_id': key_id,
            'crypt4gh_job_public_key': public_key_pem(job),
        })
    to_user = client.post(
        '/recrypt_header_to_user_key',
        json={
            'crypt4gh_header': header, 'crypt4gh_compute_keypair_id': key_id
        })

    assert to_job.status_code == 200 and to_user.status_code == 200
    assert session_keys(to_job.json()['crypt4gh_header'], job) == [session_key]
    assert session_keys(to_user.json()['crypt4gh_header'], user) == [session_key]
    private_key_file = next(settings.compute_keys_dir.rglob(f'{key_id}.priv'))
    crypt4gh.keys.get_private_key(private_key_file, lambda: secret)
