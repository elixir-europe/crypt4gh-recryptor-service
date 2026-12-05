"""Recryption keeps Crypt4GH headers in memory on all three routes.

The real runner and the locked Crypt4GH dependency recrypt synthetic headers. Only the remote
compute key lookup of the user route, the sign-in and token checks, and OpenBao are replaced.
Compute keys are kept in InMemoryKv (see openbao_double).

Observation method: ExposureMonitor wraps asyncio.create_subprocess_exec. It records the arguments
and environment of each runner child. It also takes a snapshot of every file under the service
working directory and the request TMPDIR at two moments: when the child starts and when the child
exits, before the route removes its request staging. The tests search the snapshots, the child
records, captured stdout, stderr and logs, and rendered errors for header data in raw and base64
forms.

Limits: a snapshot sees only files under these roots at these moments. It does not see a file that
the child creates and removes between the two snapshots, files elsewhere, swap or crash dumps.
"""

import asyncio
import base64
from dataclasses import dataclass
from datetime import timedelta
from functools import partial
import logging
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
from typing import Annotated, Any, Iterator

import crypt4gh.keys
from crypt4gh_recryptor_service import user
import crypt4gh_recryptor_service.compute as compute_module
from crypt4gh_recryptor_service.compute_auth import require_compute_token
from crypt4gh_recryptor_service.compute_store import ComputeStore, KeyPolicy
from crypt4gh_recryptor_service.config import (ComputeSettings,
                                               get_compute_settings,
                                               get_user_settings,
                                               ServerMode,
                                               setup_files,
                                               UserSettings)
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
from crypt4gh_recryptor_service.passphrase import configured_passphrase, get_private_key_passphrase
from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import (encode_header,
                                MALFORMED_HEADER_DETAIL,
                                public_key_from_pem,
                                public_key_pem,
                                readable_session_keys,
                                sealed_header)
from openbao_double import InMemoryKv

PASSPHRASE = 'non-secret-header-memory-passphrase'
SESSION_KEY = b'header-memory-only-session-key!!'
MALFORMED_HEADER = b'header-memory-only-malformed-marker'
FOREIGN_HEADER = sealed_header(bytes(PrivateKey.generate().public_key), SESSION_KEY)


@dataclass(frozen=True)
class IssuedKey:
    keypair_id: str
    expiration_date: str
    public_key_pem: str

    @property
    def public_key(self) -> bytes:
        return public_key_from_pem(self.public_key_pem)


def recrypted_header_for(response: httpx.Response,
                         recipient: PrivateKey,
                         session_key: bytes = SESSION_KEY) -> bytes:
    """Assert that the recipient can read session_key from the response; return the header."""
    assert response.status_code == 200
    header = base64.b64decode(response.json()['crypt4gh_header'])
    assert readable_session_keys(header, recipient) == [session_key]
    return header


def assert_key_metadata(response: httpx.Response, key: IssuedKey) -> None:
    body = response.json()
    assert body['crypt4gh_compute_keypair_id'] == key.keypair_id
    assert body['crypt4gh_compute_keypair_expiration_date'] == key.expiration_date


class ExposureMonitor:
    """Records where recryption could expose header data: files, runner children and output."""
    def __init__(self,
                 roots: list[Path],
                 capsys: pytest.CaptureFixture[str],
                 caplog: pytest.LogCaptureFixture) -> None:
        self._roots = roots
        self._capsys = capsys
        self._caplog = caplog
        self._children: list[tuple[tuple[Any, ...], dict[str, str]]] = []
        self._snapshots: list[dict[Path, bytes]] = []

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        original_exec = asyncio.create_subprocess_exec

        async def observed_exec(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
            process = await original_exec(*args, **kwargs)
            self._children.append((args, kwargs['env']))
            self._take_snapshot()
            original_communicate = process.communicate

            async def communicate(input: bytes | None = None) -> tuple[bytes, bytes]:
                result = await original_communicate(input)
                self._take_snapshot()
                return result

            process.communicate = communicate  # type: ignore[method-assign]
            return process

        monkeypatch.setattr(asyncio, 'create_subprocess_exec', observed_exec)

    def assert_never_exposed(self, *values: bytes, rendered_error: str = '') -> None:
        """Assert that no observed place holds any of the values in raw or base64 form."""
        assert self._children, 'the runner was never launched'
        self._assert_no_file_holds(values)
        text_markers = [encode_header(value) for value in values]
        text_markers += [value.decode('latin-1') for value in values]
        self._assert_no_child_holds(text_markers + [PASSPHRASE])
        self._assert_not_in(self._captured_output() + rendered_error, text_markers + [PASSPHRASE])

    def _take_snapshot(self) -> None:
        files: dict[Path, bytes] = {}
        for root in self._roots:
            for path in root.rglob('*'):
                try:
                    if path.is_file():
                        files[path] = path.read_bytes()
                except FileNotFoundError:
                    pass  # Another request removed its staging during the walk.
        self._snapshots.append(files)

    def _assert_no_file_holds(self, values: tuple[bytes, ...]) -> None:
        markers = [form for value in values for form in (value, base64.b64encode(value))]
        for files in self._snapshots:
            for path, content in files.items():
                assert not any(marker in content for marker in markers), f'{path} holds a marker'

    def _assert_no_child_holds(self, markers: list[str]) -> None:
        for args, environment in self._children:
            self._assert_not_in(repr(args), markers)
            for name, value in environment.items():
                self._assert_not_in(name + value, markers)

    def _captured_output(self) -> str:
        captured = self._capsys.readouterr()
        return captured.out + captured.err + self._caplog.text

    @staticmethod
    def _assert_not_in(text: str, markers: list[str]) -> None:
        assert not any(marker in text for marker in markers)


@pytest.fixture
def exposure(tmp_path: Annotated[Path, pytest.fixture],
             monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
             capsys: Annotated[pytest.CaptureFixture[str], pytest.fixture],
             caplog: Annotated[pytest.LogCaptureFixture, pytest.fixture]) -> ExposureMonitor:
    service_dir = tmp_path / 'service'
    request_tmp = tmp_path / 'tmp'
    service_dir.mkdir()
    request_tmp.mkdir()
    monkeypatch.chdir(service_dir)
    monkeypatch.setenv('TMPDIR', str(request_tmp))
    monkeypatch.setattr(tempfile, 'tempdir', None)
    monkeypatch.setenv('C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE', PASSPHRASE)
    monkeypatch.setenv('C4GH_RECRYPTOR_DEV_MODE', 'true')
    caplog.set_level(logging.DEBUG)
    monitor = ExposureMonitor([service_dir, request_tmp], capsys, caplog)
    monitor.install(monkeypatch)
    return monitor


@pytest.fixture
def startup_passphrase(exposure: Annotated[ExposureMonitor, pytest.fixture]) -> str:
    """The passphrase as startup reads it from its environment source, once."""
    passphrase = configured_passphrase('')
    assert passphrase is not None
    return passphrase.value


class ComputeService:
    def __init__(self, public: TestClient, internal: TestClient) -> None:
        self.public = public
        self.internal = internal

    def issue_key(self, user_key: PrivateKey) -> IssuedKey:
        response = self.public.post(
            '/get_compute_key_info', json={'crypt4gh_user_public_key': public_key_pem(user_key)})
        assert response.status_code == 200
        body = response.json()
        return IssuedKey(body['crypt4gh_compute_keypair_id'],
                         body['crypt4gh_compute_keypair_expiration_date'],
                         body['crypt4gh_compute_public_key'])

    @staticmethod
    def job_request(header: bytes, key: IssuedKey, job_key: PrivateKey) -> dict[str, str]:
        return {
            'crypt4gh_header': encode_header(header),
            'crypt4gh_compute_keypair_id': key.keypair_id,
            'crypt4gh_job_public_key': public_key_pem(job_key),
        }

    def recrypt_to_job(self, header: bytes, key: IssuedKey, job_key: PrivateKey) -> httpx.Response:
        return self.internal.post(
            '/recrypt_header_to_job_key', json=self.job_request(header, key, job_key))

    def recrypt_to_user(self, header: bytes, key: IssuedKey) -> httpx.Response:
        return self.internal.post(
            '/recrypt_header_to_user_key',
            json={
                'crypt4gh_header': encode_header(header),
                'crypt4gh_compute_keypair_id': key.keypair_id
            })


@pytest.fixture
def compute(exposure: Annotated[ExposureMonitor, pytest.fixture],
            startup_passphrase: Annotated[str, pytest.fixture]) -> Iterator[ComputeService]:
    setup_files(ServerMode.COMPUTE)
    settings = ComputeSettings()
    store = ComputeStore(
        InMemoryKv(),
        KeyPolicy('cnk:', lifetime=timedelta(days=7), minimum_remaining=timedelta(seconds=60)),
        partial(compute_module.generate_compute_keypair, settings, startup_passphrase))
    public_app, internal_app = FastAPI(), FastAPI()
    public_app.include_router(compute_module.public_router)
    internal_app.include_router(compute_module.internal_router)
    for app in (public_app, internal_app):
        app.dependency_overrides[get_compute_settings] = lambda: settings
        app.dependency_overrides[compute_module.compute_store] = lambda: store
        app.state.private_key_passphrase = startup_passphrase
    # Authentication is covered in test_compute_auth; this module covers header handling.
    public_app.dependency_overrides[require_compute_token] = lambda: SimpleNamespace(
        iss='https://realm.test', sub='user-a')
    with TestClient(public_app) as public, TestClient(internal_app) as internal:
        yield ComputeService(public, internal)


@dataclass(frozen=True)
class UserService:
    client: TestClient
    user_public_key: bytes
    compute_key: PrivateKey
    compute_key_info: IssuedKey


@pytest.fixture
def user_service(
        exposure: Annotated[ExposureMonitor, pytest.fixture],
        startup_passphrase: Annotated[str, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> Iterator[UserService]:
    setup_files(ServerMode.USER)
    settings = UserSettings()
    asyncio.run(
        crypt4gh_generate_keypair(settings.user_private_key_path,
                                  settings.user_public_key_path,
                                  PASSPHRASE,
                                  'test'))
    compute_key = PrivateKey.generate()
    key_info = IssuedKey('cnk:test', '2099-01-01T00:00:00+00:00', public_key_pem(compute_key))

    async def fetch_compute_key_info(*args: object) -> SimpleNamespace:
        return SimpleNamespace(
            compute_public_key=key_info.public_key_pem,
            compute_keypair_id=key_info.keypair_id,
            compute_keypair_expiration_date=key_info.expiration_date)

    monkeypatch.setattr(user, 'fetch_compute_key_info', fetch_compute_key_info)
    overrides = {
        get_user_settings: lambda: settings,
        get_private_key_passphrase: lambda: startup_passphrase,
        user.require_user_sign_in: lambda: 'test-token',
    }
    user.app.dependency_overrides.update(overrides)
    try:
        with TestClient(user.app) as client:
            yield UserService(client,
                              crypt4gh.keys.get_public_key(settings.user_public_key_path),
                              compute_key,
                              key_info)
    finally:
        for dependency in overrides:
            user.app.dependency_overrides.pop(dependency)


def test_user_route_returns_header_for_compute_key_without_exposing_it(
        exposure: Annotated[ExposureMonitor, pytest.fixture],
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    input_header = sealed_header(user_service.user_public_key, SESSION_KEY)

    response = user_service.client.post(
        '/recrypt_header', json={'crypt4gh_header': encode_header(input_header)})

    output_header = recrypted_header_for(response, user_service.compute_key)
    assert_key_metadata(response, user_service.compute_key_info)
    exposure.assert_never_exposed(input_header, output_header, SESSION_KEY)


def test_job_route_returns_header_for_job_key_without_exposing_it(
        exposure: Annotated[ExposureMonitor, pytest.fixture],
        compute: Annotated[ComputeService, pytest.fixture]) -> None:
    key = compute.issue_key(PrivateKey.generate())
    input_header = sealed_header(key.public_key, SESSION_KEY)
    job_key = PrivateKey.generate()

    response = compute.recrypt_to_job(input_header, key, job_key)

    output_header = recrypted_header_for(response, job_key)
    assert_key_metadata(response, key)
    assert response.json()['crypt4gh_compute_public_key'] == key.public_key_pem
    exposure.assert_never_exposed(input_header, output_header, SESSION_KEY)


def test_user_key_route_returns_header_for_user_key_without_exposing_it(
        exposure: Annotated[ExposureMonitor, pytest.fixture],
        compute: Annotated[ComputeService, pytest.fixture]) -> None:
    user_key = PrivateKey.generate()
    key = compute.issue_key(user_key)
    input_header = sealed_header(key.public_key, SESSION_KEY)

    response = compute.recrypt_to_user(input_header, key)

    output_header = recrypted_header_for(response, user_key)
    assert_key_metadata(response, key)
    exposure.assert_never_exposed(input_header, output_header, SESSION_KEY)


@pytest.mark.parametrize('input_header',
                         [
                             pytest.param(MALFORMED_HEADER, id='malformed'),
                             pytest.param(FOREIGN_HEADER, id='addressed-to-another-key'),
                         ])
def test_unusable_header_reports_422_without_exposing_it(exposure: Annotated[ExposureMonitor,
                                                                             pytest.fixture],
                                                         compute: Annotated[ComputeService,
                                                                            pytest.fixture],
                                                         input_header: bytes) -> None:
    key = compute.issue_key(PrivateKey.generate())

    response = compute.recrypt_to_job(input_header, key, PrivateKey.generate())

    assert response.status_code == 422
    assert response.json() == {'detail': MALFORMED_HEADER_DETAIL}
    exposure.assert_never_exposed(input_header, SESSION_KEY, rendered_error=response.text)


def test_overlapping_recryptions_return_each_job_its_own_header(
        exposure: Annotated[ExposureMonitor, pytest.fixture],
        compute: Annotated[ComputeService, pytest.fixture]) -> None:
    key = compute.issue_key(PrivateKey.generate())
    job_keys = [PrivateKey.generate() for _ in range(4)]
    session_keys_by_job = [os.urandom(32) for _ in job_keys]
    input_headers = [
        sealed_header(key.public_key, session_key) for session_key in session_keys_by_job
    ]

    requests = [
        ComputeService.job_request(header, key, job_key) for header,
        job_key in zip(input_headers, job_keys)
    ]

    async def recrypt_concurrently() -> list[httpx.Response]:
        transport = httpx.ASGITransport(app=compute.internal.app)
        async with httpx.AsyncClient(transport=transport, base_url='http://test') as client:
            posts = [client.post('/recrypt_header_to_job_key', json=body) for body in requests]
            return await asyncio.gather(*posts)

    responses = asyncio.run(recrypt_concurrently())

    output_headers = [
        recrypted_header_for(response, job_key, session_key) for response,
        job_key,
        session_key in zip(responses, job_keys, session_keys_by_job)
    ]
    exposure.assert_never_exposed(*input_headers, *output_headers, *session_keys_by_job)
