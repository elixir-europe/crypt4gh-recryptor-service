"""The keys.private_key_path and keys.public_key_path settings choose the user key files.

The files are validated, generated and used for recryption at these paths. A relative path is
relative to the working directory.
"""

import asyncio
import base64
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated

import crypt4gh.keys
from crypt4gh_recryptor_service import user
from crypt4gh_recryptor_service.config import ServerMode, UserSettings
from crypt4gh_recryptor_service.exchange import fetch_compute_key_info
from crypt4gh_recryptor_service.secret_sources import configured_passphrase, passphrase_variable
from crypt4gh_recryptor_service.user_keys import prepare_user_keys
from crypt4gh_recryptor_service.user_server import create_service
from fastapi.testclient import TestClient
import httpx
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import header_for, public_key_pem, session_keys
from key_material import write_crypt4gh_private_key, write_crypt4gh_public_key
from scripted_terminal import ScriptedTerminal
from service_settings import user_settings

PASSPHRASE = 'non-secret-key-path-passphrase'
RELATIVE_PRIVATE_KEY = Path('custom', 'keys', 'my.priv')

TmpPath = Annotated[Path, pytest.fixture]
MonkeyPatch = Annotated[pytest.MonkeyPatch, pytest.fixture]


@pytest.fixture
def working_dir(tmp_path: TmpPath) -> Path:
    path = tmp_path / 'state'
    path.mkdir()
    return path


@pytest.fixture
def settings(tmp_path: TmpPath, working_dir: Annotated[Path, pytest.fixture]) -> UserSettings:
    """A relative private key path and an absolute public key path, outside user_keys."""
    return user_settings(
        working_dir,
        {
            'keys.private_key_path': str(RELATIVE_PRIVATE_KEY),
            'keys.public_key_path': str(tmp_path / 'elsewhere' / 'my.pub'),
        })


@pytest.fixture
def configured(monkeypatch: MonkeyPatch):
    monkeypatch.setenv(passphrase_variable(ServerMode.USER), PASSPHRASE)
    return configured_passphrase(ServerMode.USER, None)


def _write_pair(settings: UserSettings) -> PrivateKey:
    key = PrivateKey.generate()
    for path in (settings.keys.private_key_path, settings.keys.public_key_path):
        path.parent.mkdir(parents=True, exist_ok=True)
    write_crypt4gh_private_key(settings.keys.private_key_path, key, PASSPHRASE)
    write_crypt4gh_public_key(settings.keys.public_key_path, key)
    return key


def test_relative_path_is_in_the_working_directory_and_absolute_path_is_kept(
        tmp_path: TmpPath,
        working_dir: Annotated[Path, pytest.fixture],
        settings: Annotated[UserSettings, pytest.fixture]) -> None:
    assert settings.keys.private_key_path == working_dir / RELATIVE_PRIVATE_KEY
    assert settings.keys.public_key_path == tmp_path / 'elsewhere' / 'my.pub'


def test_startup_generates_the_pair_at_the_configured_paths(working_dir: Annotated[Path,
                                                                                   pytest.fixture],
                                                            settings: Annotated[UserSettings,
                                                                                pytest.fixture],
                                                            configured) -> None:
    keys = asyncio.run(prepare_user_keys(settings, configured, ScriptedTerminal(lines=['yes'])))

    assert (keys.private_key_path, keys.public_key_path) == (settings.keys.private_key_path,
                                                             settings.keys.public_key_path)
    private = crypt4gh.keys.get_private_key(keys.private_key_path, lambda: PASSPHRASE)
    assert bytes(PrivateKey(private).public_key) == crypt4gh.keys.get_public_key(
        keys.public_key_path)
    for path in (keys.private_key_path, keys.public_key_path):
        assert path.parent.stat().st_mode & 0o777 == 0o700
    assert not (working_dir / 'user_keys').exists()


def test_startup_validates_the_pair_at_the_configured_paths(settings: Annotated[UserSettings,
                                                                                pytest.fixture],
                                                            configured) -> None:
    _write_pair(settings)

    keys = asyncio.run(prepare_user_keys(settings, configured, ScriptedTerminal(attached=False)))

    assert keys.passphrase == PASSPHRASE
    assert keys.private_key_path == settings.keys.private_key_path


def test_recryption_uses_the_configured_private_key(settings: Annotated[UserSettings,
                                                                        pytest.fixture],
                                                    monkeypatch: MonkeyPatch) -> None:
    user_key, compute_key = _write_pair(settings), PrivateKey.generate()
    session_key = os.urandom(32)

    async def key_info(*args: object) -> SimpleNamespace:
        return SimpleNamespace(
            compute_public_key=public_key_pem(compute_key),
            compute_keypair_id='cnk:test',
            compute_keypair_expiration_date='2099-01-01T00:00:00+00:00',
            compute_keypair_min_remaining_secs=None)

    monkeypatch.setattr(user, 'fetch_compute_key_info', key_info)
    app = create_service(settings, PASSPHRASE).app
    app.dependency_overrides[user.require_user_sign_in] = lambda: 'test-token'
    with TestClient(app) as client:
        response = client.post(
            '/recrypt_header',
            json={'crypt4gh_header': header_for(bytes(user_key.public_key), session_key)})

    assert response.status_code == 200
    assert session_keys(response.json()['crypt4gh_header'], compute_key) == [session_key]


@pytest.mark.parametrize(('host', 'url_host'), [('compute.test', 'compute.test'), ('::1', '[::1]')])
def test_compute_key_request_uses_the_configured_public_key_and_compute_host(
        working_dir: Annotated[Path, pytest.fixture], tmp_path: TmpPath, host: str,
        url_host: str) -> None:
    settings = user_settings(
        working_dir,
        {
            'keys.private_key_path': str(RELATIVE_PRIVATE_KEY),
            'keys.public_key_path': str(tmp_path / 'elsewhere' / 'my.pub'),
            'compute.host': host,
            'compute.port': 7010,
        })
    user_key = _write_pair(settings)
    sent: list[dict] = []
    urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        sent.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                'crypt4gh_compute_public_key': public_key_pem(PrivateKey.generate()),
                'crypt4gh_compute_keypair_id': 'cnk:test',
                'crypt4gh_compute_keypair_expiration_date': '2099-01-01T00:00:00+00:00',
            })

    async def fetch() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            request = SimpleNamespace(
                app=SimpleNamespace(state=SimpleNamespace(compute_client=client)))
            await fetch_compute_key_info(request, settings, 'test-token')  # type: ignore[arg-type]

    asyncio.run(fetch())

    assert urls == [f'https://{url_host}:7010/get_compute_key_info']
    [payload] = sent
    sent_key = payload['crypt4gh_user_public_key']
    assert base64.b64decode(sent_key.splitlines()[1]) == bytes(user_key.public_key)
