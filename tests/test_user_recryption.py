"""Check the user recryption route: sign-in, request files and the retained passphrase."""

import asyncio
import base64
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Iterator

import crypt4gh.keys
from crypt4gh_recryptor_service import user
from crypt4gh_recryptor_service.config import ServerMode, UserSettings
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
from crypt4gh_recryptor_service.secret_sources import configured_passphrase, passphrase_variable
from crypt4gh_recryptor_service.user_keys import prepare_user_keys
from crypt4gh_recryptor_service.user_server import create_service
from fastapi import FastAPI
from fastapi.testclient import TestClient
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import header_for, public_key_pem, session_keys
from key_material import write_crypt4gh_private_key, write_crypt4gh_public_key
from scripted_terminal import ScriptedTerminal
from service_settings import user_settings

CONFIGURED_PASSPHRASE = 'non-secret-user-key-passphrase'


@pytest.fixture
def settings(tmp_path: Annotated[Path, pytest.fixture],
             monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> UserSettings:
    monkeypatch.setenv(passphrase_variable(ServerMode.USER), CONFIGURED_PASSPHRASE)
    settings = user_settings(tmp_path)
    for directory in (settings.keys.private_key_path.parent, settings.headers_dir):
        directory.mkdir(parents=True)
    return settings


def _app(settings: UserSettings, passphrase: str | None) -> FastAPI:
    return create_service(settings, passphrase).app


@pytest.fixture
def app(settings: Annotated[UserSettings, pytest.fixture]) -> FastAPI:
    return _app(settings, None)


@pytest.fixture
def client(app: Annotated[FastAPI, pytest.fixture]) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def test_recryption_before_sign_in_is_rejected(
        settings: Annotated[UserSettings, pytest.fixture],
        client: Annotated[TestClient, pytest.fixture]) -> None:
    asyncio.run(
        crypt4gh_generate_keypair(settings.keys.private_key_path,
                                  settings.keys.public_key_path,
                                  CONFIGURED_PASSPHRASE,
                                  'test'))
    public_key = crypt4gh.keys.get_public_key(settings.keys.public_key_path)

    response = client.post(
        '/recrypt_header', json={'crypt4gh_header': header_for(public_key, os.urandom(32))})

    assert response.status_code == 401


def test_user_recryption_cleans_request_files(
        app: Annotated[FastAPI, pytest.fixture],
        client: Annotated[TestClient, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    # Control the remote key lookup and command; staging and route remain real.
    app.dependency_overrides[user.require_user_sign_in] = lambda: 'test-token'
    staged: list[Path] = []

    async def key_info(*args: object) -> SimpleNamespace:
        return SimpleNamespace(
            compute_public_key='test-public-key',
            compute_keypair_id='cnk:test',
            compute_keypair_expiration_date='2099-01-01T00:00:00+00:00')

    async def recrypt(header: bytes, private_key: Path, public_key: Path,
                      **kwargs: object) -> bytes:
        assert header == b'header' and public_key.is_file()
        staged.append(public_key)
        return b'result'

    monkeypatch.setattr(user, 'fetch_compute_key_info', key_info)
    monkeypatch.setattr(user, 'crypt4gh_recrypt_header', recrypt)
    response = client.post(
        '/recrypt_header', json={
            'crypt4gh_header': base64.b64encode(b'header').decode(),
        })

    assert response.status_code == 200
    assert response.json()['crypt4gh_header'] == base64.b64encode(b'result').decode()
    assert len(staged) == 1 and not staged[0].exists()


def test_recryption_after_validated_startup_uses_the_retained_passphrase(
        settings: Annotated[UserSettings, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    user_key, compute_key = PrivateKey.generate(), PrivateKey.generate()
    write_crypt4gh_private_key(settings.keys.private_key_path, user_key, CONFIGURED_PASSPHRASE)
    write_crypt4gh_public_key(settings.keys.public_key_path, user_key)
    keys = asyncio.run(
        prepare_user_keys(settings,
                          configured_passphrase(ServerMode.USER, None),
                          ScriptedTerminal(attached=False)))
    session_key = os.urandom(32)

    async def key_info(*args: object) -> SimpleNamespace:
        return SimpleNamespace(
            compute_public_key=public_key_pem(compute_key),
            compute_keypair_id='cnk:test',
            compute_keypair_expiration_date='2099-01-01T00:00:00+00:00')

    monkeypatch.setattr(user, 'fetch_compute_key_info', key_info)
    app = _app(settings, keys.passphrase)
    app.dependency_overrides[user.require_user_sign_in] = lambda: 'test-token'
    with TestClient(app) as client:
        response = client.post(
            '/recrypt_header',
            json={'crypt4gh_header': header_for(bytes(user_key.public_key), session_key)})

    assert response.status_code == 200
    assert session_keys(response.json()['crypt4gh_header'], compute_key) == [session_key]
