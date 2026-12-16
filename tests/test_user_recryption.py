"""Check the user recryption route: sign-in, no request files and the retained passphrase."""

import asyncio
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Any, Iterator

import crypt4gh.keys
from crypt4gh_recryptor_service import crypt, user
from crypt4gh_recryptor_service.config import ServerMode, UserSettings
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
from crypt4gh_recryptor_service.secret_sources import configured_passphrase, passphrase_variable
from crypt4gh_recryptor_service.user_keys import prepare_user_keys
from crypt4gh_recryptor_service.user_server import create_service
from fastapi import FastAPI
from fastapi.testclient import TestClient
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import (header_for,
                                MALFORMED_HEADER_DETAIL,
                                NON_STRICT_HEADERS,
                                public_key_pem,
                                session_keys)
from key_material import write_crypt4gh_private_key, write_crypt4gh_public_key
from observation import file_contents
from scripted_terminal import ScriptedTerminal
from service_settings import user_settings

CONFIGURED_PASSPHRASE = 'non-secret-user-key-passphrase'


@pytest.fixture
def settings(tmp_path: Annotated[Path, pytest.fixture],
             monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> UserSettings:
    monkeypatch.setenv(passphrase_variable(ServerMode.USER), CONFIGURED_PASSPHRASE)
    settings = user_settings(tmp_path)
    settings.keys.private_key_path.parent.mkdir(parents=True)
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


@pytest.mark.parametrize('header', NON_STRICT_HEADERS.values(), ids=NON_STRICT_HEADERS)
def test_header_that_is_not_strict_base64_is_422(app: Annotated[FastAPI, pytest.fixture],
                                                 header: str) -> None:
    app.dependency_overrides[user.require_user_sign_in] = lambda: 'test-token'
    with TestClient(app) as client:
        response = client.post('/recrypt_header', json={'crypt4gh_header': header})

    assert response.status_code == 422
    assert response.json() == {'detail': MALFORMED_HEADER_DETAIL}


def test_user_recryption_writes_no_file_and_needs_no_headers_directory(
        settings: Annotated[UserSettings, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    user_key, compute_key = PrivateKey.generate(), PrivateKey.generate()
    write_crypt4gh_private_key(settings.keys.private_key_path, user_key, CONFIGURED_PASSPHRASE)
    write_crypt4gh_public_key(settings.keys.public_key_path, user_key)
    before = file_contents(settings.working_dir)
    during: list[dict[Path, bytes]] = []
    run_runner = crypt._run_runner_process

    async def observed_runner(*args: Any, **kwargs: Any) -> tuple[int, bytes]:
        during.append(file_contents(settings.working_dir))
        return await run_runner(*args, **kwargs)

    async def key_info(*args: object) -> SimpleNamespace:
        return SimpleNamespace(
            compute_public_key=public_key_pem(compute_key),
            compute_keypair_id='cnk:test',
            compute_keypair_expiration_date='2099-01-01T00:00:00+00:00',
            compute_keypair_min_remaining_secs=None)

    monkeypatch.setattr(crypt, '_run_runner_process', observed_runner)
    monkeypatch.setattr(user, 'fetch_compute_key_info', key_info)
    app = _app(settings, CONFIGURED_PASSPHRASE)
    app.dependency_overrides[user.require_user_sign_in] = lambda: 'test-token'
    with TestClient(app) as client:
        response = client.post(
            '/recrypt_header',
            json={'crypt4gh_header': header_for(bytes(user_key.public_key), os.urandom(32))})

    assert response.status_code == 200
    assert during == [before] and file_contents(settings.working_dir) == before
    assert not (settings.working_dir / 'headers').exists()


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
            compute_keypair_expiration_date='2099-01-01T00:00:00+00:00',
            compute_keypair_min_remaining_secs=None)

    monkeypatch.setattr(user, 'fetch_compute_key_info', key_info)
    app = _app(settings, keys.passphrase)
    app.dependency_overrides[user.require_user_sign_in] = lambda: 'test-token'
    with TestClient(app) as client:
        response = client.post(
            '/recrypt_header',
            json={'crypt4gh_header': header_for(bytes(user_key.public_key), session_key)})

    assert response.status_code == 200
    assert session_keys(response.json()['crypt4gh_header'], compute_key) == [session_key]
