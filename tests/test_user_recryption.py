"""Recrypt headers through the real user-mode route and the real Crypt4GH runner.

The compute service is external to the user service, so the tests replace only the
call that fetches the compute key info. Key loading and recryption stay real.
"""

import asyncio
import os
from pathlib import Path
from typing import Annotated, Iterator

import crypt4gh.keys
from crypt4gh_recryptor_service import user
from crypt4gh_recryptor_service.config import get_user_settings, UserSettings
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
from crypt4gh_recryptor_service.models import ComputeKeyInfoResponse
from fastapi import Request
from fastapi.testclient import TestClient
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import header_for, public_key_pem, session_keys

CONFIGURED_PASSPHRASE = 'non-secret-user-key-passphrase'


@pytest.fixture
def settings(tmp_path: Annotated[Path, pytest.fixture],
             monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> UserSettings:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE', CONFIGURED_PASSPHRASE)
    user_settings = UserSettings()
    for directory in (user_settings.user_keys_dir,
                      user_settings.compute_keys_dir,
                      user_settings.headers_dir):
        directory.mkdir(parents=True)
    return user_settings


@pytest.fixture
def compute_key() -> PrivateKey:
    return PrivateKey.generate()


@pytest.fixture
def client(settings: Annotated[UserSettings, pytest.fixture],
           compute_key: Annotated[PrivateKey, pytest.fixture],
           monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> Iterator[TestClient]:
    async def fetch_from_fake_compute(_request: Request,
                                      _settings: UserSettings) -> ComputeKeyInfoResponse:
        return ComputeKeyInfoResponse(
            compute_public_key=public_key_pem(compute_key),
            compute_keypair_id='cnk:test',
            compute_keypair_expiration_date='2099-01-01T00:00:00Z',
        )

    monkeypatch.setattr(user, 'fetch_compute_key_info', fetch_from_fake_compute)
    user.app.dependency_overrides[get_user_settings] = lambda: settings
    try:
        with TestClient(user.app) as test_client:
            yield test_client
    finally:
        user.app.dependency_overrides.pop(get_user_settings)


@pytest.mark.parametrize(
    'user_key_passphrase',
    [
        pytest.param(CONFIGURED_PASSPHRASE, id='key-created-with-configured-passphrase'),
        pytest.param('', id='key-without-passphrase'),
    ],
)
def test_user_key_opens_for_recryption(settings: Annotated[UserSettings, pytest.fixture],
                                       compute_key: Annotated[PrivateKey, pytest.fixture],
                                       client: Annotated[TestClient, pytest.fixture],
                                       user_key_passphrase: str) -> None:
    asyncio.run(
        crypt4gh_generate_keypair(settings.user_private_key_path,
                                  settings.user_public_key_path,
                                  user_key_passphrase,
                                  'test'))
    session_key = os.urandom(32)

    user_public_key = crypt4gh.keys.get_public_key(settings.user_public_key_path)

    response = client.post(
        '/recrypt_header', json={'crypt4gh_header': header_for(user_public_key, session_key)})

    assert response.status_code == 200, response.text
    assert session_keys(response.json()['crypt4gh_header'], compute_key) == [session_key]
