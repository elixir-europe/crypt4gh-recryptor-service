"""Check that the legacy user app refuses requests without sign-in state."""

import asyncio
import os
from pathlib import Path
from typing import Annotated, Iterator

import crypt4gh.keys
from crypt4gh_recryptor_service import user
from crypt4gh_recryptor_service.config import get_user_settings, UserSettings
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
from fastapi.testclient import TestClient
import pytest

from crypt4gh_test_data import header_for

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
def client(settings: Annotated[UserSettings, pytest.fixture]) -> Iterator[TestClient]:
    user.app.dependency_overrides[get_user_settings] = lambda: settings
    try:
        with TestClient(user.app) as test_client:
            yield test_client
    finally:
        user.app.dependency_overrides.pop(get_user_settings)


def test_recryption_before_sign_in_is_rejected(
        settings: Annotated[UserSettings, pytest.fixture],
        client: Annotated[TestClient, pytest.fixture]) -> None:
    asyncio.run(
        crypt4gh_generate_keypair(settings.user_private_key_path,
                                  settings.user_public_key_path,
                                  CONFIGURED_PASSPHRASE,
                                  'test'))
    public_key = crypt4gh.keys.get_public_key(settings.user_public_key_path)

    response = client.post(
        '/recrypt_header', json={'crypt4gh_header': header_for(public_key, os.urandom(32))})

    assert response.status_code == 401
