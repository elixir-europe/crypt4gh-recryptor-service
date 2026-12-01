"""Recrypt headers through the real user-mode route and the real Crypt4GH runner.

The compute service is external to the user service, so the tests replace only the
call that fetches the compute key info. Key loading and recryption stay real.
"""

import asyncio
import base64
import io
import os
from pathlib import Path
from typing import Annotated, Iterator

from crypt4gh import header
import crypt4gh.keys
from crypt4gh_recryptor_service import user
from crypt4gh_recryptor_service.config import get_user_settings, UserSettings
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
from crypt4gh_recryptor_service.models import ComputeKeyInfoResponse
from fastapi import Request
from fastapi.testclient import TestClient
from nacl.public import PrivateKey
import pytest

CONFIGURED_PASSPHRASE = 'non-secret-user-key-passphrase'


def _public_key_pem(key: PrivateKey) -> str:
    return ('-----BEGIN CRYPT4GH PUBLIC KEY-----\n'
            + base64.b64encode(bytes(key.public_key)).decode()
            + '\n-----END CRYPT4GH PUBLIC KEY-----\n')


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
            compute_public_key=_public_key_pem(compute_key),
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


def _header_for(recipient_public_key_path: Path, session_key: bytes) -> str:
    sender = PrivateKey.generate()
    recipient = crypt4gh.keys.get_public_key(recipient_public_key_path)
    packet = header.make_packet_data_enc(0, session_key)
    encrypted = header.serialize(header.encrypt(packet, [(0, bytes(sender), recipient)]))
    return base64.b64encode(encrypted).decode()


def _session_keys(recrypted_header: str, recipient: PrivateKey) -> list[bytes]:
    keys, _ = header.deconstruct(io.BytesIO(base64.b64decode(recrypted_header)),
                                 [(0, bytes(recipient), None)])
    return keys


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

    response = client.post(
        '/recrypt_header',
        json={'crypt4gh_header': _header_for(settings.user_public_key_path, session_key)})

    assert response.status_code == 200, response.text
    assert _session_keys(response.json()['crypt4gh_header'], compute_key) == [session_key]
