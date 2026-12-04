"""The Crypt4GH runner's exit codes mapped to the service's HTTP responses.

The real crypt4gh-recryptor runner is used so the exit codes are the library's, not a stand-in:
a usable header round-trips, an unreadable decryption key maps to a 422, and an unusable
encryption key propagates as a command error instead of being reported as a malformed header.
"""

import asyncio
import os
from pathlib import Path
from typing import Annotated, NamedTuple

import crypt4gh.keys
from crypt4gh_recryptor_service.crypt import (crypt4gh_generate_keypair,
                                              crypt4gh_recrypt_header,
                                              CryptCommandError)
from crypt4gh_recryptor_service.storage import HeaderFile
from fastapi import HTTPException
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import header_for, public_key_pem, session_keys

PASSPHRASE = 'non-secret-compute-passphrase'


class Keypair(NamedTuple):
    compute_private: Path
    compute_public: Path
    recipient_private: PrivateKey
    recipient_public: Path


@pytest.fixture(scope='module')
def keypairs(tmp_path_factory: Annotated[pytest.TempPathFactory, pytest.fixture]) -> Keypair:
    """One real compute key pair plus one recipient, built once through the runner."""
    directory = tmp_path_factory.mktemp('recrypt-exit-codes')
    compute_private = directory / 'compute.priv'
    compute_public = directory / 'compute.pub'
    asyncio.run(crypt4gh_generate_keypair(compute_private, compute_public, PASSPHRASE, 'test'))
    recipient_private = PrivateKey.generate()
    recipient_public = directory / 'recipient.pub'
    recipient_public.write_text(public_key_pem(recipient_private))
    return Keypair(compute_private, compute_public, recipient_private, recipient_public)


def _input_header(tmp_path: Path, keypairs: Keypair, session_key: bytes) -> HeaderFile:
    compute_public = crypt4gh.keys.get_public_key(keypairs.compute_public)
    return HeaderFile(tmp_path, header_for(compute_public, session_key), write_to_storage=True)


def _recrypt(keypairs: Keypair,
             input_header: HeaderFile,
             decryption_key: Path,
             encryption_key: Path) -> str:
    output = asyncio.run(
        crypt4gh_recrypt_header(
            input_header, decryption_key, encryption_key, decryption_passphrase=PASSPHRASE))
    return output.content


def test_recryption_of_a_usable_header_round_trips_the_session_key(
        tmp_path: Annotated[Path, pytest.fixture], keypairs: Annotated[Keypair,
                                                                       pytest.fixture]) -> None:
    session_key = os.urandom(32)
    input_header = _input_header(tmp_path, keypairs, session_key)

    content = _recrypt(keypairs, input_header, keypairs.compute_private, keypairs.recipient_public)

    assert session_keys(content, keypairs.recipient_private) == [session_key]


def test_recryption_with_an_unusable_decryption_key_reports_422(
        tmp_path: Annotated[Path, pytest.fixture], keypairs: Annotated[Keypair,
                                                                       pytest.fixture]) -> None:
    # The decryption key path holds the *public* key, which cannot decrypt; the runner exits 1.
    session_key = os.urandom(32)
    input_header = _input_header(tmp_path, keypairs, session_key)

    with pytest.raises(HTTPException) as excinfo:
        _recrypt(keypairs, input_header, keypairs.compute_public, keypairs.recipient_public)

    assert excinfo.value.status_code == 422
    assert excinfo.value.detail == 'Malformed or undecryptable crypt4gh_header'


def test_recryption_with_an_unusable_encryption_key_propagates_the_command_error(
        tmp_path: Annotated[Path, pytest.fixture], keypairs: Annotated[Keypair,
                                                                       pytest.fixture]) -> None:
    # An unusable encryption key exits 2, which the service does not call a malformed header.
    session_key = os.urandom(32)
    input_header = _input_header(tmp_path, keypairs, session_key)
    bad_encryption = tmp_path / 'not-a-key.pub'
    bad_encryption.write_text('not a Crypt4GH public key')

    with pytest.raises(CryptCommandError) as excinfo:
        _recrypt(keypairs, input_header, keypairs.compute_private, bad_encryption)

    assert excinfo.value.exit_code == 2
