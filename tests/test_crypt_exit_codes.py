"""The Crypt4GH runner's exit codes mapped to the service's HTTP responses.

The real crypt4gh-recryptor runner is used so the exit codes are the library's, not a stand-in:
a usable header round-trips, an unreadable decryption key or a malformed header maps to a 422, and
an unusable encryption key propagates as a command error instead of being reported as a malformed
header. A runner that cannot start, and invalid generator output, are simulated.
"""

import asyncio
import os
from pathlib import Path
from typing import Annotated, Any, Callable, Coroutine, NamedTuple, NoReturn

import crypt4gh.keys
from crypt4gh_recryptor_service import crypt as crypt_module
from crypt4gh_recryptor_service.crypt import (crypt4gh_generate_keypair,
                                              crypt4gh_generate_keypair_material,
                                              crypt4gh_inspect_key_material,
                                              crypt4gh_inspect_keypair,
                                              crypt4gh_recrypt_header,
                                              crypt4gh_recrypt_header_with_key_material,
                                              CryptCommandError)
from crypt4gh_recryptor_service.key_text import KeypairMaterial
from fastapi import HTTPException
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import (MALFORMED_HEADER_DETAIL,
                                public_key_pem,
                                readable_session_keys,
                                sealed_header)
from key_material import new_openssh_key, write_openssh_private_key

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


def _input_header(keypairs: Keypair, session_key: bytes) -> bytes:
    compute_public = crypt4gh.keys.get_public_key(keypairs.compute_public)
    return sealed_header(compute_public, session_key)


async def _recrypt(keypairs: Keypair,
                   input_header: bytes,
                   decryption_key: Path,
                   encryption_key: Path) -> bytes:
    return await crypt4gh_recrypt_header(input_header,
                                         decryption_key,
                                         encryption_key.read_text(),
                                         PASSPHRASE)


@pytest.mark.anyio
async def test_recryption_of_a_usable_header_round_trips_the_session_key(
        tmp_path: Annotated[Path, pytest.fixture], keypairs: Annotated[Keypair,
                                                                       pytest.fixture]) -> None:
    session_key = os.urandom(32)
    input_header = _input_header(keypairs, session_key)

    output_header = await _recrypt(keypairs,
                                   input_header,
                                   keypairs.compute_private,
                                   keypairs.recipient_public)

    assert readable_session_keys(output_header, keypairs.recipient_private) == [session_key]


@pytest.mark.anyio
async def test_recryption_with_an_unusable_decryption_key_reports_422(
        tmp_path: Annotated[Path, pytest.fixture], keypairs: Annotated[Keypair,
                                                                       pytest.fixture]) -> None:
    # The decryption key path holds the *public* key, which cannot decrypt; the runner exits 1.
    session_key = os.urandom(32)
    input_header = _input_header(keypairs, session_key)

    with pytest.raises(HTTPException) as excinfo:
        await _recrypt(keypairs, input_header, keypairs.compute_public, keypairs.recipient_public)

    assert excinfo.value.status_code == 422
    assert excinfo.value.detail == MALFORMED_HEADER_DETAIL


@pytest.mark.anyio
async def test_recryption_with_an_openssh_decryption_key_that_does_not_unlock_reports_422(
        tmp_path: Annotated[Path, pytest.fixture], keypairs: Annotated[Keypair,
                                                                       pytest.fixture]) -> None:
    # For an OpenSSH key, the library exits with status 2 when the passphrase does not unlock it.
    # The runner must report this as an unusable decryption key, not as an encryption key error.
    openssh_private = tmp_path / 'openssh.priv'
    write_openssh_private_key(openssh_private, new_openssh_key(), 'a-different-passphrase')
    input_header = _input_header(keypairs, os.urandom(32))

    with pytest.raises(HTTPException) as excinfo:
        await _recrypt(keypairs, input_header, openssh_private, keypairs.recipient_public)

    assert excinfo.value.status_code == 422
    assert excinfo.value.detail == MALFORMED_HEADER_DETAIL


@pytest.mark.anyio
async def test_recryption_of_a_malformed_header_reports_422(
        keypairs: Annotated[Keypair, pytest.fixture]) -> None:
    # The runner cannot parse the header and exits 3.
    with pytest.raises(HTTPException) as excinfo:
        await _recrypt(keypairs,
                       b'not a Crypt4GH header',
                       keypairs.compute_private,
                       keypairs.recipient_public)

    assert excinfo.value.status_code == 422
    assert excinfo.value.detail == MALFORMED_HEADER_DETAIL


@pytest.mark.anyio
async def test_recryption_with_an_unusable_encryption_key_propagates_the_command_error(
        tmp_path: Annotated[Path, pytest.fixture], keypairs: Annotated[Keypair,
                                                                       pytest.fixture]) -> None:
    # An unusable encryption key exits 2, which the service does not call a malformed header.
    session_key = os.urandom(32)
    input_header = _input_header(keypairs, session_key)
    bad_encryption = tmp_path / 'not-a-key.pub'
    bad_encryption.write_text('not a Crypt4GH public key')

    with pytest.raises(CryptCommandError) as excinfo:
        await _recrypt(keypairs, input_header, keypairs.compute_private, bad_encryption)

    assert excinfo.value.exit_code == 2


def _operations(tmp_path: Path) -> dict[str, Callable[[], Coroutine[Any, Any, Any]]]:
    keypair = KeypairMaterial(public_key='public key', private_key='private key')
    return {
        'recrypt':
            lambda: crypt4gh_recrypt_header(b'header', tmp_path / 'a', 'public key', PASSPHRASE),
        'recrypt with key material':
            lambda: crypt4gh_recrypt_header_with_key_material(
                b'header', keypair, 'public key', passphrase=PASSPHRASE),
        'generate keypair':
            lambda: crypt4gh_generate_keypair(tmp_path / 'a', tmp_path / 'b', PASSPHRASE, 'test'),
        'generate keypair material':
            lambda: crypt4gh_generate_keypair_material(PASSPHRASE, 'test'),
        'inspect keypair':
            lambda: crypt4gh_inspect_keypair(tmp_path / 'a', tmp_path / 'b', PASSPHRASE),
        'inspect key material':
            lambda: crypt4gh_inspect_key_material(
                KeypairMaterial(public_key='public key', private_key='private key'), PASSPHRASE),
    }


@pytest.mark.anyio
@pytest.mark.parametrize('operation',
                         [
                             'recrypt',
                             'recrypt with key material',
                             'generate keypair',
                             'generate keypair material',
                             'inspect keypair'
                         ])
async def test_runner_that_cannot_start_is_a_server_error_not_a_header_error(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        operation: str) -> None:
    async def cannot_start(*args: Any, **kwargs: Any) -> NoReturn:
        raise PermissionError(f'synthetic {PASSPHRASE}')

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', cannot_start)

    with pytest.raises(RuntimeError) as excinfo:
        await _operations(tmp_path)[operation]()

    assert type(excinfo.value) is RuntimeError
    assert str(excinfo.value).startswith('Unable to start Crypt4GH ')
    assert excinfo.value.__cause__ is None and excinfo.value.__suppress_context__


@pytest.mark.anyio
@pytest.mark.parametrize(
    'output', [b'', b'not json', b'[]', b'{"public_key": "x"}'],
    ids=['empty', 'not JSON', 'list', 'no private key'])
async def test_invalid_generator_output_is_a_server_error_without_its_content(
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture], output: bytes) -> None:
    async def runner(*args: Any, **kwargs: Any) -> bytes:
        return output

    monkeypatch.setattr(crypt_module, '_run_crypt_runner', runner)

    with pytest.raises(RuntimeError) as excinfo:
        await crypt4gh_generate_keypair_material(PASSPHRASE, 'test')

    assert str(excinfo.value) == 'Crypt4GH key generation returned invalid output'
    assert excinfo.value.__cause__ is None and excinfo.value.__suppress_context__
