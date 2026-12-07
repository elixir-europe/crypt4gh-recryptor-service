"""Hand compute key material to the real Crypt4GH runner without key files.

The runner receives the header, the stored private key, the passphrase and the public keys
through its stdin pipe. It returns the recrypted header or generated keys through its stdout
pipe. Nothing is written to a file. Synthetic markers check arguments, environment, output and
the file system.
"""

import asyncio
import os
from pathlib import Path
import sys
from typing import Annotated, Any

from crypt4gh_recryptor_service.compute_store import (canonical_public_key,
                                                      ComputeKeypair,
                                                      KeypairMaterial)
from crypt4gh_recryptor_service.crypt import (crypt4gh_generate_keypair_material,
                                              crypt4gh_recrypt_header_with_key_material,
                                              CryptCommandError)
from crypt4gh_recryptor_service.secret_sources import passphrase_variables
from fastapi import HTTPException
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import (public_key_from_pem,
                                public_key_pem,
                                readable_session_keys,
                                sealed_header)

MARKER = 'non-secret-handoff-passphrase-marker'


def _observe_exec(monkeypatch: pytest.MonkeyPatch) -> list[tuple[tuple[Any, ...], dict]]:
    original = asyncio.create_subprocess_exec
    observed: list[tuple[tuple[Any, ...], dict]] = []

    async def observe(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        observed.append((args, kwargs.get('env') or {}))
        return await original(*args, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', observe)
    for variable in passphrase_variables():
        monkeypatch.setenv(variable, MARKER)
    monkeypatch.setenv('PATH', f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}")
    return observed


def _files(directory: Path) -> set[Path]:
    return {path for path in directory.rglob('*') if path.is_file()}


def _keypair(material: KeypairMaterial) -> ComputeKeypair:
    from datetime import datetime, timezone
    return ComputeKeypair('a' * 32,
                          canonical_public_key(material.public_key),
                          material.private_key,
                          datetime.now(timezone.utc))


@pytest.fixture
def generated(tmp_path: Annotated[Path, pytest.fixture],
              monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> KeypairMaterial:
    monkeypatch.chdir(tmp_path)
    return asyncio.run(crypt4gh_generate_keypair_material(MARKER, 'test'))


def test_generated_keypair_is_returned_without_files_or_disclosure(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capfd: Annotated[pytest.CaptureFixture[str], pytest.fixture]) -> None:
    monkeypatch.chdir(tmp_path)
    observed = _observe_exec(monkeypatch)

    material = asyncio.run(crypt4gh_generate_keypair_material(MARKER, 'test'))

    assert _files(tmp_path) == set()
    assert material.private_key.startswith('-----BEGIN CRYPT4GH PRIVATE KEY-----\n')
    assert canonical_public_key(material.public_key) == material.public_key
    captured = capfd.readouterr()
    for args, environment in observed:
        assert MARKER not in repr(args) + repr(environment)
    for secret in (MARKER, material.private_key.splitlines()[1]):
        assert secret not in captured.out + captured.err


def test_recryption_writes_no_file_and_keeps_keys_out_of_arguments(
        tmp_path: Annotated[Path, pytest.fixture],
        generated: Annotated[KeypairMaterial, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capfd: Annotated[pytest.CaptureFixture[str], pytest.fixture]) -> None:
    job_key, session_key = PrivateKey.generate(), os.urandom(32)
    header = sealed_header(public_key_from_pem(generated.public_key), session_key)
    observed = _observe_exec(monkeypatch)

    out_header = asyncio.run(
        crypt4gh_recrypt_header_with_key_material(
            header, _keypair(generated), public_key_pem(job_key), decryption_passphrase=MARKER))

    assert readable_session_keys(out_header, job_key) == [session_key]
    assert _files(tmp_path) == set()
    captured = capfd.readouterr()
    for args, environment in observed:
        exposed = repr(args) + repr(environment)
        assert MARKER not in exposed and generated.private_key not in exposed
        assert header.hex() not in exposed
    assert MARKER not in captured.out + captured.err


def test_header_for_another_pair_is_a_recryption_error(
        generated: Annotated[KeypairMaterial, pytest.fixture]) -> None:
    in_header = sealed_header(bytes(PrivateKey.generate().public_key), os.urandom(32))

    with pytest.raises(HTTPException) as error:
        asyncio.run(
            crypt4gh_recrypt_header_with_key_material(
                in_header,
                _keypair(generated),
                public_key_pem(PrivateKey.generate()),
                decryption_passphrase=MARKER))

    assert error.value.status_code == 422


@pytest.mark.parametrize('damage', ['wrong passphrase', 'mismatched public key'])
def test_unusable_stored_keypair_fails_closed_as_server_error(generated: Annotated[KeypairMaterial,
                                                                                   pytest.fixture],
                                                              damage: str) -> None:
    in_header = sealed_header(public_key_from_pem(generated.public_key), os.urandom(32))
    keypair, passphrase = _keypair(generated), MARKER
    if damage == 'wrong passphrase':
        passphrase = 'another-passphrase'
    else:
        keypair = ComputeKeypair(keypair.pair_id,
                                 public_key_pem(PrivateKey.generate()),
                                 keypair.private_key,
                                 keypair.expiration)

    with pytest.raises(RuntimeError) as error:
        asyncio.run(
            crypt4gh_recrypt_header_with_key_material(
                in_header,
                keypair,
                public_key_pem(PrivateKey.generate()),
                decryption_passphrase=passphrase))

    assert not isinstance(error.value, HTTPException)
    assert generated.private_key not in str(error.value)


def test_unusable_job_key_is_a_command_error_not_a_header_error(
        generated: Annotated[KeypairMaterial, pytest.fixture]) -> None:
    in_header = sealed_header(public_key_from_pem(generated.public_key), os.urandom(32))

    with pytest.raises(CryptCommandError) as error:
        asyncio.run(
            crypt4gh_recrypt_header_with_key_material(
                in_header, _keypair(generated), 'not a public key', decryption_passphrase=MARKER))

    assert error.value.exit_code == 2
