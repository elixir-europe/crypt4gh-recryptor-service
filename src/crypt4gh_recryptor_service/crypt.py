import asyncio
from base64 import b64decode, b64encode
from binascii import Error as BinasciiError
import json
import os
from pathlib import Path
import sys

from crypt4gh_recryptor_service.crypt_runner import (DECRYPTION_KEY_UNUSABLE,
                                                     GenerateKeypairInput,
                                                     GenerateKeypairMaterialInput,
                                                     HEADER_UNREADABLE,
                                                     InspectKeyMaterialInput,
                                                     InspectKeypairInput,
                                                     KEYPAIR_MISMATCH,
                                                     RecryptInput,
                                                     RecryptWithKeyMaterialInput,
                                                     RunnerInput)
from crypt4gh_recryptor_service.key_text import KeypairMaterial
from crypt4gh_recryptor_service.keypair_status import KeypairStatus
from crypt4gh_recryptor_service.secret_sources import passphrase_variables
from fastapi import HTTPException

MALFORMED_HEADER_DETAIL = 'Malformed or undecryptable crypt4gh_header'

# C4GH_LOG names a logging configuration that the library applies during key generation;
# the library logs private key material at debug level.
_WITHHELD_ENVIRONMENT_VARIABLES = passphrase_variables() | {'C4GH_LOG'}


class CryptCommandError(RuntimeError):
    def __init__(self, operation: str, exit_code: int):
        self.exit_code = exit_code
        super().__init__(f'Crypt4GH {operation} failed with exit status {exit_code}')


class UnusableComputeKey(RuntimeError):
    """A stored compute key pair cannot recrypt: it does not unlock, or its keys do not match."""


class InvalidRunnerOutput(RuntimeError):
    """The runner gave output that the service cannot read. The message has no output."""


def _malformed_header() -> HTTPException:
    return HTTPException(status_code=422, detail=MALFORMED_HEADER_DETAIL)


def decode_header_payload(crypt4gh_header: str) -> bytes:
    try:
        return b64decode(crypt4gh_header)
    except (BinasciiError, ValueError):
        raise _malformed_header() from None


def encode_header_payload(header: bytes) -> str:
    return b64encode(header).decode('ascii')


async def _run_crypt_runner(given: RunnerInput, arguments: list[str]) -> bytes:
    """Run one operation; stdin carries the input with its secrets; return stdout."""
    exit_code, stdout = await _run_runner_process(given, arguments)
    if exit_code:
        raise CryptCommandError(given.operation, exit_code)
    return stdout


async def _run_runner_process(given: RunnerInput, arguments: list[str]) -> tuple[int, bytes]:
    """Run the operation and return its exit status and stdout."""
    passphrase = given.passphrase
    # Do not inherit a credential even when it came from a differently named environment
    # variable: withhold every variable whose value is the passphrase. Only the pipe carries it
    # to the child. A value that only contains a short passphrase, such as PATH, is kept.
    env = {
        name: value
        for name, value in os.environ.items()
        if name not in _WITHHELD_ENVIRONMENT_VARIABLES and (not passphrase or value != passphrase)
    }
    try:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            '-m',
            'crypt4gh_recryptor_service.crypt_runner',
            given.operation,
            *arguments,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env)
    except OSError:
        raise RuntimeError(f'Unable to start Crypt4GH {given.operation}') from None
    try:
        stdout, _stderr = await process.communicate(given.to_json())
    except asyncio.CancelledError:
        process.kill()
        await process.wait()
        raise
    assert process.returncode is not None
    return process.returncode, stdout


async def _keypair_status(given: RunnerInput, arguments: list[str]) -> KeypairStatus:
    """Run an inspection; its exit status is the result."""
    exit_code, _stdout = await _run_runner_process(given, arguments)
    try:
        return KeypairStatus(exit_code)
    except ValueError:
        raise CryptCommandError(given.operation, exit_code) from None


async def crypt4gh_inspect_keypair(private_key_path: Path,
                                   public_key_path: Path,
                                   passphrase: str | None) -> KeypairStatus:
    return await _keypair_status(
        InspectKeypairInput(passphrase=passphrase),
        ['--private-key', str(private_key_path), '--public-key', str(public_key_path)])


async def crypt4gh_inspect_key_material(material: KeypairMaterial,
                                        passphrase: str | None) -> KeypairStatus:
    """Inspect a key pair that reaches the runner only through its stdin pipe."""
    return await _keypair_status(
        InspectKeyMaterialInput(
            passphrase=passphrase, private_key=material.private_key,
            public_key=material.public_key), [])


async def crypt4gh_recrypt_header(header: bytes,
                                  decryption_key_path: Path,
                                  encryption_public_key: str,
                                  passphrase: str | None) -> bytes:
    """Recrypt with the user private key file for a public key that reaches the runner on stdin.
    """
    given = RecryptInput(
        passphrase=passphrase,
        header=encode_header_payload(header),
        encryption_key=encryption_public_key)
    try:
        return await _run_crypt_runner(given, ['--decryption-key', str(decryption_key_path)])
    except CryptCommandError as e:
        if e.exit_code not in (DECRYPTION_KEY_UNUSABLE, HEADER_UNREADABLE):
            raise
        raise _malformed_header() from None


async def crypt4gh_recrypt_header_with_key_material(header: bytes,
                                                    compute_keypair: KeypairMaterial,
                                                    encryption_public_key: str,
                                                    passphrase: str | None) -> bytes:
    """Recrypt with a compute key pair that reaches the runner only through its stdin pipe."""
    given = RecryptWithKeyMaterialInput(
        passphrase=passphrase,
        header=encode_header_payload(header),
        private_key=compute_keypair.private_key,
        public_key=compute_keypair.public_key,
        encryption_key=encryption_public_key)
    try:
        return await _run_crypt_runner(given, [])
    except CryptCommandError as e:
        if e.exit_code in (DECRYPTION_KEY_UNUSABLE, KEYPAIR_MISMATCH):
            raise UnusableComputeKey('Stored compute keypair is unusable') from None
        if e.exit_code != HEADER_UNREADABLE:
            raise
        raise _malformed_header() from None


async def crypt4gh_generate_keypair(private_key_path: Path,
                                    public_key_path: Path,
                                    passphrase: str | None,
                                    comment: str) -> None:
    await _run_crypt_runner(
        GenerateKeypairInput(passphrase=passphrase),
        [
            '--private-key',
            str(private_key_path),
            '--public-key',
            str(public_key_path),
            '--comment',
            comment,
        ])


async def crypt4gh_generate_keypair_material(passphrase: str, comment: str) -> KeypairMaterial:
    """Generate a keypair that leaves the runner only through its stdout pipe."""
    output = await _run_crypt_runner(
        GenerateKeypairMaterialInput(passphrase=passphrase, comment=comment), [])
    try:
        return KeypairMaterial(**json.loads(output))
    except (ValueError, TypeError):
        raise InvalidRunnerOutput('Crypt4GH key generation returned invalid output') from None
