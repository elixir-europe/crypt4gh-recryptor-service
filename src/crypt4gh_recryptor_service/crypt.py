import asyncio
from base64 import b64decode, b64encode
from binascii import Error as BinasciiError
import json
import os
from pathlib import Path
import sys

from crypt4gh_recryptor_service.compute_store import ComputeKeypair, KeypairMaterial
from crypt4gh_recryptor_service.crypt_runner import (DECRYPTION_KEY_UNUSABLE,
                                                     HEADER_UNREADABLE,
                                                     KEYPAIR_MISMATCH)
from crypt4gh_recryptor_service.keypair_status import KeyPairStatus
from crypt4gh_recryptor_service.passphrase import PASSPHRASE_VARIABLE
from fastapi import HTTPException

MALFORMED_HEADER_DETAIL = 'Malformed or undecryptable crypt4gh_header'

# C4GH_LOG names a logging configuration that the library applies during key generation;
# the library logs private key material at debug level.
_WITHHELD_ENVIRONMENT_VARIABLES = frozenset({PASSPHRASE_VARIABLE, 'C4GH_LOG'})


class CryptCommandError(RuntimeError):
    def __init__(self, operation: str, exit_code: int):
        self.exit_code = exit_code
        super().__init__(f'Crypt4GH {operation} failed with exit status {exit_code}')


def _malformed_header() -> HTTPException:
    return HTTPException(status_code=422, detail=MALFORMED_HEADER_DETAIL)


def decode_header_payload(crypt4gh_header: str) -> bytes:
    try:
        return b64decode(crypt4gh_header)
    except (BinasciiError, ValueError):
        raise _malformed_header() from None


def encode_header_payload(header: bytes) -> str:
    return b64encode(header).decode('ascii')


async def _run_crypt_runner(operation: str,
                            arguments: list[str],
                            passphrase: str | None,
                            **secrets: str) -> bytes:
    """Run one operation; stdin carries the passphrase and other secrets; return stdout."""
    exit_code, stdout = await _run_runner_process(operation, arguments, passphrase, **secrets)
    if exit_code:
        raise CryptCommandError(operation, exit_code)
    return stdout


async def _run_runner_process(operation: str,
                              arguments: list[str],
                              passphrase: str | None,
                              **secrets: str) -> tuple[int, bytes]:
    """Run the operation and return its exit status and stdout."""
    # Do not inherit a credential even when it came from a differently named environment
    # variable: withhold every variable whose value is the passphrase. Only the pipe carries it
    # to the child. A value that only contains a short passphrase, such as PATH, is kept.
    env = {
        name: value
        for name,
        value in os.environ.items()
        if name not in _WITHHELD_ENVIRONMENT_VARIABLES and (not passphrase or value != passphrase)
    }
    try:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            '-m',
            'crypt4gh_recryptor_service.crypt_runner',
            operation,
            *arguments,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env)
    except OSError:
        raise RuntimeError(f'Unable to start Crypt4GH {operation}') from None
    payload = json.dumps({'passphrase': passphrase, **secrets}).encode()
    try:
        stdout, _stderr = await process.communicate(payload)
    except asyncio.CancelledError:
        process.kill()
        await process.wait()
        raise
    assert process.returncode is not None
    return process.returncode, stdout


async def crypt4gh_inspect_keypair(private_key_path: Path,
                                   public_key_path: Path,
                                   passphrase: str | None) -> KeyPairStatus:
    operation = 'inspect-keypair'
    exit_code, _stdout = await _run_runner_process(
        operation, ['--private-key', str(private_key_path), '--public-key', str(public_key_path)],
        passphrase)
    try:
        return KeyPairStatus(exit_code)
    except ValueError:
        raise CryptCommandError(operation, exit_code) from None


async def crypt4gh_inspect_key_material(material: KeypairMaterial,
                                        passphrase: str | None) -> KeyPairStatus:
    """Inspect a key pair that reaches the runner only through its stdin pipe."""
    operation = 'inspect-key-material'
    exit_code, _stdout = await _run_runner_process(operation, [],
                                                   passphrase,
                                                   private_key=material.private_key,
                                                   public_key=material.public_key)
    try:
        return KeyPairStatus(exit_code)
    except ValueError:
        raise CryptCommandError(operation, exit_code) from None


async def crypt4gh_recrypt_header(
    header: bytes,
    decryption_key_path: Path,
    encryption_key_path: Path,
    decryption_passphrase: str | None = None,
    verbose: bool = False,
) -> bytes:
    try:
        return await _run_crypt_runner(
            'recrypt',
            [
                '--encryption-key',
                str(encryption_key_path),
                '--decryption-key',
                str(decryption_key_path),
            ],
            decryption_passphrase,
            header=encode_header_payload(header))
    except CryptCommandError as e:
        if e.exit_code not in (DECRYPTION_KEY_UNUSABLE, HEADER_UNREADABLE):
            raise
        raise _malformed_header() from None


async def crypt4gh_recrypt_header_with_key_material(
    header: bytes,
    compute_keypair: ComputeKeypair,
    encryption_public_key: str,
    decryption_passphrase: str | None = None,
) -> bytes:
    """Recrypt with a compute keypair that reaches the runner only through its stdin pipe."""
    try:
        return await _run_crypt_runner(
            'recrypt-with-key-material', [],
            decryption_passphrase,
            header=encode_header_payload(header),
            private_key=compute_keypair.private_key,
            public_key=compute_keypair.public_key,
            encryption_key=encryption_public_key)
    except CryptCommandError as e:
        if e.exit_code in (DECRYPTION_KEY_UNUSABLE, KEYPAIR_MISMATCH):
            raise RuntimeError('Stored compute keypair is unusable') from None
        if e.exit_code != HEADER_UNREADABLE:
            raise
        raise _malformed_header() from None


async def crypt4gh_generate_keypair(private_key_path: Path,
                                    public_key_path: Path,
                                    passphrase: str | None,
                                    comment: str,
                                    verbose: bool = False) -> None:
    await _run_crypt_runner('generate-keypair',
                            [
                                '--private-key',
                                str(private_key_path),
                                '--public-key',
                                str(public_key_path),
                                '--comment',
                                comment,
                            ],
                            passphrase)


async def crypt4gh_generate_keypair_material(passphrase: str, comment: str) -> KeypairMaterial:
    """Generate a keypair that leaves the runner only through its stdout pipe."""
    output = await _run_crypt_runner('generate-keypair-material', [], passphrase, comment=comment)
    try:
        generated = json.loads(output)
        return KeypairMaterial(
            public_key=generated['public_key'], private_key=generated['private_key'])
    except (ValueError, KeyError, TypeError):
        raise RuntimeError('Crypt4GH key generation returned invalid output') from None
