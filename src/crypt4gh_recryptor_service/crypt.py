import asyncio
from base64 import b64decode, b64encode
from binascii import Error as BinasciiError
import json
import os
from pathlib import Path
import sys

from crypt4gh_recryptor_service.crypt_runner import DECRYPTION_KEY_UNUSABLE, HEADER_UNREADABLE
from fastapi import HTTPException

MALFORMED_HEADER_DETAIL = 'Malformed or undecryptable crypt4gh_header'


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
    # Do not inherit a credential even when it came from a differently named
    # environment variable. Only the pipe carries it to the child.
    env = {
        name: value for name,
        value in os.environ.items() if name != 'C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE' and
        (not passphrase or (passphrase not in name and passphrase not in value))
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
    if process.returncode:
        raise CryptCommandError(operation, process.returncode)
    return stdout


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


async def crypt4gh_generate_keypair(private_key_path: Path,
                                    public_key_path: Path,
                                    passphrase: str,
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
