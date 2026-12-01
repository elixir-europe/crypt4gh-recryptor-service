import asyncio
import json
import os
from pathlib import Path
import sys

from crypt4gh_recryptor_service.storage import HeaderFile
from fastapi import HTTPException


class CryptCommandError(RuntimeError):
    def __init__(self, operation: str, exit_code: int):
        self.exit_code = exit_code
        super().__init__(f'Crypt4GH {operation} failed with exit status {exit_code}')


async def _run_crypt_runner(operation: str, arguments: list[str], passphrase: str | None) -> None:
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
    try:
        await process.communicate(json.dumps({'passphrase': passphrase}).encode())
    except asyncio.CancelledError:
        process.kill()
        await process.wait()
        raise
    if process.returncode:
        raise CryptCommandError(operation, process.returncode)


async def crypt4gh_recrypt_header(
    in_header_file: HeaderFile,
    decryption_key_path: Path,
    encryption_key_path: Path,
    decryption_passphrase: str | None = None,
    verbose: bool = False,
) -> HeaderFile:
    headers_dir = in_header_file.path.parent
    out_header_file = HeaderFile(headers_dir)

    try:
        await _run_crypt_runner('recrypt',
                                [
                                    '--encryption-key',
                                    str(encryption_key_path),
                                    '--input',
                                    str(in_header_file.path),
                                    '--output',
                                    str(out_header_file.path),
                                    '--decryption-key',
                                    str(decryption_key_path),
                                ],
                                decryption_passphrase)
    except CryptCommandError as e:
        if e.exit_code not in (1, 3):
            raise
        raise HTTPException(
            status_code=422, detail='Malformed or undecryptable crypt4gh_header') from None

    out_header_file.read_from_storage()
    return out_header_file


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
