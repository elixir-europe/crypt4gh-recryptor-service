"""Durable first claims on one shared local filesystem."""

import base64
import binascii
import fcntl
import json
import os
from pathlib import Path
import tempfile

from nacl.bindings import crypto_kx_server_session_keys
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey


class ClaimConflict(Exception):
    pass


class RegistryUnavailable(Exception):
    pass


def canonical_public_key(value: str) -> str:
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    if len(lines) < 3 or lines[0] != '-----BEGIN CRYPT4GH PUBLIC KEY-----' or lines[-1] != (
            '-----END CRYPT4GH PUBLIC KEY-----'):
        raise ValueError('Invalid Crypt4GH public key')
    try:
        material = base64.b64decode(''.join(lines[1:-1]), validate=True)
    except (ValueError, binascii.Error):
        raise ValueError('Invalid Crypt4GH public key') from None
    if len(material) != 32:
        raise ValueError('Invalid Crypt4GH public key')
    probe = PrivateKey.generate()
    try:
        crypto_kx_server_session_keys(bytes(probe.public_key), bytes(probe), material)
    except CryptoError:
        raise ValueError('Invalid Crypt4GH public key') from None
    encoded = base64.b64encode(material).decode('ascii')
    return f'-----BEGIN CRYPT4GH PUBLIC KEY-----\n{encoded}\n-----END CRYPT4GH PUBLIC KEY-----\n'


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate registry entry')
        result[key] = value
    return result


def _snapshot(path: Path) -> dict[str, list[str]]:
    try:
        with path.open(encoding='utf8') as registry:
            data = json.load(registry, object_pairs_hook=_unique_object)
    except FileNotFoundError:
        try:
            path.lstat()
        except FileNotFoundError:
            return {}
        raise ValueError('Unreadable registry') from None
    if not isinstance(data, dict):
        raise ValueError('Invalid registry')
    for key, identity in data.items():
        if (not isinstance(key, str) or canonical_public_key(key) != key or
                not isinstance(identity, list) or len(identity) != 2 or
                any(not isinstance(part, str) or not part.strip() for part in identity)):
            raise ValueError('Invalid registry')
    return data


def claim(directory: Path, key: str, issuer: str, subject: str) -> None:
    """Claim a canonical key, or confirm its existing owner before returning."""
    registry = directory / 'claim_registry.json'
    lock = directory / 'claim_registry.lock'
    temporary: str | None = None
    try:
        fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, 'r+b') as lock_file:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            snapshot = _snapshot(registry)
            owner = snapshot.get(key)
            if owner is not None and owner != [issuer, subject]:
                raise ClaimConflict
            if owner is None:
                snapshot[key] = [issuer, subject]
                with tempfile.NamedTemporaryFile(mode='w', encoding='utf8', dir=directory,
                                                 delete=False) as output:
                    temporary = output.name
                    json.dump(snapshot, output)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, registry)
                temporary = None
            _sync_directory(directory)
            _sync_directory(directory.parent)
            _sync_directory(directory.parent.parent)
    except ClaimConflict:
        raise
    except (OSError, ValueError, UnicodeError) as error:
        raise RegistryUnavailable from error
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
