"""Crypt4GH key text: the PEM framing of keys, the canonical public key and key pair material.

The runner process and the service process both use this module, so it imports no service
module.
"""

import base64
import binascii
from dataclasses import dataclass
from typing import Literal

from nacl.bindings import crypto_kx_server_session_keys
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey

KeyKind = Literal['PUBLIC', 'PRIVATE']
PUBLIC_KEY_LENGTH = 32


@dataclass(frozen=True)
class KeypairMaterial:
    """A generated key pair; the private key is encrypted with the service passphrase."""
    public_key: str
    private_key: str


def begin_line(kind: KeyKind) -> str:
    return f'-----BEGIN CRYPT4GH {kind} KEY-----'


def end_line(kind: KeyKind) -> str:
    return f'-----END CRYPT4GH {kind} KEY-----'


def to_pem(kind: KeyKind, material: bytes) -> str:
    encoded = base64.b64encode(material).decode('ascii')
    return f'{begin_line(kind)}\n{encoded}\n{end_line(kind)}\n'


def pem_lines(text: str) -> list[str]:
    """The lines of the text without surrounding white space, and without empty lines."""
    return [line.strip() for line in text.splitlines() if line.strip()]


def is_framed(kind: KeyKind, text: str) -> bool:
    """True if the text has the begin line, at least one body line and the end line of kind."""
    lines = pem_lines(text)
    return len(lines) >= 3 and lines[0] == begin_line(kind) and lines[-1] == end_line(kind)


def canonical_public_key(value: str) -> str:
    """The Crypt4GH public key in its one canonical text form; ValueError if it is not one."""
    if not is_framed('PUBLIC', value):
        raise ValueError('Invalid Crypt4GH public key')
    try:
        material = base64.b64decode(''.join(pem_lines(value)[1:-1]), validate=True)
    except (ValueError, binascii.Error):
        raise ValueError('Invalid Crypt4GH public key') from None
    if len(material) != PUBLIC_KEY_LENGTH:
        raise ValueError('Invalid Crypt4GH public key')
    probe = PrivateKey.generate()
    try:
        crypto_kx_server_session_keys(bytes(probe.public_key), bytes(probe), material)
    except CryptoError:
        raise ValueError('Invalid Crypt4GH public key') from None
    return to_pem('PUBLIC', material)
