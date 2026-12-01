"""Crypt4GH keys and headers built independently of the service code under test."""

import base64
import io

from crypt4gh import header
from nacl.public import PrivateKey

_PEM_BEGIN = '-----BEGIN CRYPT4GH PUBLIC KEY-----'
_PEM_END = '-----END CRYPT4GH PUBLIC KEY-----'


def public_key_pem(key: PrivateKey) -> str:
    encoded = base64.b64encode(bytes(key.public_key)).decode('ascii')
    return f'{_PEM_BEGIN}\n{encoded}\n{_PEM_END}\n'


def public_key_from_pem(pem: str) -> bytes:
    return base64.b64decode(''.join(pem.splitlines()[1:-1]))


def header_for(recipient_public_key: bytes,
               session_key: bytes,
               sender: PrivateKey | None = None) -> str:
    """Return a base64 Crypt4GH header that gives session_key to the recipient."""
    sender_key = sender if sender is not None else PrivateKey.generate()
    packet = header.make_packet_data_enc(0, session_key)
    encrypted = header.encrypt(packet, [(0, bytes(sender_key), recipient_public_key)])
    return base64.b64encode(header.serialize(encrypted)).decode()


def session_keys(crypt4gh_header: str, recipient: PrivateKey) -> list[bytes]:
    """Return the session keys that the recipient can read from a base64 Crypt4GH header."""
    keys, _ = header.deconstruct(io.BytesIO(base64.b64decode(crypt4gh_header)),
                                 [(0, bytes(recipient), None)])
    return keys
