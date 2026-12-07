"""Crypt4GH keys and headers built independently of the service code under test."""

import base64
import io

from crypt4gh import header
from nacl.public import PrivateKey

_PEM_BEGIN = '-----BEGIN CRYPT4GH PUBLIC KEY-----'
_PEM_END = '-----END CRYPT4GH PUBLIC KEY-----'

# The service's 422 detail for any header it cannot use.
MALFORMED_HEADER_DETAIL = 'Malformed or undecryptable crypt4gh_header'


def public_key_text(public_key: bytes) -> str:
    """Crypt4GH public key text for raw key bytes, which need not be a valid key."""
    encoded = base64.b64encode(public_key).decode('ascii')
    return f'{_PEM_BEGIN}\n{encoded}\n{_PEM_END}\n'


def public_key_pem(key: PrivateKey) -> str:
    return public_key_text(bytes(key.public_key))


def public_key_from_pem(pem: str) -> bytes:
    return base64.b64decode(''.join(pem.splitlines()[1:-1]))


def encode_header(header: bytes) -> str:
    """Return the header in the base64 form that the HTTP routes carry."""
    return base64.b64encode(header).decode('ascii')


def sealed_header(recipient_public_key: bytes,
                  session_key: bytes,
                  sender: PrivateKey | None = None) -> bytes:
    """Return a Crypt4GH header that gives session_key to the recipient."""
    sender_key = sender if sender is not None else PrivateKey.generate()
    packet = header.make_packet_data_enc(0, session_key)
    encrypted = header.encrypt(packet, [(0, bytes(sender_key), recipient_public_key)])
    return header.serialize(encrypted)


def header_for(recipient_public_key: bytes,
               session_key: bytes,
               sender: PrivateKey | None = None) -> str:
    """Return a base64 Crypt4GH header that gives session_key to the recipient."""
    return encode_header(sealed_header(recipient_public_key, session_key, sender))


def readable_session_keys(crypt4gh_header: bytes, recipient: PrivateKey) -> list[bytes]:
    """Return the session keys that the recipient can read from a Crypt4GH header."""
    keys, _ = header.deconstruct(io.BytesIO(crypt4gh_header), [(0, bytes(recipient), None)])
    return keys


def session_keys(crypt4gh_header: str, recipient: PrivateKey) -> list[bytes]:
    """Return the session keys that the recipient can read from a base64 Crypt4GH header."""
    return readable_session_keys(base64.b64decode(crypt4gh_header), recipient)


_PADDED = base64.b64encode(b'header-bytes!').decode('ascii')
# Header text that a lenient base64 decoder accepts but strict base64 refuses: only the standard
# alphabet, padding required and no white space.
NON_STRICT_HEADERS = {
    'line break': f'{_PADDED[:8]}\n{_PADDED[8:]}',
    'space': f'{_PADDED[:8]} {_PADDED[8:]}',
    'character outside the alphabet': f'{_PADDED[:8]}!{_PADDED[8:]}',
    'missing padding': _PADDED.rstrip('='),
    'empty': '',
}
