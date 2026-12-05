"""Real Crypt4GH and OpenSSH key files built independently of the service code under test."""

import base64
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from nacl.bindings import crypto_sign_ed25519_pk_to_curve25519
from nacl.public import PrivateKey

from crypt4gh_test_data import public_key_pem

_PRIVATE_BEGIN = '-----BEGIN CRYPT4GH PRIVATE KEY-----'
_PRIVATE_END = '-----END CRYPT4GH PRIVATE KEY-----'


def write_crypt4gh_private_key(path: Path, key: PrivateKey, passphrase: str | None) -> None:
    """Write a Crypt4GH private key with the library encoder, without its umask change."""
    from crypt4gh.keys import c4gh
    encoded = c4gh.encode_private_key(key, passphrase.encode() if passphrase else None, None)
    path.write_text(
        f"{_PRIVATE_BEGIN}\n{base64.b64encode(encoded).decode('ascii')}\n{_PRIVATE_END}\n")


def write_crypt4gh_public_key(path: Path, key: PrivateKey) -> None:
    path.write_text(public_key_pem(key))


def write_raw_crypt4gh_public_key(path: Path, public_key: bytes) -> None:
    encoded = base64.b64encode(public_key).decode('ascii')
    path.write_text(f'-----BEGIN CRYPT4GH PUBLIC KEY-----\n{encoded}\n'
                    '-----END CRYPT4GH PUBLIC KEY-----\n')


def new_openssh_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def write_openssh_private_key(path: Path,
                              key: ed25519.Ed25519PrivateKey | rsa.RSAPrivateKey,
                              passphrase: str | None) -> None:
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase.encode())
        if passphrase else serialization.NoEncryption())
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM,
                          serialization.PrivateFormat.OpenSSH,
                          encryption))


def write_openssh_public_key(path: Path,
                             key: ed25519.Ed25519PrivateKey | rsa.RSAPrivateKey) -> None:
    path.write_bytes(key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                   serialization.PublicFormat.OpenSSH) + b'\n')


def openssh_x25519_public_key(key: ed25519.Ed25519PrivateKey) -> bytes:
    """The Crypt4GH (X25519) public key that corresponds to an OpenSSH Ed25519 key."""
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return crypto_sign_ed25519_pk_to_curve25519(raw)


def new_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
