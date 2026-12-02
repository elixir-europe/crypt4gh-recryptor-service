"""Disposable certificates for tests that exercise real TLS handshakes."""

import base64
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path
from typing import NamedTuple, Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

Identity = tuple[rsa.RSAPrivateKey, x509.Certificate]
LOCAL_NAMES = ('localhost', '127.0.0.1')


class CertificateAuthority:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test CA')])
        now = datetime.now(timezone.utc)
        self.certificate = (
            x509.CertificateBuilder().subject_name(self.name).issuer_name(self.name).public_key(
                self.key.public_key()).serial_number(
                    x509.random_serial_number()).not_valid_before(now - timedelta(
                        minutes=1)).not_valid_after(now + timedelta(days=1)).add_extension(
                            x509.BasicConstraints(ca=True, path_length=None),
                            critical=True).add_extension(
                                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()),
                                critical=False).add_extension(
                                    x509.KeyUsage(
                                        digital_signature=True,
                                        content_commitment=False,
                                        key_encipherment=False,
                                        data_encipherment=False,
                                        key_agreement=False,
                                        key_cert_sign=True,
                                        crl_sign=True,
                                        encipher_only=False,
                                        decipher_only=False),
                                    critical=True).sign(self.key, hashes.SHA256()))

    def issue_server(self, names: Sequence[str] = LOCAL_NAMES) -> Identity:
        return self._issue(names[0], ExtendedKeyUsageOID.SERVER_AUTH, alt_names=names)

    def issue_client(self, name: str, *, expired: bool = False) -> Identity:
        return self._issue(name, ExtendedKeyUsageOID.CLIENT_AUTH, expired=expired)

    def _issue(self,
               name: str,
               usage: x509.ObjectIdentifier,
               *,
               expired: bool = False,
               alt_names: Sequence[str] = LOCAL_NAMES) -> Identity:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        valid_from = now - (timedelta(days=2) if expired else timedelta(minutes=1))
        valid_until = now - timedelta(days=1) if expired else now + timedelta(days=1)
        certificate = (
            x509.CertificateBuilder().subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)
                           ])).issuer_name(self.name).public_key(key.public_key()).serial_number(
                               x509.random_serial_number()).not_valid_before(valid_from).
            not_valid_after(valid_until).add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True).add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                    critical=False).add_extension(x509.ExtendedKeyUsage(
                        [usage]), critical=False).add_extension(
                            x509.SubjectAlternativeName([_general_name(n) for n in alt_names]),
                            critical=False).sign(self.key, hashes.SHA256()))
        return key, certificate


def _general_name(name: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def write_identity(directory: Path, name: str, key: rsa.RSAPrivateKey,
                   cert: x509.Certificate) -> tuple[Path, Path]:
    cert_path = directory / f'{name}.pem'
    key_path = directory / f'{name}-key.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM,
                          serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()))
    return cert_path, key_path


def trusted_certificate_pem(cert: x509.Certificate) -> bytes:
    """OpenSSL's TRUSTED CERTIFICATE form, which X.509 parsers do not count as a certificate."""
    encoded = base64.encodebytes(cert.public_bytes(serialization.Encoding.DER))
    return b'-----BEGIN TRUSTED CERTIFICATE-----\n%s-----END TRUSTED CERTIFICATE-----\n' % encoded


class TlsMaterial(NamedTuple):
    """A test CA with a server identity and the pinned Pulsar client identity."""
    authority: CertificateAuthority
    directory: Path
    ca: Path
    server_certificate: Path
    server_key: Path
    client_certificate: Path
    client_key: Path


def create_tls_material(directory: Path, *, expired_client: bool = False) -> TlsMaterial:
    authority = CertificateAuthority()
    ca = directory / 'ca.pem'
    ca.write_bytes(authority.certificate.public_bytes(serialization.Encoding.PEM))
    server = write_identity(directory, 'server', *authority.issue_server())
    client = write_identity(directory,
                            'client',
                            *authority.issue_client('pulsar', expired=expired_client))
    return TlsMaterial(authority, directory, ca, *server, *client)
