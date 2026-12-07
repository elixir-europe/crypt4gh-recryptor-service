from pathlib import Path
import subprocess
from typing import TYPE_CHECKING, TypeVar

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

if TYPE_CHECKING:
    from crypt4gh_recryptor_service.config import ServiceSettings

_Extension = TypeVar('_Extension', bound=x509.ExtensionType)


def _extension(certificate: x509.Certificate, extension_type: type[_Extension]) -> _Extension:
    try:
        return certificate.extensions.get_extension_for_class(extension_type).value
    except x509.ExtensionNotFound:
        raise ValueError(f'Certificate lacks the {extension_type.__name__} extension') from None


def load_pinned_client_certificate(path: Path) -> x509.Certificate:
    """Load the single leaf certificate used as the Pulsar TLS trust anchor.

    Keep the loaded certificate: TLS must trust it alone, not other material in the same file.
    """
    certificates = x509.load_pem_x509_certificates(path.read_bytes())
    if len(certificates) != 1:
        raise ValueError('File must contain exactly one certificate')
    certificate = certificates[0]
    if _extension(certificate, x509.BasicConstraints).ca:
        raise ValueError('Certificate must not be a CA certificate')
    if ExtendedKeyUsageOID.CLIENT_AUTH not in _extension(certificate, x509.ExtendedKeyUsage):
        raise ValueError('Certificate must allow TLS client authentication')
    return certificate


def _mkcert(*arguments: str) -> None:
    """Run mkcert with each argument as one argument, without a shell."""
    command = ['mkcert', *arguments]
    print(f'Running: {" ".join(command)}', flush=True)
    subprocess.run(command, check=True)


def setup_ssl_cert(settings: 'ServiceSettings') -> tuple[Path, Path]:
    _mkcert('-install')
    certfile_path = settings.cert_path
    keyfile_path = settings.key_path

    if not (certfile_path.exists() and keyfile_path.exists()):
        for directory in {certfile_path.parent, keyfile_path.parent}:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _mkcert('-cert-file', str(certfile_path), '-key-file', str(keyfile_path), settings.host)

    certfile_path.chmod(mode=0o600)
    keyfile_path.chmod(mode=0o600)
    return certfile_path, keyfile_path
