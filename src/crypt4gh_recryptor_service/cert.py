from pathlib import Path
from typing import Annotated, TypeVar

from crypt4gh_recryptor_service.config import Settings
from crypt4gh_recryptor_service.util import run_in_subprocess
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from pydantic import FilePath, PlainValidator, TypeAdapter

_Extension = TypeVar('_Extension', bound=x509.ExtensionType)
_file_path = TypeAdapter(FilePath)


def _extension(certificate: x509.Certificate, extension_type: type[_Extension]) -> _Extension:
    try:
        return certificate.extensions.get_extension_for_class(extension_type).value
    except x509.ExtensionNotFound:
        raise ValueError(f'Certificate lacks the {extension_type.__name__} extension') from None


def _load_pinned_client_certificate(path: object) -> x509.Certificate:
    pem = _file_path.validate_python(path).read_bytes()
    certificates = x509.load_pem_x509_certificates(pem)
    if len(certificates) != 1:
        raise ValueError('File must contain exactly one certificate')
    certificate = certificates[0]
    if _extension(certificate, x509.BasicConstraints).ca:
        raise ValueError('Certificate must not be a CA certificate')
    if ExtendedKeyUsageOID.CLIENT_AUTH not in _extension(certificate, x509.ExtendedKeyUsage):
        raise ValueError('Certificate must allow TLS client authentication')
    return certificate


# The single leaf certificate, loaded from a file path, used as the Pulsar TLS trust anchor.
# Keep the loaded certificate: TLS must trust it alone, not other material in the same file.
PinnedClientCertificate = Annotated[x509.Certificate,
                                    PlainValidator(_load_pinned_client_certificate)]


def generate_uvicorn_ssl_cert_options(settings: Settings) -> str:
    if settings.use_https:
        return f'--ssl-certfile {settings.certfile_path} ' \
               f'--ssl-keyfile {settings.keyfile_path} '
    else:
        return ''


def setup_ssl_cert(settings: Settings) -> tuple[Path, Path]:
    run_in_subprocess('mkcert -install', verbose=True)
    certfile_path = settings.certfile_path
    keyfile_path = settings.keyfile_path

    if not (certfile_path.exists() and keyfile_path.exists()):
        run_in_subprocess(
            f'mkcert -cert-file {certfile_path} '
            f'-key-file {keyfile_path} '
            f'{settings.host}',
            verbose=True)

    certfile_path.chmod(mode=0o600)
    keyfile_path.chmod(mode=0o600)
    return certfile_path, keyfile_path
