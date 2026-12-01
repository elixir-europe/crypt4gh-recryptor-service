from pathlib import Path
import re
import ssl

from crypt4gh_recryptor_service.util import run_in_subprocess
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID


class PinnedClientCertificate:
    """A single client certificate used as the Pulsar TLS trust anchor."""

    def __init__(self, path: str):
        self.path = Path(path)

    def validate(self) -> None:
        try:
            certificate = self._read_certificate()
            self._check_usage(certificate)
            self._check_tls_support()
        except (OSError, ValueError, x509.ExtensionNotFound):
            raise ValueError('Required compute authentication configuration is missing') from None

    def _read_certificate(self) -> x509.Certificate:
        pem = self.path.read_bytes()
        if not re.fullmatch(rb'\s*-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+'
                            rb'-----END CERTIFICATE-----\s*', pem):
            raise ValueError
        return x509.load_pem_x509_certificate(pem)

    @staticmethod
    def _check_usage(certificate: x509.Certificate) -> None:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        usages = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if constraints.ca or ExtendedKeyUsageOID.CLIENT_AUTH not in usages:
            raise ValueError

    def _check_tls_support(self) -> None:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_verify_locations(cafile=str(self.path))
        if not hasattr(ssl, 'VERIFY_X509_PARTIAL_CHAIN'):
            raise ValueError


def generate_uvicorn_ssl_cert_options(settings):
    if settings.use_https:
        return f'--ssl-certfile {settings.certfile_path} ' \
               f'--ssl-keyfile {settings.keyfile_path} '
    else:
        return ''


def setup_ssl_cert(settings):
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
