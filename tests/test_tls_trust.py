"""Which certificates the outgoing HTTPS clients trust.

Without a `ca_path` setting, a client trusts the operating system's trust store, as the browser
does. With a `ca_path` setting, it trusts only the CA certificates in that file.
"""

from pathlib import Path
import ssl
from typing import Annotated, Any, Protocol

from crypt4gh_recryptor_service.config import ComputeSettings
from crypt4gh_recryptor_service.settings_types import WORKING_DIR_CONTEXT
from cryptography import x509
import pytest
import truststore

from service_settings import as_yaml_mapping, placeholder_compute_settings, user_settings
from tls_certificates import TlsMaterial

TmpPath = Annotated[Path, pytest.fixture]
Tls = Annotated[TlsMaterial, pytest.fixture]
SECTIONS = ['user keycloak', 'user compute', 'compute keycloak', 'compute openbao']


class TlsClientSettings(Protocol):
    """A settings section of a server that the service connects to."""
    def tls_context(self) -> ssl.SSLContext:
        ...


def _section(name: str, directory: Path, tls: TlsMaterial,
             ca_path: str | None) -> TlsClientSettings:
    mode, section = name.split()
    settings: dict[str, Any] = {f'{section}.ca_path': ca_path}
    if mode == 'user':
        return getattr(user_settings(directory, settings), section)
    values = as_yaml_mapping(placeholder_compute_settings(directory, tls) | settings)
    compute = ComputeSettings.model_validate(values, context={WORKING_DIR_CONTEXT: directory})
    return getattr(compute, section)


@pytest.mark.parametrize('name', SECTIONS)
def test_without_a_ca_path_the_operating_system_trust_store_is_used(tmp_path: TmpPath,
                                                                    tls: Tls,
                                                                    name: str) -> None:
    context = _section(name, tmp_path, tls, None).tls_context()

    assert isinstance(context, truststore.SSLContext)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


@pytest.mark.parametrize('name', SECTIONS)
def test_with_a_ca_path_only_its_certificates_are_trusted(tmp_path: TmpPath, tls: Tls,
                                                          name: str) -> None:
    context = _section(name, tmp_path, tls, str(tls.ca)).tls_context()

    assert not isinstance(context, truststore.SSLContext)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    expected = x509.load_pem_x509_certificate(tls.ca.read_bytes())
    trusted = [
        x509.load_der_x509_certificate(der) for der in context.get_ca_certs(binary_form=True)
    ]
    assert trusted == [expected]
