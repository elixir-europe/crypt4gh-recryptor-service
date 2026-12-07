"""Unit tests for the settings of the compute listeners."""

from pathlib import Path
from typing import Annotated, Callable

from crypt4gh_recryptor_service.config import ComputeSettings, PulsarSettings
from crypt4gh_recryptor_service.settings_types import WORKING_DIR_CONTEXT
from cryptography.hazmat.primitives import serialization
from pydantic import ValidationError
import pytest

from service_settings import as_yaml_mapping, placeholder_compute_settings
from tls_certificates import TlsMaterial

PulsarValues = dict[str, object]


@pytest.fixture
def pulsar_values(tls: Annotated[TlsMaterial, pytest.fixture]) -> PulsarValues:
    return {
        'host': '127.0.0.1',
        'port': 61359,
        'client_certificate_path': str(tls.client_certificate),
    }


def _validate(values: PulsarValues, **overrides: object) -> PulsarSettings:
    return PulsarSettings.model_validate(
        values | overrides, context={WORKING_DIR_CONTEXT: Path('/nonexistent')})


def _rejection(values: PulsarValues, **overrides: object) -> ValidationError:
    with pytest.raises(ValidationError) as error:
        _validate(values, **overrides)
    return error.value


def test_valid_settings_load_the_pinned_certificate(
        tls: Annotated[TlsMaterial, pytest.fixture],
        pulsar_values: Annotated[PulsarValues, pytest.fixture]) -> None:
    pulsar = _validate(pulsar_values)

    assert pulsar.client_certificate.public_bytes(
        serialization.Encoding.PEM) == tls.client_certificate.read_bytes()


@pytest.mark.parametrize('setting, value',
                         [
                             ('host', ' '),
                             ('port', 0),
                             ('port', 65536),
                             ('port', 'not-a-port'),
                             ('client_certificate_path', ''),
                             ('client_certificate_path', 'missing.pem'),
                         ])
def test_invalid_setting_is_named(pulsar_values: Annotated[PulsarValues, pytest.fixture],
                                  setting: str,
                                  value: object) -> None:
    error = _rejection(pulsar_values, **{setting: value})

    assert [problem['loc'] for problem in error.errors()] == [(setting,)]


def test_listeners_must_use_different_ports(tmp_path: Annotated[Path, pytest.fixture],
                                            tls: Annotated[TlsMaterial, pytest.fixture]) -> None:
    values = placeholder_compute_settings(tmp_path, tls) | {'port': 61359, 'pulsar.port': 61359}

    with pytest.raises(ValidationError) as error:
        ComputeSettings.model_validate(
            as_yaml_mapping(values), context={WORKING_DIR_CONTEXT: tmp_path})

    assert 'pulsar.port must differ from port' in str(error.value)


def _bundle(tls: TlsMaterial) -> Path:
    path = tls.directory / 'bundle.pem'
    certificates = [tls.authority.issue_client(name)[1] for name in ('a', 'b')]
    path.write_bytes(b''.join(
        certificate.public_bytes(serialization.Encoding.PEM) for certificate in certificates))
    return path


@pytest.mark.parametrize(
    'certificate, message',
    [
        (lambda tls: tls.ca, 'must not be a CA certificate'),
        (lambda tls: tls.server_certificate, 'must allow TLS client authentication'),
        (_bundle, 'exactly one certificate'),
        (lambda tls: tls.client_key, 'Unable to load PEM file'),
    ])
def test_pinned_certificate_must_be_a_single_client_leaf(tls: Annotated[TlsMaterial,
                                                                        pytest.fixture],
                                                         pulsar_values: Annotated[PulsarValues,
                                                                                  pytest.fixture],
                                                         certificate: Callable[[TlsMaterial], Path],
                                                         message: str) -> None:
    error = _rejection(pulsar_values, client_certificate_path=str(certificate(tls)))

    assert [problem['loc'] for problem in error.errors()] == [('client_certificate_path',)]
    assert message in str(error)
