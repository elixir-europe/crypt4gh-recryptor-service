"""Unit tests for validating the compute listener settings."""

from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Callable

from crypt4gh_recryptor_service.compute_server import ComputeListenersConfig
from cryptography.hazmat.primitives import serialization
from pydantic import ValidationError
import pytest

from tls_certificates import TlsMaterial

ListenerSettings = dict[str, object]


@pytest.fixture
def listener_settings(tls: Annotated[TlsMaterial, pytest.fixture]) -> ListenerSettings:
    return {
        'use_https': True,
        'host': '127.0.0.1',
        'port': 61358,
        'certfile_path': tls.server_certificate,
        'keyfile_path': tls.server_key,
        'pulsar_host': '127.0.0.1',
        'pulsar_port': 61359,
        'pulsar_client_certificate': str(tls.client_certificate),
    }


def _validate(settings: ListenerSettings, **overrides: object) -> ComputeListenersConfig:
    return ComputeListenersConfig.model_validate(SimpleNamespace(**settings | overrides))


def _rejection(settings: ListenerSettings, **overrides: object) -> ValidationError:
    with pytest.raises(ValidationError) as error:
        _validate(settings, **overrides)
    return error.value


def test_valid_settings_are_accepted(
        tls: Annotated[TlsMaterial, pytest.fixture],
        listener_settings: Annotated[ListenerSettings, pytest.fixture]) -> None:
    config = _validate(listener_settings)

    assert config.pulsar_client_certificate.public_bytes(
        serialization.Encoding.PEM) == tls.client_certificate.read_bytes()


@pytest.mark.parametrize('setting, value',
                         [
                             ('use_https', False),
                             ('host', ' '),
                             ('port', 0),
                             ('port', 65536),
                             ('pulsar_host', ''),
                             ('pulsar_port', -1),
                             ('pulsar_port', 'not-a-port'),
                             ('pulsar_client_certificate', ''),
                             ('certfile_path', 'missing.pem'),
                         ])
def test_invalid_setting_is_named(listener_settings: Annotated[ListenerSettings, pytest.fixture],
                                  setting: str,
                                  value: object) -> None:
    error = _rejection(listener_settings, **{setting: value})

    assert [problem['loc'] for problem in error.errors()] == [(setting,)]


def test_listeners_must_use_different_ports(
        listener_settings: Annotated[ListenerSettings, pytest.fixture]) -> None:
    error = _rejection(listener_settings, pulsar_port=listener_settings['port'])

    assert 'pulsar_port must differ from port' in str(error)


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
                                                         listener_settings: Annotated[
                                                             ListenerSettings, pytest.fixture],
                                                         certificate: Callable[[TlsMaterial], Path],
                                                         message: str) -> None:
    error = _rejection(listener_settings, pulsar_client_certificate=str(certificate(tls)))

    assert [problem['loc'] for problem in error.errors()] == [('pulsar_client_certificate',)]
    assert message in str(error)
