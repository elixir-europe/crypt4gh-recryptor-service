"""Unit tests for validating the compute listener settings."""

from types import SimpleNamespace

from crypt4gh_recryptor_service.compute_server import ComputeListenersConfig
from cryptography.hazmat.primitives import serialization
from pydantic import ValidationError
import pytest


def _settings(tls, **overrides):
    return SimpleNamespace(
        **{
            'use_https': True,
            'host': '127.0.0.1',
            'port': 61358,
            'certfile_path': tls.server_certificate,
            'keyfile_path': tls.server_key,
            'pulsar_host': '127.0.0.1',
            'pulsar_port': 61359,
            'pulsar_client_certificate': str(tls.client_certificate),
        } | overrides)


def _rejected_settings(tls, **overrides):
    with pytest.raises(ValidationError) as error:
        ComputeListenersConfig.model_validate(_settings(tls, **overrides))
    return error.value


def test_valid_settings_are_accepted(tls):
    config = ComputeListenersConfig.model_validate(_settings(tls))

    assert config.pulsar_client_certificate == tls.client_certificate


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
def test_invalid_setting_is_named(tls, setting, value):
    error = _rejected_settings(tls, **{setting: value})

    assert [problem['loc'] for problem in error.errors()] == [(setting,)]


def test_listeners_must_use_different_ports(tls):
    error = _rejected_settings(tls, pulsar_port=61358)

    assert 'pulsar_port must differ from port' in str(error)


def _pem_file(tls, name, *certificates):
    path = tls.directory / name
    path.write_bytes(b''.join(
        certificate.public_bytes(serialization.Encoding.PEM) for certificate in certificates))
    return path


@pytest.mark.parametrize(
    'certificate, message',
    [
        (lambda tls: tls.ca, 'must not be a CA certificate'),
        (lambda tls: tls.server_certificate, 'must allow TLS client authentication'),
        (lambda tls: _pem_file(tls,
                               'bundle.pem',
                               tls.authority.issue_client('a')[1],
                               tls.authority.issue_client('b')[1]),
         'exactly one certificate'),
        (lambda tls: tls.client_key, 'Unable to load PEM file'),
    ])
def test_pinned_certificate_must_be_a_single_client_leaf(tls, certificate, message):
    error = _rejected_settings(tls, pulsar_client_certificate=str(certificate(tls)))

    assert [problem['loc'] for problem in error.errors()] == [('pulsar_client_certificate',)]
    assert message in str(error)
