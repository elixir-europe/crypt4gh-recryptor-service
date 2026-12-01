"""Unit tests for Keycloak configuration, introspection claims and the token dependency."""

import base64
from contextlib import asynccontextmanager
import json
import time
from types import SimpleNamespace
from urllib.parse import parse_qs

from crypt4gh_recryptor_service.compute_auth import (IntrospectionClaims,
                                                     InvalidAccessToken,
                                                     KeycloakConfig,
                                                     KeycloakIntrospector,
                                                     KeycloakUnavailable,
                                                     require_compute_token)
from crypt4gh_recryptor_service.config import ComputeSettings
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
import httpx
from pydantic import ValidationError
import pytest

CLIENT_SECRET = 'non-secret-test-client-secret'
SETTINGS = {
    'keycloak_introspection_url': 'https://keycloak.test/introspect',
    'keycloak_ca': '',
    'keycloak_issuer': 'https://realm.test',
    'keycloak_audience': 'compute-service',
    'keycloak_client_id': 'test-compute-client',
    'keycloak_client_secret': CLIENT_SECRET,
}


def _config(**overrides) -> KeycloakConfig:
    return KeycloakConfig.model_validate(SimpleNamespace(**(SETTINGS | overrides)))


@pytest.fixture
def anyio_backend():
    return 'asyncio'


def _claims(**overrides) -> dict:
    return {
        'active': True,
        'iss': 'https://realm.test',
        'aud': ['compute-service'],
        'exp': int(time.time()) + 300,
    } | overrides


def test_config_reads_compute_settings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for key, value in SETTINGS.items():
        monkeypatch.setenv(f'C4GH_RECRYPTOR_{key.upper()}', value)

    config = KeycloakConfig.model_validate(ComputeSettings())

    assert str(config.introspection_url) == SETTINGS['keycloak_introspection_url']
    assert config.ca is None
    assert config.client_secret.get_secret_value() == CLIENT_SECRET


@pytest.mark.parametrize(
    'setting, value',
    [
        ('keycloak_introspection_url', ''),
        ('keycloak_introspection_url', 'http://keycloak.test/introspect'),
        ('keycloak_introspection_url', f'https://client:{CLIENT_SECRET}@keycloak.test/introspect'),
        ('keycloak_ca', 'missing-ca.pem'),
        ('keycloak_issuer', ''),
        ('keycloak_audience', ''),
        ('keycloak_client_id', ''),
        ('keycloak_client_secret', ''),
    ])
def test_invalid_config_names_setting_without_disclosing_secret(setting, value):
    with pytest.raises(ValidationError) as error:
        _config(**{setting: value})

    assert [problem['loc'] for problem in error.value.errors()] == [(setting,)]
    assert CLIENT_SECRET not in str(error.value)


def test_config_does_not_disclose_client_secret():
    config = _config()

    assert CLIENT_SECRET not in repr(config)
    assert CLIENT_SECRET not in config.model_dump_json()


def test_claims_accept_single_audience_string():
    claims = IntrospectionClaims.model_validate(_claims(aud='compute-service'))

    assert claims.valid_for(_config())


@pytest.mark.parametrize('overrides',
                         [
                             {
                                 'active': False
                             },
                             {
                                 'iss': 'https://other-realm.test'
                             },
                             {
                                 'aud': ['other-service']
                             },
                             {
                                 'exp': int(time.time()) - 1
                             },
                         ])
def test_claims_reject_tokens_not_valid_for_this_service(overrides):
    claims = IntrospectionClaims.model_validate(_claims(**overrides))

    assert not claims.valid_for(_config())


@pytest.mark.parametrize('overrides',
                         [
                             {
                                 'active': 1
                             },
                             {
                                 'active': None
                             },
                             {
                                 'iss': None
                             },
                             {
                                 'aud': None
                             },
                             {
                                 'aud': ['compute-service', 42]
                             },
                             {
                                 'exp': None
                             },
                             {
                                 'exp': True
                             },
                             {
                                 'exp': float('nan')
                             },
                             {
                                 'exp': float('inf')
                             },
                             {
                                 'exp': 10**400
                             },
                         ])
def test_claims_reject_malformed_values(overrides):
    with pytest.raises(ValidationError):
        IntrospectionClaims.model_validate(_claims(**overrides))


@pytest.mark.parametrize('payload',
                         [
                             [],
                             None,
                             {
                                 key: value for key, value in _claims().items() if key != 'exp'
                             },
                         ])
def test_claims_reject_malformed_payloads(payload):
    with pytest.raises(ValidationError):
        IntrospectionClaims.model_validate(payload)


@asynccontextmanager
async def _introspector(handler, **overrides):
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        yield KeycloakIntrospector(_config(**overrides), client)


def _json_response(payload, status_code=200):
    # Standard-library JSON can encode NaN, which a well-behaved client would refuse to send.
    return httpx.Response(
        status_code,
        content=json.dumps(payload).encode(),
        headers={'Content-Type': 'application/json'})


@pytest.mark.anyio
async def test_introspector_sends_token_with_form_encoded_client_credentials():
    requests = []

    def handler(request):
        requests.append(request)
        return _json_response(_claims())

    async with _introspector(
            handler, keycloak_client_id='client:id',
            keycloak_client_secret='p@ss word') as introspector:
        claims = await introspector.introspect('access-token')

    assert claims.aud == ['compute-service']
    request, = requests
    assert str(request.url) == SETTINGS['keycloak_introspection_url']
    assert parse_qs(request.content.decode()) == {'token': ['access-token']}
    expected = base64.b64encode(b'client%3Aid:p%40ss+word').decode()
    assert request.headers['Authorization'] == f'Basic {expected}'


@pytest.mark.anyio
@pytest.mark.parametrize('response',
                         [
                             _json_response({'error': 'unavailable'}, status_code=503),
                             httpx.Response(200, content=b'{not json'),
                         ])
async def test_introspector_reports_unusable_keycloak_responses_as_unavailable(response):
    async with _introspector(lambda request: response) as introspector:
        with pytest.raises(KeycloakUnavailable):
            await introspector.introspect('access-token')


@pytest.mark.anyio
async def test_introspector_reports_connection_errors_as_unavailable():
    def handler(request):
        raise httpx.ConnectError('refused', request=request)

    async with _introspector(handler) as introspector:
        with pytest.raises(KeycloakUnavailable):
            await introspector.introspect('access-token')


@pytest.mark.anyio
@pytest.mark.parametrize('payload', [
    _claims(active=False),
    _claims(exp=float('nan')),
    [],
])
async def test_introspector_rejects_invalid_tokens(payload):
    async with _introspector(lambda request: _json_response(payload)) as introspector:
        with pytest.raises(InvalidAccessToken):
            await introspector.introspect('access-token')


class StubIntrospector:
    def __init__(self, outcome):
        self.outcome = outcome
        self.tokens = []

    async def introspect(self, token):
        self.tokens.append(token)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def _protected_client(introspector) -> TestClient:
    @asynccontextmanager
    async def lifespan(_app):
        yield {'keycloak_introspector': introspector}

    app = FastAPI(lifespan=lifespan)

    @app.get('/protected', dependencies=[Depends(require_compute_token)])
    def protected():
        return {}

    return TestClient(app)


@pytest.mark.parametrize('headers',
                         [
                             {},
                             {
                                 'Authorization': 'Basic access-token'
                             },
                             {
                                 'Authorization': 'Bearer access token'
                             },
                         ])
def test_dependency_rejects_missing_bearer_token_without_introspection(headers):
    introspector = StubIntrospector(IntrospectionClaims.model_validate(_claims()))

    with _protected_client(introspector) as client:
        response = client.get('/protected', headers=headers)

    assert response.status_code == 401
    assert introspector.tokens == []


@pytest.mark.parametrize('outcome, status_code',
                         [
                             (IntrospectionClaims.model_validate(_claims()), 200),
                             (InvalidAccessToken(), 401),
                             (KeycloakUnavailable(), 503),
                         ])
def test_dependency_maps_introspection_outcome_to_status(outcome, status_code):
    introspector = StubIntrospector(outcome)

    with _protected_client(introspector) as client:
        response = client.get('/protected', headers={'Authorization': 'Bearer access-token'})

    assert response.status_code == status_code
    assert introspector.tokens == ['access-token']
