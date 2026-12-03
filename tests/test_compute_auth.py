"""Unit tests for Keycloak configuration, introspection claims and the token dependency."""

import base64
from contextlib import asynccontextmanager
import json
from pathlib import Path
import time
from types import SimpleNamespace
from typing import Annotated, AsyncIterator, Callable, Iterator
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

Outcome = IntrospectionClaims | Exception
Handler = Callable[[httpx.Request], httpx.Response]


def _config(**overrides: str) -> KeycloakConfig:
    return KeycloakConfig.model_validate(SimpleNamespace(**SETTINGS | overrides))


def _claims(**overrides: object) -> dict[str, object]:
    return {
        'active': True,
        'iss': 'https://realm.test',
        'aud': ['compute-service'],
        'exp': int(time.time()) + 300,
        'sub': 'user-a',
    } | overrides


@pytest.fixture
def anyio_backend() -> str:
    return 'asyncio'


@pytest.fixture
def keycloak_config() -> KeycloakConfig:
    return _config()


@pytest.fixture
def compute_settings(tmp_path: Annotated[Path, pytest.fixture],
                     monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> ComputeSettings:
    monkeypatch.chdir(tmp_path)
    for key, value in SETTINGS.items():
        monkeypatch.setenv(f'C4GH_RECRYPTOR_{key.upper()}', value)
    return ComputeSettings()


def test_config_reads_compute_settings(
        compute_settings: Annotated[ComputeSettings, pytest.fixture]) -> None:
    config = KeycloakConfig.model_validate(compute_settings)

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
def test_invalid_config_names_setting_without_disclosing_secret(setting: str, value: str) -> None:
    with pytest.raises(ValidationError) as error:
        _config(**{setting: value})

    assert [problem['loc'] for problem in error.value.errors()] == [(setting,)]
    assert CLIENT_SECRET not in str(error.value)


def test_config_does_not_disclose_client_secret(
        keycloak_config: Annotated[KeycloakConfig, pytest.fixture]) -> None:
    assert CLIENT_SECRET not in repr(keycloak_config)
    assert CLIENT_SECRET not in keycloak_config.model_dump_json()


def test_claims_accept_single_audience_string(
        keycloak_config: Annotated[KeycloakConfig, pytest.fixture]) -> None:
    claims = IntrospectionClaims.model_validate(_claims(aud='compute-service'))

    assert claims.valid_for(keycloak_config)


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
def test_claims_reject_tokens_not_valid_for_this_service(keycloak_config: Annotated[KeycloakConfig,
                                                                                    pytest.fixture],
                                                         overrides: dict[str, object]) -> None:
    claims = IntrospectionClaims.model_validate(_claims(**overrides))

    assert not claims.valid_for(keycloak_config)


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
                             {
                                 'exp': str(int(time.time()) + 300)
                             },
                             {
                                 'exp': '2999-01-01T00:00:00Z'
                             },
                         ])
def test_claims_reject_malformed_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        IntrospectionClaims.model_validate(_claims(**overrides))


@pytest.mark.parametrize('exp', [time.time() + 300, 10**11])
def test_claims_accept_expiry_in_numeric_seconds(keycloak_config: Annotated[KeycloakConfig,
                                                                            pytest.fixture],
                                                 exp: float) -> None:
    claims = IntrospectionClaims.model_validate(_claims(exp=exp))

    assert claims.valid_for(keycloak_config)


@pytest.mark.parametrize('payload',
                         [
                             [],
                             None,
                             {
                                 key: value for key, value in _claims().items() if key != 'exp'
                             },
                         ])
def test_claims_reject_malformed_payloads(payload: object) -> None:
    with pytest.raises(ValidationError):
        IntrospectionClaims.model_validate(payload)


@asynccontextmanager
async def _introspector(handler: Handler, **overrides: str) -> AsyncIterator[KeycloakIntrospector]:
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        yield KeycloakIntrospector(_config(**overrides), client)


def _json_response(payload: object, status_code: int = 200) -> httpx.Response:
    # Standard-library JSON can encode NaN, which a well-behaved client would refuse to send.
    return httpx.Response(
        status_code,
        content=json.dumps(payload).encode(),
        headers={'Content-Type': 'application/json'})


@pytest.mark.anyio
async def test_introspector_sends_token_with_form_encoded_client_credentials() -> None:
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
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
async def test_introspector_reports_unusable_keycloak_responses_as_unavailable(
        response: httpx.Response) -> None:
    async with _introspector(lambda request: response) as introspector:
        with pytest.raises(KeycloakUnavailable):
            await introspector.introspect('access-token')


@pytest.mark.anyio
async def test_introspector_reports_connection_errors_as_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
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
async def test_introspector_rejects_invalid_tokens(payload: object) -> None:
    async with _introspector(lambda request: _json_response(payload)) as introspector:
        with pytest.raises(InvalidAccessToken):
            await introspector.introspect('access-token')


@pytest.mark.anyio
@pytest.mark.parametrize('subject', [None, '', '   ', 123, [], {}])
async def test_introspector_rejects_unusable_subject(subject: object) -> None:
    async with _introspector(lambda request: _json_response(_claims(sub=subject))) as introspector:
        with pytest.raises(InvalidAccessToken):
            await introspector.introspect('access-token')


@pytest.mark.anyio
async def test_introspector_rejects_missing_subject() -> None:
    payload = _claims()
    del payload['sub']
    async with _introspector(lambda request: _json_response(payload)) as introspector:
        with pytest.raises(InvalidAccessToken):
            await introspector.introspect('access-token')


@pytest.mark.anyio
async def test_introspector_preserves_validated_identity() -> None:
    async with _introspector(lambda request: _json_response(_claims(sub='user-a'))) as introspector:
        claims = await introspector.introspect('access-token')
    assert (claims.iss, claims.sub) == ('https://realm.test', 'user-a')


class StubIntrospector:
    def __init__(self, outcome: Outcome) -> None:
        self.outcome = outcome
        self.tokens: list[str] = []

    async def introspect(self, token: str) -> IntrospectionClaims:
        self.tokens.append(token)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


@pytest.fixture
def introspection_outcome() -> Outcome:
    """Parametrize to choose what the stub introspector returns or raises."""
    return IntrospectionClaims.model_validate(_claims())


@pytest.fixture
def stub_introspector(
        introspection_outcome: Annotated[Outcome, pytest.fixture]) -> StubIntrospector:
    return StubIntrospector(introspection_outcome)


@pytest.fixture
def protected_client(
        stub_introspector: Annotated[StubIntrospector, pytest.fixture]) -> Iterator[TestClient]:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[dict[str, StubIntrospector]]:
        yield {'keycloak_introspector': stub_introspector}

    app = FastAPI(lifespan=lifespan)

    @app.get('/protected', dependencies=[Depends(require_compute_token)])
    def protected() -> dict:
        return {}

    with TestClient(app) as client:
        yield client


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
def test_dependency_rejects_missing_bearer_token_without_introspection(
        protected_client: Annotated[TestClient, pytest.fixture],
        stub_introspector: Annotated[StubIntrospector, pytest.fixture],
        headers: dict[str, str]) -> None:
    response = protected_client.get('/protected', headers=headers)

    assert response.status_code == 401
    assert stub_introspector.tokens == []


@pytest.mark.parametrize('introspection_outcome, status_code',
                         [
                             (IntrospectionClaims.model_validate(_claims()), 200),
                             (InvalidAccessToken(), 401),
                             (KeycloakUnavailable(), 503),
                         ])
def test_dependency_maps_introspection_outcome_to_status(
        protected_client: Annotated[TestClient, pytest.fixture],
        stub_introspector: Annotated[StubIntrospector, pytest.fixture],
        status_code: int) -> None:
    response = protected_client.get('/protected', headers={'Authorization': 'Bearer access-token'})

    assert response.status_code == status_code
    assert stub_introspector.tokens == ['access-token']
