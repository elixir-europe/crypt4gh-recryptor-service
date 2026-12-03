"""Keycloak token validation for the compute-key boundary."""

from contextlib import asynccontextmanager
import ssl
import time
from typing import Annotated, AsyncIterator
from urllib.parse import quote_plus

from crypt4gh_recryptor_service.util import str_as_list
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx
from pydantic import (AfterValidator,
                      BaseModel,
                      BeforeValidator,
                      ConfigDict,
                      Field,
                      FilePath,
                      HttpUrl,
                      SecretStr,
                      StringConstraints,
                      UrlConstraints,
                      ValidationError)
from starlette.types import Lifespan

INTROSPECTION_TIMEOUT_SECS = 5

NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]


def _without_credentials(url: HttpUrl) -> HttpUrl:
    if url.username is not None or url.password is not None:
        raise ValueError('URL must not contain credentials')
    return url


HttpsUrlWithoutCredentials = Annotated[HttpUrl,
                                       UrlConstraints(allowed_schemes=['https']),
                                       AfterValidator(_without_credentials)]
OptionalFilePath = Annotated[FilePath | None, BeforeValidator(lambda path: path or None)]


class KeycloakConfig(BaseModel):
    """Validated settings for checking access tokens through Keycloak introspection."""
    model_config = ConfigDict(frozen=True, from_attributes=True, hide_input_in_errors=True)

    introspection_url: HttpsUrlWithoutCredentials = Field(
        validation_alias='keycloak_introspection_url')
    ca: OptionalFilePath = Field(default=None, validation_alias='keycloak_ca')
    issuer: NonEmptyStr = Field(validation_alias='keycloak_issuer')
    audience: NonEmptyStr = Field(validation_alias='keycloak_audience')
    client_id: NonEmptyStr = Field(validation_alias='keycloak_client_id')
    client_secret: SecretStr = Field(min_length=1, validation_alias='keycloak_client_secret')

    def tls_context(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=str(self.ca) if self.ca else None)


class IntrospectionClaims(BaseModel):
    """The introspection response claims that decide whether a token is accepted."""
    model_config = ConfigDict(strict=True, extra='ignore', hide_input_in_errors=True)

    active: bool
    iss: str
    sub: Annotated[str, StringConstraints(min_length=1, pattern=r'\S')]
    aud: Annotated[list[str], BeforeValidator(str_as_list)]
    exp: Annotated[float, Field(allow_inf_nan=False)]  # seconds since the Unix epoch

    def valid_for(self, config: KeycloakConfig) -> bool:
        return (self.active and self.iss == config.issuer and config.audience in self.aud and
                self.exp > time.time())


class InvalidAccessToken(Exception):
    pass


class KeycloakUnavailable(Exception):
    pass


class KeycloakIntrospector:
    """Checks access tokens with the Keycloak token introspection endpoint."""
    def __init__(self, config: KeycloakConfig, client: httpx.AsyncClient):
        self._config = config
        self._client = client
        # OAuth 2.0 requires form-encoding client credentials before Basic authentication.
        self._auth = httpx.BasicAuth(
            quote_plus(config.client_id), quote_plus(config.client_secret.get_secret_value()))

    @classmethod
    @asynccontextmanager
    async def connect(cls, config: KeycloakConfig) -> AsyncIterator['KeycloakIntrospector']:
        async with httpx.AsyncClient(
                verify=config.tls_context(), timeout=INTROSPECTION_TIMEOUT_SECS,
                trust_env=False) as client:
            yield cls(config, client)

    async def introspect(self, token: str) -> IntrospectionClaims:
        try:
            response = await self._client.post(
                str(self._config.introspection_url), data={'token': token}, auth=self._auth)
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError):
            raise KeycloakUnavailable from None

        try:
            claims = IntrospectionClaims.model_validate(payload)
        except ValidationError:
            raise InvalidAccessToken from None
        if not claims.valid_for(self._config):
            raise InvalidAccessToken
        return claims


def keycloak_lifespan(config: KeycloakConfig) -> Lifespan[FastAPI]:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[dict]:
        async with KeycloakIntrospector.connect(config) as introspector:
            yield {'keycloak_introspector': introspector}

    return lifespan


bearer = HTTPBearer(auto_error=False)


async def require_compute_token(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> IntrospectionClaims:
    if credentials is None or ' ' in credentials.credentials:
        raise HTTPException(status_code=401, detail='Authentication required')
    introspector: KeycloakIntrospector = request.state.keycloak_introspector
    try:
        return await introspector.introspect(credentials.credentials)
    except InvalidAccessToken:
        raise HTTPException(status_code=401, detail='Invalid access token') from None
    except KeycloakUnavailable:
        raise HTTPException(status_code=503, detail='Authentication unavailable') from None
