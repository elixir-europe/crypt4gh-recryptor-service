"""Keycloak token validation for the compute-key boundary."""

from contextlib import asynccontextmanager
import time
from typing import Annotated, AsyncIterator
from urllib.parse import quote_plus

from crypt4gh_recryptor_service.config import ComputeKeycloakSettings
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx
from pydantic import (BaseModel,
                      BeforeValidator,
                      ConfigDict,
                      Field,
                      SecretStr,
                      StringConstraints,
                      ValidationError)

INTROSPECTION_TIMEOUT_SECS = 5


def str_as_list(value: object) -> object:
    """Wrap a single string in a list; return other values unchanged."""
    return [value] if isinstance(value, str) else value


class IntrospectionClaims(BaseModel):
    """The introspection response claims that decide whether a token is accepted."""
    model_config = ConfigDict(strict=True, extra='ignore', hide_input_in_errors=True)

    active: bool
    iss: str
    sub: Annotated[str, StringConstraints(min_length=1, pattern=r'\S')]
    aud: Annotated[list[str], BeforeValidator(str_as_list)]
    exp: Annotated[float, Field(allow_inf_nan=False)]  # seconds since the Unix epoch

    def valid_for(self, config: ComputeKeycloakSettings) -> bool:
        return (self.active and self.iss == config.issuer and config.audience in self.aud and
                self.exp > time.time())


class InvalidAccessToken(Exception):
    pass


class KeycloakUnavailable(Exception):
    pass


class KeycloakIntrospector:
    """Checks access tokens with the Keycloak token introspection endpoint."""
    def __init__(self,
                 config: ComputeKeycloakSettings,
                 client_secret: SecretStr,
                 client: httpx.AsyncClient):
        self._config = config
        self._client = client
        # OAuth 2.0 requires form-encoding client credentials before Basic authentication.
        self._auth = httpx.BasicAuth(
            quote_plus(config.client_id), quote_plus(client_secret.get_secret_value()))

    @classmethod
    @asynccontextmanager
    async def connect(cls, config: ComputeKeycloakSettings,
                      client_secret: SecretStr) -> AsyncIterator['KeycloakIntrospector']:
        async with httpx.AsyncClient(
                verify=config.tls_context(), timeout=INTROSPECTION_TIMEOUT_SECS,
                trust_env=False) as client:
            yield cls(config, client_secret, client)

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
