"""Keycloak token validation for the compute-key boundary."""

import math
import ssl
import time
from typing import Annotated
from urllib.parse import quote_plus, urlparse

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx
from pydantic import (BaseModel, ConfigDict, StrictBool, StrictFloat, StrictInt, StrictStr,
                      ValidationError)

from crypt4gh_recryptor_service.config import ComputeSettings, get_compute_settings


def keycloak_is_configured(settings: ComputeSettings) -> bool:
    try:
        endpoint = urlparse(settings.keycloak_introspection_url)
        return bool(endpoint.scheme == 'https' and endpoint.hostname and
                    endpoint.username is None and endpoint.password is None and
                    all((settings.keycloak_issuer, settings.keycloak_audience,
                         settings.keycloak_client_id, settings.keycloak_client_secret)))
    except ValueError:
        return False


def keycloak_tls_context(settings: ComputeSettings) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=settings.keycloak_ca or None)


class IntrospectionClaims(BaseModel):
    model_config = ConfigDict(strict=True, extra='ignore', allow_inf_nan=False)

    active: StrictBool
    iss: StrictStr
    aud: StrictStr | list[StrictStr]
    exp: StrictInt | StrictFloat

    def valid_for(self, issuer: str, audience: str) -> bool:
        try:
            unexpired = math.isfinite(self.exp) and self.exp > time.time()
        except OverflowError:
            return False
        intended = self.aud == audience if isinstance(self.aud, str) else audience in self.aud
        return self.active and self.iss == issuer and unexpired and intended


class InvalidAccessToken(Exception):
    pass


class KeycloakUnavailable(Exception):
    pass


class KeycloakIntrospector:
    def __init__(self, settings: ComputeSettings):
        self.settings = settings

    async def require_valid_token(self, token: str) -> None:
        settings = self.settings
        if not keycloak_is_configured(settings):
            raise KeycloakUnavailable

        try:
            tls = keycloak_tls_context(settings)
            async with httpx.AsyncClient(verify=tls, timeout=5, trust_env=False) as client:
                response = await client.post(
                    settings.keycloak_introspection_url,
                    data={'token': token},
                    auth=httpx.BasicAuth(quote_plus(settings.keycloak_client_id),
                                         quote_plus(settings.keycloak_client_secret)),
                )
                response.raise_for_status()
                payload = response.json()
        except (OSError, ValueError, httpx.HTTPError):
            raise KeycloakUnavailable from None

        try:
            claims = IntrospectionClaims.model_validate(payload)
        except ValidationError:
            raise InvalidAccessToken from None
        if not claims.valid_for(settings.keycloak_issuer, settings.keycloak_audience):
            raise InvalidAccessToken


bearer = HTTPBearer(auto_error=False)


async def require_compute_token(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    settings: Annotated[ComputeSettings, Depends(get_compute_settings)],
) -> None:
    if credentials is None or ' ' in credentials.credentials:
        raise HTTPException(status_code=401, detail='Authentication required')
    try:
        await KeycloakIntrospector(settings).require_valid_token(credentials.credentials)
    except InvalidAccessToken:
        raise HTTPException(status_code=401, detail='Invalid access token') from None
    except KeycloakUnavailable:
        raise HTTPException(status_code=503, detail='Authentication unavailable') from None
