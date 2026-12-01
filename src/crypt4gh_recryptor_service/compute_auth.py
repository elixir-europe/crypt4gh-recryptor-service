"""Keycloak token validation for the compute-key boundary."""

import math
import ssl
import time
from typing import Annotated
from urllib.parse import quote_plus, urlparse

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx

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


def _valid_expiry(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value) and value > time.time()
    except OverflowError:
        return False


def _valid_audience(value: object, expected: str) -> bool:
    if isinstance(value, str):
        return value == expected
    return (isinstance(value, list) and all(isinstance(item, str) for item in value) and
            expected in value)


bearer = HTTPBearer(auto_error=False)


async def require_compute_token(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    settings: Annotated[ComputeSettings, Depends(get_compute_settings)],
) -> None:
    if credentials is None or ' ' in credentials.credentials:
        raise HTTPException(status_code=401, detail='Authentication required')
    token = credentials.credentials

    if not keycloak_is_configured(settings):
        raise HTTPException(status_code=503, detail='Authentication unavailable')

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
            claims = response.json()
    except (OSError, ValueError, httpx.HTTPError):
        raise HTTPException(status_code=503, detail='Authentication unavailable') from None

    if not isinstance(claims, dict):
        raise HTTPException(status_code=401, detail='Invalid access token')
    expiry = claims.get('exp')
    if (claims.get('active') is not True or claims.get('iss') != settings.keycloak_issuer or
            not _valid_expiry(expiry) or
            not _valid_audience(claims.get('aud'), settings.keycloak_audience)):
        raise HTTPException(status_code=401, detail='Invalid access token')
