"""Authenticated, TLS-verified access to records in one OpenBao KV v2 mount and path prefix.

Errors never carry OpenBao responses, tokens or record contents.
"""

from contextlib import asynccontextmanager
from dataclasses import dataclass
import re
import ssl
from typing import Annotated, Any, AsyncIterator

from crypt4gh_recryptor_service.compute_auth import HttpsUrlWithoutCredentials, OptionalFilePath
import httpx
from pydantic import BaseModel, ConfigDict, Field, FilePath, StringConstraints

OPENBAO_TIMEOUT_SECS = 5
CAS_MISMATCH = 'check-and-set parameter did not match'
_PATH_SEGMENTS = r'[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*'

PathSegments = Annotated[str, StringConstraints(pattern=rf'^{_PATH_SEGMENTS}$')]


class OpenBaoUnavailable(Exception):
    """OpenBao refused or failed the request; a write was not committed."""


class OpenBaoUncertainWrite(OpenBaoUnavailable):
    """A write may or may not have been committed."""


class OpenBaoConflict(Exception):
    """A check-and-set write named a version that is no longer current."""


class OpenBaoConfig(BaseModel):
    """Validated settings for the OpenBao server, service token and record namespace."""
    model_config = ConfigDict(frozen=True, from_attributes=True, hide_input_in_errors=True)

    address: HttpsUrlWithoutCredentials = Field(validation_alias='openbao_address')
    ca: OptionalFilePath = Field(default=None, validation_alias='openbao_ca')
    token_file: FilePath = Field(validation_alias='openbao_token_file')
    mount: PathSegments = Field(validation_alias='openbao_mount')
    path_prefix: PathSegments = Field(validation_alias='openbao_path_prefix')

    def tls_context(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=str(self.ca) if self.ca else None)


@dataclass(frozen=True)
class VersionedData:
    version: int
    data: dict[str, Any]


class OpenBaoKv:
    """Versioned reads and check-and-set writes of records below the configured path prefix."""
    def __init__(self, config: OpenBaoConfig, client: httpx.AsyncClient) -> None:
        self._config = config
        self._client = client

    @classmethod
    @asynccontextmanager
    async def connect(cls, config: OpenBaoConfig) -> AsyncIterator['OpenBaoKv']:
        async with httpx.AsyncClient(
                base_url=str(config.address).rstrip('/'),
                verify=config.tls_context(),
                timeout=OPENBAO_TIMEOUT_SECS,
                trust_env=False) as client:
            yield cls(config, client)

    async def read(self, path: str) -> VersionedData | None:
        """Read the latest version. None means that OpenBao confirmed that no record exists.

        A record whose latest version is deleted or destroyed still has metadata. It is not
        absent and raises OpenBaoUnavailable.
        """
        response = await self._request('GET', self._url('data', path))
        if response.status_code == 404:
            if await self._has_no_metadata(path):
                return None
            # Another writer can create the record between the two reads. A deleted or
            # destroyed latest version stays unreadable.
            response = await self._request('GET', self._url('data', path))
        if response.status_code != 200:
            raise OpenBaoUnavailable
        try:
            body = response.json()['data']
            version, data = body['metadata']['version'], body['data']
        except (ValueError, KeyError, TypeError):
            raise OpenBaoUnavailable from None
        if not isinstance(version, int) or not isinstance(data, dict):
            raise OpenBaoUnavailable
        return VersionedData(version, data)

    async def write(self, path: str, data: dict[str, Any], cas: int) -> int:
        """Write a new version if the latest version is cas (0: no record); return its version."""
        url, headers = self._url('data', path), self._headers()
        try:
            response = await self._client.post(
                url, headers=headers, json={
                    'options': {
                        'cas': cas
                    }, 'data': data
                })
        except httpx.ConnectError as error:
            # No connection was made, so OpenBao did not receive the write.
            raise OpenBaoUnavailable from error
        except httpx.HTTPError:
            raise OpenBaoUncertainWrite from None
        if response.status_code == 200:
            return self._written_version(response)
        if response.status_code == 400 and CAS_MISMATCH in response.text:
            raise OpenBaoConflict
        if response.status_code < 500:
            raise OpenBaoUnavailable
        raise OpenBaoUncertainWrite

    async def read_secret(self, path: str, field: str) -> str:
        record = await self.read(path)
        value = record.data.get(field) if record is not None else None
        if not isinstance(value, str) or not value:
            raise OpenBaoUnavailable
        return value

    async def _has_no_metadata(self, path: str) -> bool:
        response = await self._request('GET', self._url('metadata', path))
        if response.status_code not in (200, 404):
            raise OpenBaoUnavailable
        return response.status_code == 404

    def _url(self, endpoint: str, path: str) -> str:
        if not re.fullmatch(_PATH_SEGMENTS, path):
            raise ValueError('Invalid OpenBao record path')
        return f'/v1/{self._config.mount}/{endpoint}/{self._config.path_prefix}/{path}'

    async def _request(self, method: str, url: str) -> httpx.Response:
        headers = self._headers()
        try:
            return await self._client.request(method, url, headers=headers)
        except httpx.HTTPError as error:
            raise OpenBaoUnavailable from error

    def _headers(self) -> dict[str, str]:
        # Read the file for every request, so that an agent can renew or replace the token.
        try:
            token = self._config.token_file.read_text().strip()
        except (OSError, UnicodeError):
            raise OpenBaoUnavailable from None
        if not token:
            raise OpenBaoUnavailable
        return {'X-Vault-Token': token}

    @staticmethod
    def _written_version(response: httpx.Response) -> int:
        try:
            version = response.json()['data']['version']
        except (ValueError, KeyError, TypeError):
            raise OpenBaoUncertainWrite from None
        if not isinstance(version, int):
            raise OpenBaoUncertainWrite
        return version
