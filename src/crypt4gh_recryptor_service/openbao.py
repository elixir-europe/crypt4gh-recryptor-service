"""Authenticated, TLS-verified access to records in one OpenBao KV v2 mount and path prefix.

Errors never carry OpenBao responses, tokens or record contents.
"""

from contextlib import asynccontextmanager
from dataclasses import dataclass
import re
from typing import Any, AsyncIterator, Protocol

from crypt4gh_recryptor_service.config import OpenBaoSettings
from crypt4gh_recryptor_service.secret_sources import openbao_token, SecretSourceError
import httpx
from pydantic import BaseModel, StrictInt, ValidationError

OPENBAO_TIMEOUT_SECS = 5
CAS_MISMATCH = 'check-and-set parameter did not match'
_PATH_SEGMENTS = r'[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*'


class OpenBaoUnavailable(Exception):
    """OpenBao refused or failed the request; a write was not committed."""


class OpenBaoUncertainWrite(OpenBaoUnavailable):
    """A write may or may not have been committed."""


class OpenBaoConflict(Exception):
    """A check-and-set write named a version that is no longer current."""


@dataclass(frozen=True)
class VersionedData:
    version: int
    data: dict[str, Any]


class _KvVersion(BaseModel):
    version: StrictInt


class _KvRecord(BaseModel):
    data: dict[str, Any]
    metadata: _KvVersion


class KvReadResponse(BaseModel):
    """The part of a KV v2 read response that the service uses. Other fields are ignored."""
    data: _KvRecord


class KvWriteResponse(BaseModel):
    """The part of a KV v2 write response that the service uses. Other fields are ignored."""
    data: _KvVersion


class _CheckAndSet(BaseModel):
    cas: int


class KvWriteRequest(BaseModel):
    options: _CheckAndSet
    data: dict[str, Any]


class KeyValueStore(Protocol):
    """Versioned records with check-and-set writes, as OpenBaoKv provides them."""
    async def read(self, path: str) -> VersionedData | None:
        ...

    async def write(self, path: str, data: dict[str, Any], cas: int) -> int:
        ...


class OpenBaoKv:
    """Versioned reads and check-and-set writes of records below the configured path prefix."""
    def __init__(self, config: OpenBaoSettings, client: httpx.AsyncClient) -> None:
        self._config = config
        self._client = client

    @classmethod
    @asynccontextmanager
    async def connect(cls, config: OpenBaoSettings) -> AsyncIterator['OpenBaoKv']:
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
            record = KvReadResponse.model_validate_json(response.content).data
        except ValidationError:
            raise OpenBaoUnavailable from None
        return VersionedData(record.metadata.version, record.data)

    async def write(self, path: str, data: dict[str, Any], cas: int) -> int:
        """Write a new version if the latest version is cas (0: no record); return its version."""
        url, headers = self._url('data', path), self._headers()
        body = KvWriteRequest(options=_CheckAndSet(cas=cas), data=data)
        try:
            response = await self._client.post(url, headers=headers, json=body.model_dump())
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
            return {'X-Vault-Token': openbao_token(self._config.token_path)}
        except SecretSourceError:
            raise OpenBaoUnavailable from None

    @staticmethod
    def _written_version(response: httpx.Response) -> int:
        try:
            return KvWriteResponse.model_validate_json(response.content).data.version
        except ValidationError:
            raise OpenBaoUncertainWrite from None


async def committed_write(kv: KeyValueStore, path: str, data: dict[str, Any], cas: int) -> bool:
    """Write with check-and-set. True: the write is committed. False: read again to decide.

    False means that another writer changed the record first, or that this write may have been
    committed. OpenBaoUnavailable means that the write was not committed.
    """
    try:
        await kv.write(path, data, cas)
        return True
    except (OpenBaoConflict, OpenBaoUncertainWrite):
        return False
