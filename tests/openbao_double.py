"""A test double for the subset of OpenBao KV v2 that the compute service uses.

The ordinary suite must not depend on an OpenBao server. InMemoryKv models versioned records,
check-and-set, soft deletion and fault injection at the KeyValueStore interface.
MockOpenBao serves the same model over HTTPS, so that listener and startup tests exercise the
production OpenBao client. Neither establishes real OpenBao semantics: see
tests/integration/test_openbao_compute.py for CAS, durability, TLS, authentication and policy.
"""

from collections.abc import Callable
import copy
from dataclasses import dataclass, field
from email.message import Message
import json
from typing import Any

from crypt4gh_recryptor_service.openbao import (CAS_MISMATCH,
                                                KvReadResponse,
                                                KvRecord,
                                                KvVersion,
                                                KvWriteRequest,
                                                KvWriteResponse,
                                                OpenBaoConflict,
                                                OpenBaoUnavailable,
                                                OpenBaoUncertainWrite,
                                                VersionedData)
from crypt4gh_recryptor_service.secret_sources import KEYCLOAK_SECRET_PATH

from local_services import HttpsTestServer
from tls_certificates import TlsMaterial

MOUNT = 'recryptor'
PATH_PREFIX = 'deployment'
SERVICE_TOKEN = 'synthetic-openbao-service-token'

Fault = Callable[[], None]


@dataclass
class StoredRecord:
    versions: list[dict[str, Any]] = field(default_factory=list)
    latest_deleted: bool = False


class InMemoryKv:
    """Versioned records with check-and-set; faults run before or after a commit."""
    def __init__(self) -> None:
        self.records: dict[str, StoredRecord] = {}
        self.unavailable = False
        self.write_faults: list[tuple[str, type[Exception]]] = []
        self.before_write: Callable[[str], None] = lambda path: None
        self.writes = 0

    async def read(self, path: str) -> VersionedData | None:
        if self.unavailable:
            raise OpenBaoUnavailable
        record = self.records.get(path)
        if record is None:
            return None
        if record.latest_deleted:
            raise OpenBaoUnavailable
        return VersionedData(len(record.versions), copy.deepcopy(record.versions[-1]))

    async def write(self, path: str, data: dict[str, Any], cas: int) -> int:
        if self.unavailable:
            raise OpenBaoUnavailable
        self.before_write(path)
        moment, error = self.write_faults.pop(0) if self.write_faults else ('', Exception)
        if moment == 'before_commit':
            raise error
        version = self.commit(path, data, cas)
        if moment == 'after_commit':
            raise error
        return version

    def commit(self, path: str, data: dict[str, Any], cas: int) -> int:
        record = self.records.setdefault(path, StoredRecord())
        if cas != len(record.versions):
            raise OpenBaoConflict
        record.versions.append(copy.deepcopy(data))
        record.latest_deleted = False
        self.writes += 1
        return len(record.versions)

    def fail_next_write(self, moment: str, error: type[Exception] = OpenBaoUncertainWrite) -> None:
        """Fail a write 'before_commit' or 'after_commit', as a lost request or response."""
        self.write_faults.append((moment, error))

    def latest(self, path: str) -> dict[str, Any]:
        return self.records[path].versions[-1]

    def replace_latest(self, path: str, data: dict[str, Any]) -> None:
        """Change stored data as an administrator could, without the service's checks."""
        self.records[path].versions.append(copy.deepcopy(data))

    def delete_latest(self, path: str) -> None:
        self.records[path].latest_deleted = True


class MockOpenBao(HttpsTestServer):
    """Serve InMemoryKv as the KV v2 data and metadata endpoints of one mount and prefix."""
    def __init__(self, tls: TlsMaterial, kv: InMemoryKv | None = None) -> None:
        super().__init__(tls)
        self.kv = kv or InMemoryKv()
        self.sealed = False
        self.drop_next_write_response = False
        self.tokens = {SERVICE_TOKEN}
        self.kv.records[KEYCLOAK_SECRET_PATH] = StoredRecord()

    def provision_keycloak_secret(self, data: dict[str, Any]) -> None:
        self.kv.records[KEYCLOAK_SECRET_PATH] = StoredRecord([data])

    def handle_get(self, path: str, headers: Message) -> tuple[int, bytes]:
        refusal = self._refusal(headers)
        if refusal:
            return refusal
        endpoint, record_path = self._split(path)
        record = self.kv.records.get(record_path)
        if record is None or not record.versions:
            return 404, json.dumps({'errors': []}).encode()
        if endpoint == 'metadata':
            return 200, json.dumps({'data': {'current_version': len(record.versions)}}).encode()
        if record.latest_deleted:
            return 404, json.dumps({'data': {'data': None}}).encode()
        latest = KvRecord(
            data=record.versions[-1], metadata=KvVersion(version=len(record.versions)))
        return 200, KvReadResponse(data=latest).model_dump_json().encode()

    def handle_post(self, path: str, headers: Message, body: bytes) -> tuple[int, bytes] | None:
        refusal = self._refusal(headers)
        if refusal:
            return refusal
        _, record_path = self._split(path)
        request = KvWriteRequest.model_validate_json(body)
        try:
            version = self.kv.commit(record_path, request.data, request.options.cas)
        except OpenBaoConflict:
            return 400, json.dumps({'errors': [f'{CAS_MISMATCH} the current version']}).encode()
        if self.drop_next_write_response:
            self.drop_next_write_response = False
            return None
        return 200, KvWriteResponse(data=KvVersion(version=version)).model_dump_json().encode()

    def _refusal(self, headers: Message) -> tuple[int, bytes] | None:
        if self.sealed:
            return 503, json.dumps({'errors': ['Vault is sealed']}).encode()
        if headers.get('X-Vault-Token') not in self.tokens:
            return 403, json.dumps({'errors': ['permission denied']}).encode()
        return None

    @staticmethod
    def _split(path: str) -> tuple[str, str]:
        expected = f'/v1/{MOUNT}/'
        assert path.startswith(expected), path
        endpoint, rest = path[len(expected):].split('/', 1)
        prefix, record_path = rest.split('/', 1)
        assert endpoint in ('data', 'metadata') and prefix == PATH_PREFIX, path
        return endpoint, record_path
