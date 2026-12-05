"""Claims and compute keypairs, with one authoritative OpenBao record per user public key.

A record binds a canonical user public key to the first (issuer, subject) that claimed it and
holds every compute keypair issued for it. Check-and-set writes publish a complete record, so
concurrent service processes cannot change an established claim, expose an incomplete pair or
lose an issued pair. An unresolved or invalid state fails closed.
"""

import base64
import binascii
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import re
import secrets
from typing import Any, Awaitable, Callable, Protocol

from crypt4gh_recryptor_service.openbao import (OpenBaoConflict,
                                                OpenBaoUnavailable,
                                                OpenBaoUncertainWrite,
                                                VersionedData)
from crypt4gh_recryptor_service.validators import to_iso
from nacl.bindings import crypto_kx_server_session_keys
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey

SCHEMA_VERSION = 1
CLAIMS_PATH = 'claims'
MAX_ATTEMPTS = 5
_LOCATOR = r'[0-9a-f]{64}'
_PAIR_ID = r'[0-9a-f]{32}'
_PUBLIC_KEY_BEGIN = '-----BEGIN CRYPT4GH PUBLIC KEY-----'
_PUBLIC_KEY_END = '-----END CRYPT4GH PUBLIC KEY-----'
_PRIVATE_KEY_BEGIN = '-----BEGIN CRYPT4GH PRIVATE KEY-----'
_PRIVATE_KEY_END = '-----END CRYPT4GH PRIVATE KEY-----'
_RECORD_FIELDS = {'schema_version', 'user_public_key', 'claimant', 'pairs', 'current_pair_id'}
_PAIR_FIELDS = {'public_key', 'private_key', 'expiration'}


class ClaimConflict(Exception):
    """Another identity already claimed the user public key."""


class ComputeStoreUnavailable(Exception):
    """The store could not establish a consistent, valid answer."""


class InvalidRecord(ComputeStoreUnavailable):
    pass


class UnknownComputeKey(Exception):
    pass


class ExpiredComputeKey(Exception):
    pass


def canonical_public_key(value: str) -> str:
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    if len(lines) < 3 or lines[0] != _PUBLIC_KEY_BEGIN or lines[-1] != _PUBLIC_KEY_END:
        raise ValueError('Invalid Crypt4GH public key')
    try:
        material = base64.b64decode(''.join(lines[1:-1]), validate=True)
    except (ValueError, binascii.Error):
        raise ValueError('Invalid Crypt4GH public key') from None
    if len(material) != 32:
        raise ValueError('Invalid Crypt4GH public key')
    probe = PrivateKey.generate()
    try:
        crypto_kx_server_session_keys(bytes(probe.public_key), bytes(probe), material)
    except CryptoError:
        raise ValueError('Invalid Crypt4GH public key') from None
    encoded = base64.b64encode(material).decode('ascii')
    return f'{_PUBLIC_KEY_BEGIN}\n{encoded}\n{_PUBLIC_KEY_END}\n'


def record_locator(user_public_key: str) -> str:
    return sha256(user_public_key.encode('utf8')).hexdigest()


@dataclass(frozen=True)
class KeypairMaterial:
    """A generated compute keypair; the private key is encrypted with the service passphrase."""
    public_key: str
    private_key: str


@dataclass(frozen=True)
class ComputeKeypair:
    pair_id: str
    public_key: str
    private_key: str
    expiration: datetime


@dataclass(frozen=True)
class Claimant:
    issuer: str
    subject: str


@dataclass(frozen=True)
class IssuedKey:
    key_id: str
    keypair: ComputeKeypair
    user_public_key: str


@dataclass(frozen=True)
class KeyPolicy:
    key_id_prefix: str
    lifetime: timedelta
    minimum_remaining: timedelta

    def key_id(self, locator: str, pair_id: str) -> str:
        return f'{self.key_id_prefix}{locator}.{pair_id}'

    def parse_key_id(self, key_id: str) -> tuple[str, str]:
        match = re.fullmatch(rf'{re.escape(self.key_id_prefix)}({_LOCATOR})\.({_PAIR_ID})', key_id)
        if match is None:
            raise UnknownComputeKey
        return match.group(1), match.group(2)

    def is_usable(self, keypair: ComputeKeypair, now: datetime) -> bool:
        return keypair.expiration - now >= self.minimum_remaining


@dataclass(frozen=True)
class ClaimRecord:
    user_public_key: str
    claimant: Claimant
    pairs: dict[str, ComputeKeypair] = field(default_factory=dict)
    current_pair_id: str | None = None

    @property
    def current_pair(self) -> ComputeKeypair | None:
        return self.pairs[self.current_pair_id] if self.current_pair_id else None

    def with_current_pair(self, keypair: ComputeKeypair) -> 'ClaimRecord':
        return replace(
            self, pairs=self.pairs | {keypair.pair_id: keypair}, current_pair_id=keypair.pair_id)

    def to_data(self) -> dict[str, Any]:
        return {
            'schema_version': SCHEMA_VERSION,
            'user_public_key': self.user_public_key,
            'claimant': {
                'issuer': self.claimant.issuer, 'subject': self.claimant.subject
            },
            'pairs': {
                pair_id: {
                    'public_key': pair.public_key,
                    'private_key': pair.private_key,
                    'expiration': to_iso(pair.expiration),
                } for pair_id, pair in self.pairs.items()
            },
            'current_pair_id': self.current_pair_id,
        }

    @classmethod
    def from_data(cls, data: dict[str, Any], locator: str) -> 'ClaimRecord':
        """Validate a stored record; raise InvalidRecord rather than accept any doubt."""
        try:
            return cls._from_data(data, locator)
        except (KeyError, TypeError, ValueError, AttributeError):
            raise InvalidRecord from None

    @classmethod
    def _from_data(cls, data: dict[str, Any], locator: str) -> 'ClaimRecord':
        if set(data) != _RECORD_FIELDS or data['schema_version'] != SCHEMA_VERSION:
            raise ValueError
        user_public_key = data['user_public_key']
        if (canonical_public_key(user_public_key) != user_public_key or
                record_locator(user_public_key) != locator):
            raise ValueError
        claimant = Claimant(
            _non_blank(data['claimant']['issuer']), _non_blank(data['claimant']['subject']))
        if set(data['claimant']) != {'issuer', 'subject'}:
            raise ValueError
        pairs = {pair_id: _keypair(pair_id, pair) for pair_id, pair in data['pairs'].items()}
        current_pair_id = data['current_pair_id']
        if (current_pair_id is None) != (not pairs) or (current_pair_id is not None and
                                                        current_pair_id not in pairs):
            raise ValueError
        return cls(user_public_key, claimant, pairs, current_pair_id)


def _non_blank(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError
    return value


def _keypair(pair_id: Any, data: Any) -> ComputeKeypair:
    if not isinstance(pair_id, str) or not re.fullmatch(_PAIR_ID, pair_id):
        raise ValueError
    if set(data) != _PAIR_FIELDS:
        raise ValueError
    public_key, private_key = data['public_key'], data['private_key']
    if canonical_public_key(public_key) != public_key:
        raise ValueError
    lines = _non_blank(private_key).strip().splitlines()
    if len(lines) < 3 or lines[0] != _PRIVATE_KEY_BEGIN or lines[-1] != _PRIVATE_KEY_END:
        raise ValueError
    expiration = datetime.fromisoformat(_non_blank(data['expiration']))
    if expiration.tzinfo is None:
        raise ValueError
    return ComputeKeypair(pair_id, public_key, private_key, expiration)


class KeyValueStore(Protocol):
    async def read(self, path: str) -> VersionedData | None:
        ...

    async def write(self, path: str, data: dict[str, Any], cas: int) -> int:
        ...


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ComputeStore:
    """Issue and resolve compute keypairs from the authoritative OpenBao records."""
    def __init__(self,
                 kv: KeyValueStore,
                 policy: KeyPolicy,
                 generate_keypair: Callable[[], Awaitable[KeypairMaterial]],
                 clock: Callable[[], datetime] = _utc_now) -> None:
        self._kv = kv
        self._policy = policy
        self._generate_keypair = generate_keypair
        self._clock = clock

    async def issue(self, user_public_key: str, claimant: Claimant) -> IssuedKey:
        """Return a committed, usable keypair for a canonical user key owned by claimant.

        Claim the key if no record exists. Reuse the current pair while it meets the minimum
        remaining lifetime; otherwise publish a new current pair with check-and-set. A
        conflict or an uncertain write leads to a fresh read; attempts are bounded.
        """
        locator = record_locator(user_public_key)
        path = f'{CLAIMS_PATH}/{locator}'
        for _ in range(MAX_ATTEMPTS):
            stored = await self._read(path)
            if stored is None:
                await self._try_write(path, ClaimRecord(user_public_key, claimant), cas=0)
                continue
            record = ClaimRecord.from_data(stored.data, locator)
            if record.claimant != claimant:
                raise ClaimConflict
            current = record.current_pair
            if current is not None and self._policy.is_usable(current, self._clock()):
                return self._issued(locator, record, current)
            candidate = await self._new_keypair()
            if await self._try_write(path, record.with_current_pair(candidate), stored.version):
                return self._issued(locator, record, candidate)
        raise ComputeStoreUnavailable

    async def resolve(self, key_id: str) -> IssuedKey:
        """Resolve an issued ID that still meets the minimum remaining lifetime."""
        locator, pair_id = self._policy.parse_key_id(key_id)
        stored = await self._read(f'{CLAIMS_PATH}/{locator}')
        if stored is None:
            raise UnknownComputeKey
        record = ClaimRecord.from_data(stored.data, locator)
        keypair = record.pairs.get(pair_id)
        if keypair is None:
            raise UnknownComputeKey
        if not self._policy.is_usable(keypair, self._clock()):
            raise ExpiredComputeKey
        return self._issued(locator, record, keypair)

    async def _read(self, path: str) -> VersionedData | None:
        try:
            return await self._kv.read(path)
        except OpenBaoUnavailable:
            raise ComputeStoreUnavailable from None

    async def _try_write(self, path: str, record: ClaimRecord, cas: int) -> bool:
        """Return True only for a confirmed commit; False when a fresh read must decide."""
        try:
            await self._kv.write(path, record.to_data(), cas)
            return True
        except (OpenBaoConflict, OpenBaoUncertainWrite):
            return False
        except OpenBaoUnavailable:
            raise ComputeStoreUnavailable from None

    async def _new_keypair(self) -> ComputeKeypair:
        material = await self._generate_keypair()
        return ComputeKeypair(
            pair_id=secrets.token_hex(16),
            public_key=canonical_public_key(material.public_key),
            private_key=material.private_key,
            expiration=self._clock().replace(microsecond=0) + self._policy.lifetime)

    def _issued(self, locator: str, record: ClaimRecord, keypair: ComputeKeypair) -> IssuedKey:
        return IssuedKey(
            self._policy.key_id(locator, keypair.pair_id), keypair, record.user_public_key)
