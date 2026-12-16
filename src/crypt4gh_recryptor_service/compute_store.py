"""Claims and compute keypairs, with one authoritative OpenBao record per user public key.

A record binds a canonical user public key to the first (issuer, subject) that claimed it and
holds every compute keypair issued for it. Check-and-set writes publish a complete record, so
concurrent service processes cannot change an established claim, expose an incomplete pair or
lose an issued pair. An unresolved or invalid state fails closed.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import re
import secrets
from typing import Annotated, Any, Awaitable, Callable, Literal

from crypt4gh_recryptor_service.key_text import canonical_public_key, is_framed, KeypairMaterial
from crypt4gh_recryptor_service.openbao import (committed_write,
                                                KeyValueStore,
                                                OpenBaoUnavailable,
                                                VersionedData)
from crypt4gh_recryptor_service.validators import to_iso
from pydantic import (AfterValidator,
                      AwareDatetime,
                      BaseModel,
                      BeforeValidator,
                      ConfigDict,
                      Field,
                      model_validator,
                      PlainSerializer,
                      StringConstraints,
                      ValidationError,
                      ValidationInfo)

CLAIMS_PATH = 'claims'
MAX_ISSUE_ATTEMPTS = 5
LOCATOR_CONTEXT = 'locator'
_LOCATOR = r'[0-9a-f]{64}'
_PAIR_ID = r'[0-9a-f]{32}'


class ClaimConflict(Exception):
    """Another identity already claimed the user public key."""


class ComputeStoreUnavailable(Exception):
    """The store could not establish a consistent, valid answer."""


class InvalidRecord(ComputeStoreUnavailable):
    """A stored claim record does not have the expected form. The store does not use it."""


class UnknownComputeKey(Exception):
    pass


class ExpiredComputeKey(Exception):
    pass


def record_locator(user_public_key: str) -> str:
    return sha256(user_public_key.encode('utf8')).hexdigest()


def claim_record_path(user_public_key: str) -> str:
    """The OpenBao KV path of the claim record of a canonical user public key."""
    return _claim_path(record_locator(user_public_key))


def _claim_path(locator: str) -> str:
    return f'{CLAIMS_PATH}/{locator}'


def _canonical(value: str) -> str:
    if canonical_public_key(value) != value:
        raise ValueError('Not in the canonical form')
    return value


def _non_blank(value: str) -> str:
    if not value.strip():
        raise ValueError('Blank')
    return value


def _private_key_text(value: str) -> str:
    if not is_framed('PRIVATE', value):
        raise ValueError('Not a Crypt4GH private key')
    return value


def _iso_text(value: object) -> object:
    """Parse a stored date as ISO 8601 text only. A number, also as text, is not a date here."""
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        raise ValueError('Not ISO 8601 text')
    return datetime.fromisoformat(value)


CanonicalPublicKey = Annotated[str, AfterValidator(_canonical)]
NonBlankStr = Annotated[str, AfterValidator(_non_blank)]
PrivateKeyText = Annotated[NonBlankStr, AfterValidator(_private_key_text)]
PairId = Annotated[str, StringConstraints(pattern=rf'^{_PAIR_ID}$')]
StoredDatetime = Annotated[AwareDatetime,
                           BeforeValidator(_iso_text),
                           PlainSerializer(to_iso, return_type=str)]


class _StoredModel(BaseModel):
    """Part of a stored record: every field is required, and no other field is allowed."""
    model_config = ConfigDict(extra='forbid', frozen=True, hide_input_in_errors=True)


class Claimant(_StoredModel):
    issuer: NonBlankStr
    subject: NonBlankStr


class ComputeKeypair(_StoredModel):
    public_key: CanonicalPublicKey
    private_key: PrivateKeyText = Field(repr=False)
    expiration: StoredDatetime

    @property
    def material(self) -> KeypairMaterial:
        return KeypairMaterial(public_key=self.public_key, private_key=self.private_key)


class ClaimRecord(_StoredModel):
    """The stored record of one user public key: its claimant and its compute key pairs."""
    schema_version: Literal[1]
    user_public_key: CanonicalPublicKey
    claimant: Claimant
    pairs: dict[PairId, ComputeKeypair]
    current_pair_id: PairId | None

    @classmethod
    def first_claim(cls, user_public_key: str, claimant: Claimant) -> 'ClaimRecord':
        return cls(
            schema_version=1,
            user_public_key=user_public_key,
            claimant=claimant,
            pairs={},
            current_pair_id=None)

    @classmethod
    def from_data(cls, data: dict[str, Any], locator: str) -> 'ClaimRecord':
        """Validate a stored record; raise InvalidRecord rather than accept any doubt."""
        try:
            return cls.model_validate(data, context={LOCATOR_CONTEXT: locator})
        except ValidationError:
            raise InvalidRecord from None

    def to_data(self) -> dict[str, Any]:
        return self.model_dump(mode='json')

    @model_validator(mode='after')
    def _consistent(self, info: ValidationInfo) -> 'ClaimRecord':
        if (self.current_pair_id is None) != (not self.pairs):
            raise ValueError('current_pair_id must be set exactly when there are pairs')
        if self.current_pair_id is not None and self.current_pair_id not in self.pairs:
            raise ValueError('current_pair_id must name a pair')
        locator = (info.context or {}).get(LOCATOR_CONTEXT)
        if locator is not None and record_locator(self.user_public_key) != locator:
            raise ValueError('The record is stored under another locator')
        return self

    def with_current_pair(self, pair_id: str, keypair: ComputeKeypair) -> 'ClaimRecord':
        return self.model_copy(update={
            'pairs': self.pairs | {
                pair_id: keypair
            }, 'current_pair_id': pair_id
        })


@dataclass(frozen=True)
class IssuedKey:
    key_id: str
    pair_id: str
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

    def has_minimum_remaining(self, keypair: ComputeKeypair, now: datetime) -> bool:
        return keypair.expiration - now >= self.minimum_remaining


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
        path = claim_record_path(user_public_key)
        for _ in range(MAX_ISSUE_ATTEMPTS):
            stored = await self._read(path)
            if stored is None:
                await self._committed(
                    path, ClaimRecord.first_claim(user_public_key, claimant), cas=0)
                continue
            record = ClaimRecord.from_data(stored.data, locator)
            if record.claimant != claimant:
                raise ClaimConflict
            current_id = self._usable_current_pair_id(record)
            if current_id is not None:
                return self._issued(locator, record, current_id, record.pairs[current_id])
            pair_id, candidate = secrets.token_hex(16), await self._new_keypair()
            if await self._committed(path,
                                     record.with_current_pair(pair_id, candidate),
                                     stored.version):
                return self._issued(locator, record, pair_id, candidate)
        raise ComputeStoreUnavailable

    def _usable_current_pair_id(self, record: ClaimRecord) -> str | None:
        """The current pair ID, if the pair still meets the minimum remaining lifetime."""
        current_id = record.current_pair_id
        if current_id is None or not self._policy.has_minimum_remaining(
                record.pairs[current_id], self._clock()):
            return None
        return current_id

    @property
    def minimum_remaining(self) -> timedelta:
        """The lifetime a pair must have left to be issued, or to start a job."""
        return self._policy.minimum_remaining

    async def resolve(self, key_id: str) -> IssuedKey:
        """Resolve an issued ID that still meets the minimum remaining lifetime.

        Use this before a job starts, so that the job can finish before the pair expires.
        """
        issued = await self._lookup(key_id)
        if not self._policy.has_minimum_remaining(issued.keypair, self._clock()):
            raise ExpiredComputeKey
        return issued

    async def resolve_unexpired(self, key_id: str) -> IssuedKey:
        """Resolve an issued ID until its pair expires, for a job that has already started."""
        issued = await self._lookup(key_id)
        if issued.keypair.expiration <= self._clock():
            raise ExpiredComputeKey
        return issued

    async def _lookup(self, key_id: str) -> IssuedKey:
        locator, pair_id = self._policy.parse_key_id(key_id)
        stored = await self._read(_claim_path(locator))
        if stored is None:
            raise UnknownComputeKey
        record = ClaimRecord.from_data(stored.data, locator)
        keypair = record.pairs.get(pair_id)
        if keypair is None:
            raise UnknownComputeKey
        return self._issued(locator, record, pair_id, keypair)

    async def _read(self, path: str) -> VersionedData | None:
        try:
            return await self._kv.read(path)
        except OpenBaoUnavailable:
            raise ComputeStoreUnavailable from None

    async def _committed(self, path: str, record: ClaimRecord, cas: int) -> bool:
        """Return True only for a confirmed commit; False when a fresh read must decide."""
        try:
            return await committed_write(self._kv, path, record.to_data(), cas)
        except OpenBaoUnavailable:
            raise ComputeStoreUnavailable from None

    async def _new_keypair(self) -> ComputeKeypair:
        material = await self._generate_keypair()
        return ComputeKeypair(
            public_key=canonical_public_key(material.public_key),
            private_key=material.private_key,
            expiration=self._clock().replace(microsecond=0) + self._policy.lifetime)

    def _issued(self, locator: str, record: ClaimRecord, pair_id: str,
                keypair: ComputeKeypair) -> IssuedKey:
        return IssuedKey(
            self._policy.key_id(locator, pair_id), pair_id, keypair, record.user_public_key)
