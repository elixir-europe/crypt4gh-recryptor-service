"""Claim, rotation and failure invariants of the authoritative compute-key records.

InMemoryKv stands in for OpenBao so that conflicts, lost requests and lost responses happen
at chosen moments. It does not establish OpenBao semantics; the opt-in integration suite
tests those against a real server. Key material is real Crypt4GH material.
"""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Annotated, Any

from crypt4gh_recryptor_service.compute_store import (claim_record_path,
                                                      Claimant,
                                                      ClaimConflict,
                                                      ComputeStore,
                                                      ComputeStoreUnavailable,
                                                      ExpiredComputeKey,
                                                      KeyPolicy,
                                                      MAX_ISSUE_ATTEMPTS,
                                                      record_locator,
                                                      UnknownComputeKey)
from crypt4gh_recryptor_service.crypt_runner import generate_keypair_material
from crypt4gh_recryptor_service.key_text import canonical_public_key, KeypairMaterial
from crypt4gh_recryptor_service.openbao import OpenBaoUnavailable
from nacl.public import PrivateKey
import pytest

from compute_harness import Clock
from crypt4gh_test_data import public_key_pem
from openbao_double import InMemoryKv

OWNER = Claimant(issuer='https://realm.test', subject='user-a')
START = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
# A short lifetime, which the expected dates and rotations below are based on.
POLICY = KeyPolicy('cnk:', lifetime=timedelta(hours=2), minimum_remaining=timedelta(seconds=60))


class Generator:
    def __init__(self) -> None:
        self.calls = 0
        self.failure: Exception | None = None

    async def __call__(self) -> KeypairMaterial:
        self.calls += 1
        if self.failure is not None:
            raise self.failure
        return generate_keypair_material('test-passphrase', 'test')


@pytest.fixture
def kv() -> InMemoryKv:
    return InMemoryKv()


@pytest.fixture
def clock() -> Clock:
    return Clock(START)


@pytest.fixture
def generator() -> Generator:
    return Generator()


@pytest.fixture
def store(kv: Annotated[InMemoryKv, pytest.fixture],
          clock: Annotated[Clock, pytest.fixture],
          generator: Annotated[Generator, pytest.fixture]) -> ComputeStore:
    return ComputeStore(kv, POLICY, generator, clock)


@pytest.fixture
def user_key() -> str:
    return public_key_pem(PrivateKey.generate())


def _path(user_key: str) -> str:
    # An independent copy of the stored locator format: claims/<SHA-256 of the key text>.
    return 'claims/' + hashlib.sha256(user_key.encode('utf8')).hexdigest()


def test_claim_record_path_has_the_stored_locator_format() -> None:
    user_key = public_key_pem(PrivateKey.generate())
    assert claim_record_path(user_key) == _path(user_key)


@pytest.mark.parametrize('variant',
                         [
                             lambda key: key.replace('\n', '\r\n'),
                             lambda key: '\n  ' + key.replace('\n', ' \n\n') + '  ',
                             lambda key: key.rstrip('\n'),
                         ])
def test_equivalent_encodings_have_one_canonical_form(user_key: Annotated[str, pytest.fixture],
                                                      variant: Any) -> None:
    assert canonical_public_key(variant(user_key)) == user_key


@pytest.mark.parametrize(
    'invalid_key',
    [
        '',
        'not a Crypt4GH key',
        '-----BEGIN CRYPT4GH PUBLIC KEY-----\nAAAA\n-----END CRYPT4GH PUBLIC KEY-----',
        '-----BEGIN CRYPT4GH PUBLIC KEY-----\n!!!!\n-----END CRYPT4GH PUBLIC KEY-----',
        *[
            '-----BEGIN CRYPT4GH PUBLIC KEY-----\n' + base64.b64encode(material).decode('ascii')
            + '\n-----END CRYPT4GH PUBLIC KEY-----\n'
            for material in (bytes(32), b'\x01' + bytes(31))
        ],
    ])
def test_invalid_public_key_has_no_canonical_form(invalid_key: str) -> None:
    with pytest.raises(ValueError):
        canonical_public_key(invalid_key)


@pytest.mark.anyio
async def test_first_claim_records_owner_and_one_committed_pair_that_is_reused(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    first = await store.issue(user_key, OWNER)
    repeat = await store.issue(user_key, OWNER)

    assert repeat == first
    record = kv.latest(_path(user_key))
    assert record['claimant'] == {'issuer': OWNER.issuer, 'subject': OWNER.subject}
    assert record['current_pair_id'] == first.pair_id
    assert first.key_id == f'cnk:{record_locator(user_key)}.{first.pair_id}'
    assert first.keypair.expiration == START + POLICY.lifetime


@pytest.mark.anyio
@pytest.mark.parametrize('other',
                         [
                             Claimant(issuer='https://other-realm.test', subject=OWNER.subject),
                             Claimant(issuer=OWNER.issuer, subject='user-b'),
                         ])
async def test_other_identity_gets_conflict_and_changes_nothing(store: Annotated[ComputeStore,
                                                                                 pytest.fixture],
                                                                kv: Annotated[InMemoryKv,
                                                                              pytest.fixture],
                                                                user_key: Annotated[str,
                                                                                    pytest.fixture],
                                                                other: Claimant) -> None:
    await store.issue(user_key, OWNER)
    writes = kv.writes

    with pytest.raises(ClaimConflict):
        await store.issue(user_key, other)

    assert kv.writes == writes


@pytest.mark.anyio
async def test_failed_generation_keeps_the_confirmed_claim_without_issuing_a_pair(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        generator: Annotated[Generator, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    generator.failure = RuntimeError('synthetic generation failure')
    with pytest.raises(RuntimeError):
        await store.issue(user_key, OWNER)
    assert kv.latest(_path(user_key))['pairs'] == {}
    assert kv.latest(_path(user_key))['current_pair_id'] is None

    generator.failure = None
    with pytest.raises(ClaimConflict):
        await store.issue(user_key, Claimant(issuer=OWNER.issuer, subject='user-b'))
    issued = await store.issue(user_key, OWNER)
    assert kv.latest(_path(user_key))['current_pair_id'] == issued.pair_id


CORRUPTIONS = ('unsupported schema',
               'unknown field',
               'different user key',
               'non-canonical user key',
               'dangling current pair',
               'pairs without current pair',
               'incomplete pair',
               'missing private key',
               'invalid pair public key',
               'naive expiration',
               'blank claimant',
               'invalid pair id',
               'extra claimant field',
               'non-canonical pair public key',
               'damaged private key envelope',
               'schema version as text',
               'missing current pair field',
               'current pair without pairs',
               'upper-case pair id',
               'expiration as a number',
               'expiration as numeric text')


def _without(record: dict[str, Any], name: str) -> dict[str, Any]:
    return {key: value for key, value in record.items() if key != name}


def _corruptions(user_key: str, record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    pair_id = record['current_pair_id']
    pair = record['pairs'][pair_id]
    other_key = public_key_pem(PrivateKey.generate())
    return {
        'unsupported schema':
            record | {
                'schema_version': 2
            },
        'unknown field':
            record | {
                'extra': True
            },
        'different user key':
            record | {
                'user_public_key': other_key
            },
        'non-canonical user key':
            record | {
                'user_public_key': user_key.rstrip('\n')
            },
        'dangling current pair':
            record | {
                'current_pair_id': 'f' * 32
            },
        'pairs without current pair':
            record | {
                'current_pair_id': None
            },
        'incomplete pair':
            record | {
                'pairs': {
                    pair_id: {
                        'public_key': pair['public_key']
                    }
                }
            },
        'missing private key':
            record | {
                'pairs': {
                    pair_id: pair | {
                        'private_key': ''
                    }
                }
            },
        'invalid pair public key':
            record | {
                'pairs': {
                    pair_id: pair | {
                        'public_key': 'x'
                    }
                }
            },
        'naive expiration':
            record | {
                'pairs': {
                    pair_id: pair | {
                        'expiration': '2026-12-04T14:00:00'
                    }
                }
            },
        'blank claimant':
            record | {
                'claimant': {
                    'issuer': ' ', 'subject': 'user-a'
                }
            },
        'invalid pair id':
            record | {
                'pairs': {
                    '../x': pair
                }, 'current_pair_id': '../x'
            },
        'schema version as text':
            record | {
                'schema_version': '1'
            },
        'missing current pair field':
            _without(record, 'current_pair_id'),
        'current pair without pairs':
            record | {
                'pairs': {}
            },
        'upper-case pair id':
            record | {
                'pairs': {
                    pair_id.upper(): pair
                }, 'current_pair_id': pair_id.upper()
            },
        'expiration as a number':
            record | {
                'pairs': {
                    pair_id: pair | {
                        'expiration': 1765000000
                    }
                }
            },  # A Unix time as text, which is not ISO 8601.
        'expiration as numeric text':
            record | {
                'pairs': {
                    pair_id: pair | {
                        'expiration': '1765000000'
                    }
                }
            },
        'extra claimant field':
            record | {
                'claimant': record['claimant'] | {
                    'email': 'user-a@example.test'
                }
            },
        'non-canonical pair public key':
            record | {
                'pairs': {
                    pair_id: pair | {
                        'public_key': pair['public_key'].rstrip('\n')
                    }
                }
            },
        'damaged private key envelope':
            record | {
                'pairs': {
                    pair_id:
                        pair | {
                            'private_key':
                                pair['private_key'].replace('PRIVATE KEY-----', 'KEY-----', 1)
                        }
                }
            },
    }


@pytest.mark.anyio
async def test_record_in_the_stored_format_of_schema_version_1_is_used(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        generator: Annotated[Generator, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    # The literal stored JSON, as earlier versions of the service wrote it.
    material = await generator()
    pair_id = 'b' * 32
    kv.commit(
        _path(user_key),
        {
            'schema_version': 1,
            'user_public_key': user_key,
            'claimant': {
                'issuer': OWNER.issuer, 'subject': OWNER.subject
            },
            'pairs': {
                pair_id: {
                    'public_key': canonical_public_key(material.public_key),
                    'private_key': material.private_key,
                    'expiration': '2026-12-04T14:00:00+00:00',
                }
            },
            'current_pair_id': pair_id,
        },
        0)

    issued = await store.issue(user_key, OWNER)

    assert issued.key_id == f'cnk:{record_locator(user_key)}.{pair_id}'
    assert issued.keypair.private_key == material.private_key
    assert kv.writes == 1


@pytest.mark.anyio
@pytest.mark.parametrize('corruption', CORRUPTIONS)
async def test_invalid_record_fails_closed_and_is_not_overwritten(store: Annotated[ComputeStore,
                                                                                   pytest.fixture],
                                                                  kv: Annotated[InMemoryKv,
                                                                                pytest.fixture],
                                                                  user_key: Annotated[
                                                                      str, pytest.fixture],
                                                                  corruption: str) -> None:
    issued = await store.issue(user_key, OWNER)
    path = _path(user_key)
    kv.replace_latest(path, _corruptions(user_key, kv.latest(path))[corruption])
    writes = kv.writes

    with pytest.raises(ComputeStoreUnavailable):
        await store.issue(user_key, OWNER)
    with pytest.raises(ComputeStoreUnavailable):
        await store.resolve(issued.key_id)
    assert kv.writes == writes


@pytest.mark.anyio
async def test_record_stored_under_another_locator_is_rejected(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    other_key = public_key_pem(PrivateKey.generate())
    await store.issue(other_key, OWNER)
    kv.records[_path(user_key)] = kv.records[_path(other_key)]

    with pytest.raises(ComputeStoreUnavailable):
        await store.issue(user_key, OWNER)


@pytest.mark.anyio
async def test_deleted_record_or_unavailable_store_fails_closed_without_a_new_claim(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    issued = await store.issue(user_key, OWNER)
    kv.delete_latest(_path(user_key))
    writes = kv.writes

    for claimant in (OWNER, Claimant(issuer=OWNER.issuer, subject='user-b')):
        with pytest.raises(ComputeStoreUnavailable):
            await store.issue(user_key, claimant)
    with pytest.raises(ComputeStoreUnavailable):
        await store.resolve(issued.key_id)
    kv.unavailable = True
    with pytest.raises(ComputeStoreUnavailable):
        await store.issue(public_key_pem(PrivateKey.generate()), OWNER)
    assert kv.writes == writes


@pytest.mark.anyio
async def test_known_limitation_complete_record_loss_allows_a_new_first_claim(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    # The README tells operators to recover from this; see "Backup, restore and loss".
    lost = await store.issue(user_key, OWNER)
    del kv.records[_path(user_key)]
    other = Claimant(issuer=OWNER.issuer, subject='user-b')

    reissued = await store.issue(user_key, other)

    assert reissued.key_id != lost.key_id
    assert (await store.resolve(reissued.key_id)).key_id == reissued.key_id
    with pytest.raises(UnknownComputeKey):
        await store.resolve(lost.key_id)
    with pytest.raises(ClaimConflict):
        await store.issue(user_key, OWNER)


def _commit_before_next_write(kv: InMemoryKv, change: Any) -> None:
    """Let a competing writer commit change(latest record or None) just before the next write."""
    def commit(path: str) -> None:
        kv.before_write = lambda path: None
        stored = kv.records.get(path)
        kv.commit(path,
                  change(kv.latest(path) if stored else None),
                  len(stored.versions) if stored else 0)

    kv.before_write = commit


@pytest.mark.anyio
async def test_conflicting_first_claim_by_other_identity_is_reread_and_refused(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    _commit_before_next_write(
        kv,
        lambda _: {
            'schema_version': 1,
            'user_public_key': user_key,
            'claimant': {
                'issuer': OWNER.issuer, 'subject': 'user-b'
            },
            'pairs': {},
            'current_pair_id': None
        })

    with pytest.raises(ClaimConflict):
        await store.issue(user_key, OWNER)
    assert kv.latest(_path(user_key))['claimant']['subject'] == 'user-b'


@pytest.mark.anyio
async def test_conflicting_rotation_returns_the_committed_pair_not_the_discarded_candidate(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        clock: Annotated[Clock, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    first = await store.issue(user_key, OWNER)
    clock.now = first.keypair.expiration
    winner_id = 'c' * 32

    def competing_rotation(record: dict[str, Any]) -> dict[str, Any]:
        pair = record['pairs'][first.pair_id] | {'expiration': '2026-12-04T16:00:00+00:00'}
        return record | {'pairs': record['pairs'] | {winner_id: pair}, 'current_pair_id': winner_id}

    _commit_before_next_write(kv, competing_rotation)

    issued = await store.issue(user_key, OWNER)

    assert issued.pair_id == winner_id
    assert set(kv.latest(_path(user_key))['pairs']) == {first.pair_id, winner_id}


@pytest.mark.anyio
@pytest.mark.parametrize('moment', ['before_commit', 'after_commit'])
@pytest.mark.parametrize('write', ['first claim', 'pair'])
async def test_uncertain_write_is_resolved_by_reading_before_any_retry(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        user_key: Annotated[str, pytest.fixture],
        moment: str,
        write: str) -> None:
    if write == 'pair':
        kv.fail_next_write('')
    kv.fail_next_write(moment)

    issued = await store.issue(user_key, OWNER)

    record = kv.latest(_path(user_key))
    assert record['current_pair_id'] == issued.pair_id
    assert record['pairs'][issued.pair_id]['public_key'] == issued.keypair.public_key
    assert len(record['pairs']) == 1
    assert await store.resolve(issued.key_id) == issued


@pytest.mark.anyio
async def test_unresolved_uncertainty_is_bounded_and_unavailable(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    for _ in range(MAX_ISSUE_ATTEMPTS + 1):
        kv.fail_next_write('before_commit')

    with pytest.raises(ComputeStoreUnavailable):
        await store.issue(user_key, OWNER)
    assert len(kv.write_faults) == 1


@pytest.mark.anyio
async def test_refused_write_is_unavailable_without_retry(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    kv.fail_next_write('before_commit', OpenBaoUnavailable)
    kv.fail_next_write('before_commit', OpenBaoUnavailable)

    with pytest.raises(ComputeStoreUnavailable):
        await store.issue(user_key, OWNER)
    assert len(kv.write_faults) == 1


@pytest.mark.anyio
async def test_rotation_publishes_new_current_pair_and_keeps_earlier_pairs(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        clock: Annotated[Clock, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    first = await store.issue(user_key, OWNER)
    clock.now = first.keypair.expiration - timedelta(seconds=59)

    second = await store.issue(user_key, OWNER)

    assert second.pair_id != first.pair_id
    assert second.keypair.expiration == clock.now + POLICY.lifetime
    record = kv.latest(_path(user_key))
    assert record['current_pair_id'] == second.pair_id
    assert record['pairs'][first.pair_id]['expiration'] == '2026-12-04T14:00:00+00:00'
    clock.now = first.keypair.expiration + timedelta(days=30)
    third = await store.issue(user_key, OWNER)
    assert set(kv.latest(
        _path(user_key))['pairs']) == {first.pair_id, second.pair_id, third.pair_id}


@pytest.mark.anyio
async def test_resolution_accepts_the_minimum_remaining_lifetime_and_rejects_less(
        store: Annotated[ComputeStore, pytest.fixture],
        clock: Annotated[Clock, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    issued = await store.issue(user_key, OWNER)

    clock.now = issued.keypair.expiration - timedelta(seconds=60)
    assert await store.resolve(issued.key_id) == issued
    clock.now += timedelta(seconds=1)
    with pytest.raises(ExpiredComputeKey):
        await store.resolve(issued.key_id)


@pytest.mark.anyio
async def test_resolution_until_expiry_accepts_less_than_the_minimum_and_rejects_expired(
        store: Annotated[ComputeStore, pytest.fixture],
        clock: Annotated[Clock, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    issued = await store.issue(user_key, OWNER)

    clock.now = issued.keypair.expiration - timedelta(seconds=1)
    assert await store.resolve_unexpired(issued.key_id) == issued
    clock.now += timedelta(seconds=1)
    with pytest.raises(ExpiredComputeKey):
        await store.resolve_unexpired(issued.key_id)


@pytest.mark.anyio
async def test_retained_non_current_pair_resolves_while_it_meets_the_minimum(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        clock: Annotated[Clock, pytest.fixture],
        user_key: Annotated[str, pytest.fixture]) -> None:
    first = await store.issue(user_key, OWNER)
    path = _path(user_key)
    record = kv.latest(path)
    newer_id = 'b' * 32
    newer = record['pairs'][first.pair_id] | {'expiration': '2026-12-04T15:00:00+00:00'}
    kv.replace_latest(
        path, record | {
            'pairs': record['pairs'] | {
                newer_id: newer
            }, 'current_pair_id': newer_id
        })

    assert await store.resolve(first.key_id) == first
    assert (await store.issue(user_key, OWNER)).pair_id == newer_id


@pytest.mark.anyio
@pytest.mark.parametrize('key_id',
                         [
                             'cnk:legacy_ab12cd34',
                             'cnk:' + 'a' * 64,
                             'cnk:' + 'a' * 64 + '.' + 'b' * 31,
                             'cnk:' + 'A' * 64 + '.' + 'b' * 32,
                             'cnk:../../' + 'a' * 58 + '.' + 'b' * 32,
                             'other:' + 'a' * 64 + '.' + 'b' * 32,
                             'cnk:' + 'a' * 64 + '.' + 'b' * 32 + '\n',
                             'cnk:' + 'a' * 10_000,
                         ])
async def test_malformed_or_legacy_id_is_unknown_without_reading_the_store(
        store: Annotated[ComputeStore, pytest.fixture],
        kv: Annotated[InMemoryKv, pytest.fixture],
        key_id: str) -> None:
    kv.unavailable = True

    with pytest.raises(UnknownComputeKey):
        await store.resolve(key_id)


@pytest.mark.anyio
async def test_unknown_record_or_pair_is_unknown(store: Annotated[ComputeStore, pytest.fixture],
                                                 user_key: Annotated[str, pytest.fixture]) -> None:
    issued = await store.issue(user_key, OWNER)
    other_record = f'cnk:{record_locator(public_key_pem(PrivateKey.generate()))}.{"b" * 32}'

    for key_id in (other_record, issued.key_id[:-32] + 'b' * 32):
        with pytest.raises(UnknownComputeKey):
            await store.resolve(key_id)
