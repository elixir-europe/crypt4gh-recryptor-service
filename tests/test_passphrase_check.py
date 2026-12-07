"""Check the compute passphrase against the check record in OpenBao before compute starts.

The record is kept in InMemoryKv (see openbao_double). Key generation and inspection use the real
runner, so that a wrong passphrase is detected by the Crypt4GH library, not by a stand-in.
"""

import asyncio
from typing import Annotated, Any

from crypt4gh_recryptor_service.crypt_runner import generate_keypair_material
from crypt4gh_recryptor_service.openbao import OpenBaoUnavailable, OpenBaoUncertainWrite
from crypt4gh_recryptor_service.passphrase_check import (check_compute_passphrase,
                                                         CHECK_RECORD_PATH,
                                                         PassphraseCheckFailed)
import pytest

from openbao_double import InMemoryKv

PASSPHRASE = 'non-secret-check-passphrase'
OTHER_PASSPHRASE = 'non-secret-other-check-passphrase'


@pytest.fixture
def kv() -> InMemoryKv:
    return InMemoryKv()


def _check(kv: InMemoryKv, passphrase: str = PASSPHRASE) -> None:
    asyncio.run(check_compute_passphrase(kv, passphrase))


def _failure(kv: InMemoryKv, passphrase: str = PASSPHRASE) -> str:
    with pytest.raises(PassphraseCheckFailed) as error:
        _check(kv, passphrase)
    message = str(error.value)
    for secret in (PASSPHRASE, OTHER_PASSPHRASE, 'PRIVATE KEY'):
        assert secret not in message
    assert error.value.__cause__ is None
    return message


def test_first_startup_creates_the_record_and_later_startups_accept_it(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    _check(kv)
    record = kv.latest(CHECK_RECORD_PATH)
    _check(kv)

    assert kv.writes == 1
    assert set(record) == {'schema_version', 'public_key', 'private_key'}
    assert record['private_key'].startswith('-----BEGIN CRYPT4GH PRIVATE KEY-----')
    assert PASSPHRASE not in repr(record)


def test_wrong_passphrase_stops_startup_and_changes_nothing(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    _check(kv, OTHER_PASSPHRASE)
    record = kv.latest(CHECK_RECORD_PATH)

    assert 'does not unlock' in _failure(kv)
    assert kv.latest(CHECK_RECORD_PATH) == record and kv.writes == 1


def _corruptions(record: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
    return {
        'mismatched key pair': record | {
            'public_key': other['public_key']
        },
        'unencrypted private key': other,
        'unsupported schema': record | {
            'schema_version': 2
        },
        'unknown field': record | {
            'extra': True
        },
        'missing private key': {
            key: value for key, value in record.items() if key != 'private_key'
        },
        'private key is not text': record | {
            'private_key': 7
        },
        'damaged private key': record | {
            'private_key': record['private_key'][:60]
        },
    }


@pytest.mark.parametrize('corruption',
                         [
                             'mismatched key pair',
                             'unencrypted private key',
                             'unsupported schema',
                             'unknown field',
                             'missing private key',
                             'private key is not text',
                             'damaged private key'
                         ])
def test_invalid_record_stops_startup_and_is_not_replaced(kv: Annotated[InMemoryKv, pytest.fixture],
                                                          corruption: str) -> None:
    _check(kv)
    record = kv.latest(CHECK_RECORD_PATH)
    kv.replace_latest(CHECK_RECORD_PATH, _corruptions(record, _record_made_with(''))[corruption])
    writes = kv.writes

    _failure(kv)

    assert kv.writes == writes


def test_deleted_record_or_unavailable_openbao_stops_startup_without_a_new_record(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    _check(kv)
    kv.delete_latest(CHECK_RECORD_PATH)
    writes = kv.writes

    _failure(kv)
    kv.unavailable = True
    assert 'OpenBao' in _failure(kv)
    assert kv.writes == writes


def test_record_in_the_stored_format_of_schema_version_1_is_accepted(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    # The literal stored JSON, as earlier versions of the service wrote it.
    material = generate_keypair_material(PASSPHRASE, 'check')
    kv.commit(CHECK_RECORD_PATH,
              {
                  'schema_version': 1,
                  'public_key': material.public_key,
                  'private_key': material.private_key,
              },
              0)

    _check(kv)

    assert kv.writes == 1


def test_unavailable_openbao_during_the_first_write_stops_startup(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    kv.fail_next_write('before_commit', OpenBaoUnavailable)

    assert 'OpenBao' in _failure(kv)
    assert kv.writes == 0


@pytest.mark.parametrize('moment', ['before_commit', 'after_commit'])
def test_uncertain_first_write_is_resolved_by_reading_again(kv: Annotated[InMemoryKv,
                                                                          pytest.fixture],
                                                            moment: str) -> None:
    kv.fail_next_write(moment, OpenBaoUncertainWrite)

    if moment == 'after_commit':
        _check(kv)
        assert kv.writes == 1
    else:
        _failure(kv)
        assert kv.writes == 0


def _record_made_with(passphrase: str) -> dict[str, Any]:
    other = InMemoryKv()
    asyncio.run(check_compute_passphrase(other, passphrase))
    return other.latest(CHECK_RECORD_PATH)


@pytest.mark.parametrize('winner', [PASSPHRASE, OTHER_PASSPHRASE])
def test_record_created_by_another_process_is_checked_not_replaced(kv: Annotated[InMemoryKv,
                                                                                 pytest.fixture],
                                                                   winner: str) -> None:
    competing = _record_made_with(winner)

    def other_process_commits_first(path: str) -> None:
        kv.before_write = lambda path: None
        kv.commit(path, competing, 0)

    kv.before_write = other_process_commits_first

    if winner == PASSPHRASE:
        _check(kv)
    else:
        assert 'does not unlock' in _failure(kv)
    assert kv.writes == 1 and kv.latest(CHECK_RECORD_PATH) == competing
