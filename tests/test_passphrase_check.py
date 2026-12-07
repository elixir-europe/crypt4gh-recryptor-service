"""Check the compute passphrase against the check record in OpenBao before compute starts.

The record is kept in InMemoryKv (see openbao_double). Key generation and inspection use the real
runner, so that a wrong passphrase is detected by the Crypt4GH library, not by a stand-in.
"""

import asyncio
from typing import Annotated, Any, Callable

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


def _record_made_with(passphrase: str) -> dict[str, Any]:
    other = InMemoryKv()
    asyncio.run(check_compute_passphrase(other, passphrase))
    return other.latest(CHECK_RECORD_PATH)


Record = dict[str, Any]
# Each corruption makes an invalid record from a valid record and a record that has an
# unencrypted private key.
CORRUPTIONS: dict[str, Callable[[Record, Record], Record]] = {
    'mismatched key pair':
        lambda record, other: record | {
            'public_key': other['public_key']
        },
    'unencrypted private key':
        lambda record, other: other,
    'unsupported schema':
        lambda record, other: record | {
            'schema_version': 2
        },
    'unknown field':
        lambda record, other: record | {
            'extra': True
        },
    'missing private key':
        lambda record, other: {
            key: value for key, value in record.items() if key != 'private_key'
        },
    'private key is not text':
        lambda record, other: record | {
            'private_key': 7
        },
    'damaged private key':
        lambda record, other: record | {
            'private_key': record['private_key'][:60]
        },
}


@pytest.mark.parametrize('corrupt', CORRUPTIONS.values(), ids=CORRUPTIONS)
def test_invalid_record_stops_startup_and_is_not_replaced(
        kv: Annotated[InMemoryKv, pytest.fixture], corrupt: Callable[[Record, Record],
                                                                     Record]) -> None:
    _check(kv)
    kv.replace_latest(CHECK_RECORD_PATH,
                      corrupt(kv.latest(CHECK_RECORD_PATH), _record_made_with('')))
    writes = kv.writes

    _failure(kv)

    assert kv.writes == writes


def test_deleted_record_stops_startup_without_a_new_record(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    _check(kv)
    kv.delete_latest(CHECK_RECORD_PATH)

    _failure(kv)

    assert kv.writes == 1


def test_unavailable_openbao_stops_startup_without_a_new_record(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    _check(kv)
    kv.unavailable = True

    assert 'OpenBao' in _failure(kv)
    assert kv.writes == 1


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


def test_uncertain_first_write_that_committed_is_found_by_reading_again(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    kv.fail_next_write('after_commit', OpenBaoUncertainWrite)

    _check(kv)

    assert kv.writes == 1


def test_uncertain_first_write_that_did_not_commit_stops_startup(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    kv.fail_next_write('before_commit', OpenBaoUncertainWrite)

    _failure(kv)

    assert kv.writes == 0


def _another_process_commits_first(kv: InMemoryKv, competing: Record) -> None:
    def commit_first(path: str) -> None:
        kv.before_write = lambda path: None
        kv.commit(path, competing, 0)

    kv.before_write = commit_first


def test_matching_record_created_by_another_process_is_accepted_not_replaced(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    competing = _record_made_with(PASSPHRASE)
    _another_process_commits_first(kv, competing)

    _check(kv)

    assert kv.writes == 1 and kv.latest(CHECK_RECORD_PATH) == competing


def test_other_record_created_by_another_process_stops_startup_and_is_not_replaced(
        kv: Annotated[InMemoryKv, pytest.fixture]) -> None:
    competing = _record_made_with(OTHER_PASSPHRASE)
    _another_process_commits_first(kv, competing)

    assert 'does not unlock' in _failure(kv)
    assert kv.writes == 1 and kv.latest(CHECK_RECORD_PATH) == competing
