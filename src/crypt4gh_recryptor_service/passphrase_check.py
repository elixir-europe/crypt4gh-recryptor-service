"""Check the compute passphrase against one check record in OpenBao before compute starts.

The record holds a Crypt4GH key pair whose private key is encrypted with the compute passphrase.
The first startup that finds no record makes one. Every later startup must unlock it. Messages
never contain the passphrase or key material.
"""

from typing import Any

from crypt4gh_recryptor_service.crypt import (crypt4gh_generate_keypair_material,
                                              crypt4gh_inspect_key_material)
from crypt4gh_recryptor_service.key_text import KeypairMaterial
from crypt4gh_recryptor_service.keypair_status import KeypairStatus
from crypt4gh_recryptor_service.openbao import (KeyValueStore,
                                                OpenBaoConflict,
                                                OpenBaoUnavailable,
                                                OpenBaoUncertainWrite)

CHECK_RECORD_PATH = 'passphrase-check'
SCHEMA_VERSION = 1
_FIELDS = {'schema_version', 'public_key', 'private_key'}
_COMMENT = 'crypt4gh-recryptor-service compute passphrase check'


class PassphraseCheckFailed(Exception):
    """The compute passphrase could not be confirmed. The message has no secret."""


async def check_compute_passphrase(kv: KeyValueStore, passphrase: str) -> None:
    """Confirm that the passphrase unlocks the check record; make the record if none exists."""
    stored = await _read(kv)
    if stored is None:
        material = await crypt4gh_generate_keypair_material(passphrase, _COMMENT)
        try:
            await kv.write(CHECK_RECORD_PATH, _check_record(material), 0)
            return
        except (OpenBaoConflict, OpenBaoUncertainWrite):
            # Another process may have made the record, or this write may have committed.
            stored = await _read(kv)
        except OpenBaoUnavailable:
            raise _unavailable() from None
        if stored is None:
            raise PassphraseCheckFailed(
                'Unable to confirm the compute passphrase check record in OpenBao') from None
    await _confirm(stored, passphrase)


async def _read(kv: KeyValueStore) -> dict[str, Any] | None:
    try:
        stored = await kv.read(CHECK_RECORD_PATH)
    except OpenBaoUnavailable:
        raise _unavailable() from None
    return None if stored is None else stored.data


async def _confirm(stored: dict[str, Any], passphrase: str) -> None:
    if (set(stored) != _FIELDS or stored['schema_version'] != SCHEMA_VERSION or
            not all(isinstance(stored[name], str) for name in ('public_key', 'private_key'))):
        raise _invalid()
    status = await crypt4gh_inspect_key_material(
        KeypairMaterial(public_key=stored['public_key'], private_key=stored['private_key']),
        passphrase)
    if status == KeypairStatus.COULD_NOT_UNLOCK:
        raise PassphraseCheckFailed(
            'The compute passphrase does not unlock the passphrase check record in OpenBao. '
            'Give the passphrase that compute used before.')
    if status != KeypairStatus.UNLOCKED_MATCHING:
        raise _invalid()


def _check_record(material: KeypairMaterial) -> dict[str, Any]:
    return {
        'schema_version': SCHEMA_VERSION,
        'public_key': material.public_key,
        'private_key': material.private_key,
    }


def _unavailable() -> PassphraseCheckFailed:
    return PassphraseCheckFailed('Unable to read the compute passphrase check record from OpenBao')


def _invalid() -> PassphraseCheckFailed:
    return PassphraseCheckFailed('The compute passphrase check record in OpenBao is not valid')
