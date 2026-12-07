"""Validate the user key pair before the user service starts, or generate one with consent.

Existing key files are never changed. A new pair is generated only when both files are
missing and the user confirms at a terminal.
"""

from dataclasses import dataclass, field
import os
from pathlib import Path

from crypt4gh_recryptor_service.config import ServerMode, UserSettings
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair, crypt4gh_inspect_keypair
from crypt4gh_recryptor_service.keypair_status import KeyPairStatus
from crypt4gh_recryptor_service.secret_sources import (from_terminal,
                                                       Secret,
                                                       unattended_sources_guidance)
from crypt4gh_recryptor_service.terminal import Terminal, TerminalInputError

MAX_PASSPHRASE_ATTEMPTS = 3
PASSPHRASE_PROMPT = 'Passphrase for the user private key: '
CONSENT_PROMPT = 'Generate a new user key pair? [y/N] '
NEW_PASSPHRASE_PROMPT = 'New passphrase: '
REPEAT_PASSPHRASE_PROMPT = 'Repeat the passphrase: '
UNENCRYPTED_PROMPT = 'Create an unencrypted private key? [y/N] '

NEW_PAIR_WARNING = ('A new key pair cannot decrypt data that was encrypted for an earlier user '
                    'key. If you have such data, stop here and restore the earlier key pair.')
PASSPHRASE_ADVICE = ('Choose a passphrase that you do not use elsewhere. Save it in a password '
                     'manager: you must type or paste it each time the service starts.')
NOT_GENERATED = 'No key pair was generated.'


class UserKeyStartupError(RuntimeError):
    """The user key pair cannot be used or made. The message is guidance and has no secret."""


@dataclass(frozen=True)
class UserKeys:
    private_key_path: Path
    public_key_path: Path
    passphrase: str | None = field(repr=False)


async def prepare_user_keys(settings: UserSettings, configured: Secret | None,
                            terminal: Terminal) -> UserKeys:
    private_key, public_key = settings.keys.private_key_path, settings.keys.public_key_path
    present = [path for path in (private_key, public_key) if os.path.lexists(path)]
    try:
        if not present:
            passphrase = await _generate(private_key,
                                         public_key,
                                         configured,
                                         terminal,
                                         settings.keys.comment)
        elif len(present) == 1:
            [missing] = [path for path in (private_key, public_key) if path not in present]
            raise UserKeyStartupError(
                f'The user key file {missing} is missing, but {present[0]} exists. Restore the '
                f'missing file, or move the remaining file away so that the service can '
                f'generate a new pair. The service does not change the remaining file.')
        else:
            passphrase = await _validate(private_key, public_key, configured, terminal)
    except TerminalInputError as error:
        raise UserKeyStartupError(str(error)) from None
    return UserKeys(private_key, public_key, passphrase)


async def _inspect(private_key: Path, public_key: Path, passphrase: str | None) -> KeyPairStatus:
    try:
        return await crypt4gh_inspect_keypair(private_key, public_key, passphrase)
    except RuntimeError:
        # CryptCommandError, or the runner could not start.
        raise UserKeyStartupError(
            f'Could not inspect the user key pair {private_key} and {public_key}.') from None


def _unusable(status: KeyPairStatus, private_key: Path, public_key: Path) -> UserKeyStartupError:
    if status is KeyPairStatus.MISMATCHED:
        return UserKeyStartupError(
            f'The user private key {private_key} and public key {public_key} do not match. '
            f'Restore the matching pair. The service does not change these files.')
    return UserKeyStartupError(
        f'Cannot use the user key pair {private_key} and {public_key}: a file is malformed or '
        f'uses an unsupported key format. Use a Crypt4GH or a supported OpenSSH key pair. The '
        f'service does not change these files.')


def _warn_unencrypted(private_key: Path) -> None:
    print(f'Warning: the user private key {private_key} is unencrypted. Anyone who gets a copy '
          f'of the file can use it.')


async def _validate(private_key: Path,
                    public_key: Path,
                    configured: Secret | None,
                    terminal: Terminal) -> str | None:
    if configured is not None:
        return await _validate_with_configured(private_key, public_key, configured)

    status = await _inspect(private_key, public_key, None)
    if status is KeyPairStatus.UNENCRYPTED_MATCHING:
        _warn_unencrypted(private_key)
        return None
    if status is not KeyPairStatus.PASSPHRASE_REQUIRED:
        raise _unusable(status, private_key, public_key)
    if not terminal.available():
        raise UserKeyStartupError(
            f'The user private key {private_key} is encrypted, and no terminal is attached to '
            f'ask for its passphrase. {unattended_sources_guidance(ServerMode.USER)}')
    for _ in range(MAX_PASSPHRASE_ATTEMPTS):
        typed = from_terminal(terminal, PASSPHRASE_PROMPT)
        status = await _inspect(private_key, public_key, typed.value)
        if status is KeyPairStatus.UNLOCKED_MATCHING:
            print(typed.report())
            return typed.value
        if status not in (KeyPairStatus.COULD_NOT_UNLOCK, KeyPairStatus.PASSPHRASE_REQUIRED):
            raise _unusable(status, private_key, public_key)
        terminal.write('Could not unlock the user private key with this passphrase.')
    raise UserKeyStartupError(f'Could not unlock the user private key {private_key} after '
                              f'{MAX_PASSPHRASE_ATTEMPTS} attempts.')


async def _validate_with_configured(private_key: Path, public_key: Path,
                                    configured: Secret) -> str | None:
    status = await _inspect(private_key, public_key, configured.value)
    if status is KeyPairStatus.UNENCRYPTED_MATCHING:
        _warn_unencrypted(private_key)
        print(f'The passphrase from {configured.origin} is not needed.')
        return None
    if status is KeyPairStatus.UNLOCKED_MATCHING:
        print(configured.report())
        return configured.value
    if status is KeyPairStatus.PASSPHRASE_REQUIRED:
        raise UserKeyStartupError(
            f'The user private key {private_key} is encrypted, and the passphrase from '
            f'{configured.origin} is empty.')
    if status is KeyPairStatus.COULD_NOT_UNLOCK:
        raise UserKeyStartupError(f'Could not unlock the user private key {private_key} with '
                                  f'the passphrase from {configured.origin}.')
    raise _unusable(status, private_key, public_key)


def _confirmed(answer: str) -> bool:
    return answer.strip().lower() in ('y', 'yes')


async def _generate(private_key: Path,
                    public_key: Path,
                    configured: Secret | None,
                    terminal: Terminal,
                    comment: str) -> str | None:
    if not terminal.available():
        raise UserKeyStartupError(
            f'No user key pair exists at {private_key} and {public_key}. The service generates '
            f'a new pair only after you confirm it at a terminal, and no terminal is attached. '
            f'Start the service from a terminal, or copy an existing key pair to these paths.')
    if configured is not None and not configured.value:
        raise UserKeyStartupError(
            f'The passphrase from {configured.origin} is empty. A new private key needs a '
            f'non-empty passphrase from a configured source. {NOT_GENERATED}')
    terminal.write(f'No user key pair exists at {private_key} and {public_key}.')
    terminal.write(NEW_PAIR_WARNING)
    if not _confirmed(terminal.read_line(CONSENT_PROMPT)):
        raise UserKeyStartupError(NOT_GENERATED)
    if configured is not None:
        print(configured.report())
        passphrase: str | None = configured.value
    else:
        passphrase = _ask_new_passphrase(terminal)
    await _generate_pair(private_key, public_key, passphrase, comment)
    print(f'Generated a new user key pair at {private_key} and {public_key}.')
    return passphrase


def _ask_new_passphrase(terminal: Terminal) -> str | None:
    terminal.write(PASSPHRASE_ADVICE)
    first = terminal.read_secret(NEW_PASSPHRASE_PROMPT)
    if not first:
        terminal.write('Warning: without a passphrase, anyone who gets a copy of the private key '
                       'file can use it.')
        if _confirmed(terminal.read_line(UNENCRYPTED_PROMPT)):
            return None
        raise UserKeyStartupError(NOT_GENERATED)
    if terminal.read_secret(REPEAT_PASSPHRASE_PROMPT) != first:
        raise UserKeyStartupError(f'The two passphrases are different. {NOT_GENERATED}')
    return first


async def _generate_pair(private_key: Path, public_key: Path, passphrase: str | None,
                         comment: str) -> None:
    for directory in {private_key.parent, public_key.parent}:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Both files were missing before, so any key file present after a failure is ours.
    try:
        await crypt4gh_generate_keypair(private_key, public_key, passphrase, comment)
    except BaseException as error:
        for path in (private_key, public_key):
            if os.path.lexists(path):
                path.unlink()
        if isinstance(error, Exception):
            raise UserKeyStartupError(
                f'Could not generate the user key pair. {NOT_GENERATED}') from None
        raise
