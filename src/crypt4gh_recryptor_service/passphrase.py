"""Select the private key passphrase from its unattended sources.

The sources, in order: the environment variable, then the protected file that the
`private_key_passphrase_file` setting names. The passphrase is never a setting, so it is
never written to the configuration files.
"""

from dataclasses import dataclass, field
from enum import Enum
import os
from pathlib import Path

from fastapi import Request

PASSPHRASE_VARIABLE = 'C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE'
PASSPHRASE_FILE_VARIABLE = 'C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE_FILE'
PASSPHRASE_FILE_SETTING = 'private_key_passphrase_file'

UNATTENDED_SOURCES_GUIDANCE = (
    f'Set the environment variable {PASSPHRASE_VARIABLE}, or name a protected file that holds '
    f'the passphrase with the {PASSPHRASE_FILE_SETTING} setting or the environment variable '
    f'{PASSPHRASE_FILE_VARIABLE}.')


class PassphraseSource(str, Enum):
    ENVIRONMENT = 'environment'
    FILE = 'file'


class PassphraseSourceError(RuntimeError):
    """The configured passphrase source cannot supply a passphrase. The message has no secret."""


@dataclass(frozen=True)
class Passphrase:
    value: str = field(repr=False)
    source: PassphraseSource
    origin: str

    def report(self) -> str:
        return f'Using the private key passphrase from {self.origin}.'

    def __str__(self) -> str:
        return self.report()


def configured_passphrase(passphrase_file: str) -> Passphrase | None:
    """Return the passphrase from the first configured source, or None if none is configured.

    A set but empty environment variable is a configured source with an empty passphrase. After
    the variable is read, it is removed from the process environment.
    """
    _reject_other_spellings()
    if PASSPHRASE_VARIABLE in os.environ:
        return Passphrase(
            os.environ.pop(PASSPHRASE_VARIABLE),
            PassphraseSource.ENVIRONMENT,
            f'the environment variable {PASSPHRASE_VARIABLE}')
    if passphrase_file:
        return Passphrase(
            _read_passphrase_file(Path(passphrase_file)),
            PassphraseSource.FILE,
            f'the file {passphrase_file}')
    return None


def _reject_other_spellings() -> None:
    # Earlier versions read the variable without regard to case. Do not ignore such a variable
    # silently, and do not leave it in the environment for later code and child processes.
    others = [
        name for name in os.environ
        if name.upper() == PASSPHRASE_VARIABLE and name != PASSPHRASE_VARIABLE
    ]
    for name in others:
        del os.environ[name]
    if others:
        raise PassphraseSourceError(
            f'The environment variable {others[0]} is set. The service reads the passphrase only '
            f'from {PASSPHRASE_VARIABLE}, written in capital letters. Set that variable instead.')


def require_compute_passphrase(passphrase_file: str) -> Passphrase:
    passphrase = configured_passphrase(passphrase_file)
    if passphrase is None:
        raise PassphraseSourceError(
            f'No source supplies the private key passphrase. {UNATTENDED_SOURCES_GUIDANCE}')
    if not passphrase.value:
        # An empty passphrase would make new compute private keys without encryption.
        raise PassphraseSourceError(
            f'The passphrase from {passphrase.origin} is empty. Compute mode needs a non-empty '
            f'passphrase, because it encrypts the compute private keys with it.')
    return passphrase


async def get_private_key_passphrase(request: Request) -> str | None:
    """Request dependency: the passphrase that startup kept in the application's state.

    Asynchronous, so that FastAPI does not move this attribute read to a worker thread.
    """
    try:
        return request.app.state.private_key_passphrase
    except AttributeError:
        raise RuntimeError(
            'The application has no private key passphrase from startup. Start the service with '
            'the crypt4gh-recryptor-service command, not by serving the app directly.') from None


def _read_passphrase_file(path: Path) -> str:
    try:
        content = path.read_bytes().decode('utf-8')
    except UnicodeDecodeError:
        raise PassphraseSourceError(f'The passphrase file {path} is not UTF-8 text.') from None
    except OSError as error:
        raise PassphraseSourceError(
            f'Cannot read the passphrase file {path}: {error.strerror}.') from None
    if content.endswith('\r\n'):
        return content[:-2]
    if content.endswith('\n'):
        return content[:-1]
    return content
