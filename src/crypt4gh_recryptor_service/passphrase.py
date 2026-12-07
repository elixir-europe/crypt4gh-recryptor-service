"""Select the private key passphrase from its unattended sources.

The sources, in order: the mode's secret environment variable, then the protected file that the
`keys.passphrase_path` setting names. The passphrase is never a setting, so it is never written to
the configuration files.
"""

from dataclasses import dataclass, field
from enum import Enum
import os
from pathlib import Path

from crypt4gh_recryptor_service.config import (environment_name,
                                               secret_variable,
                                               secret_variables,
                                               ServerMode)
from fastapi import Request

PASSPHRASE_SECRET = 'PRIVATE_KEY_PASSPHRASE'
PASSPHRASE_PATH_SETTING = ('keys', 'passphrase_path')


def passphrase_variable(mode: ServerMode) -> str:
    return secret_variable(mode, PASSPHRASE_SECRET)


def passphrase_variables() -> frozenset[str]:
    """The passphrase variables of both modes. No child process may inherit them."""
    return frozenset(secret_variables())


def unattended_sources_guidance(mode: ServerMode) -> str:
    return (f'Set the environment variable {passphrase_variable(mode)}, or name a protected file '
            f'that holds the passphrase with the keys.passphrase_path setting or the environment '
            f'variable {environment_name(mode, PASSPHRASE_PATH_SETTING)}.')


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


def configured_passphrase(mode: ServerMode, passphrase_path: Path | None) -> Passphrase | None:
    """Return the passphrase from the first configured source, or None if none is configured.

    A set but empty environment variable is a configured source with an empty passphrase. After
    the variable is read, it is removed from the process environment.
    """
    variable = passphrase_variable(mode)
    if variable in os.environ:
        return Passphrase(
            os.environ.pop(variable),
            PassphraseSource.ENVIRONMENT,
            f'the environment variable {variable}')
    if passphrase_path is not None:
        return Passphrase(
            _read_passphrase_file(passphrase_path),
            PassphraseSource.FILE,
            f'the file {passphrase_path}')
    return None


def require_compute_passphrase(passphrase_path: Path | None) -> Passphrase:
    passphrase = configured_passphrase(ServerMode.COMPUTE, passphrase_path)
    if passphrase is None:
        raise PassphraseSourceError(f'No source supplies the private key passphrase. '
                                    f'{unattended_sources_guidance(ServerMode.COMPUTE)}')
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
