"""The sources of secrets, and the fixed chain of sources for each secret.

A secret is never a setting. A setting can only name where a secret is, such as
`keys.passphrase_path` or `openbao.token_path`. The sources:

- Environment: the variable is read and then removed from the process environment.
- File: UTF-8 text; at most one final line break is removed.
- Terminal: user mode only; asks at the controlling terminal.
- OpenBao: one field of one record.

The chains:

- Private key passphrase: the mode's `SECRETS_PRIVATE_KEY_PASSPHRASE` variable, then the file that
  `keys.passphrase_path` names, then (user mode only, in `user_keys`) the terminal.
- Keycloak client secret (compute): the OpenBao record `keycloak`, field `client_secret`.
- OpenBao service token (compute): the file that `openbao.token_path` names, read again for each
  request.

Messages name a source, never a secret.
"""

from dataclasses import dataclass, field
from enum import Enum
import os
from pathlib import Path
from typing import Protocol

from crypt4gh_recryptor_service.config import (environment_name,
                                               secret_variable,
                                               secret_variables,
                                               ServerMode)
from crypt4gh_recryptor_service.terminal import Terminal
from fastapi import Request

PASSPHRASE = 'private key passphrase'
PASSPHRASE_SECRET = 'PRIVATE_KEY_PASSPHRASE'
PASSPHRASE_PATH_SETTING = ('keys', 'passphrase_path')
KEYCLOAK_SECRET = 'Keycloak client secret'
KEYCLOAK_SECRET_PATH = 'keycloak'
KEYCLOAK_SECRET_FIELD = 'client_secret'
OPENBAO_TOKEN = 'OpenBao token'


class SecretSource(str, Enum):
    ENVIRONMENT = 'environment'
    FILE = 'file'
    TERMINAL = 'terminal'
    OPENBAO = 'openbao'


class SecretSourceError(RuntimeError):
    """A source cannot supply its secret. The message has no secret."""


@dataclass(frozen=True)
class Secret:
    value: str = field(repr=False)
    source: SecretSource
    origin: str
    name: str = PASSPHRASE

    def report(self) -> str:
        return f'Using the {self.name} from {self.origin}.'

    def __str__(self) -> str:
        return self.report()


class SecretStore(Protocol):
    async def read_secret(self, path: str, field: str) -> str:
        ...


# Sources


def from_environment(variable: str, name: str = PASSPHRASE) -> Secret | None:
    """The variable's value, or None if it is not set. The variable is removed after reading.

    A set but empty variable is a configured source with an empty value.
    """
    if variable not in os.environ:
        return None
    return Secret(
        os.environ.pop(variable),
        SecretSource.ENVIRONMENT,
        f'the environment variable {variable}',
        name)


def from_file(path: Path, name: str = PASSPHRASE) -> Secret:
    try:
        content = path.read_bytes().decode('utf-8')
    except UnicodeDecodeError:
        raise SecretSourceError(f'The {name} file {path} is not UTF-8 text.') from None
    except OSError as error:
        raise SecretSourceError(f'Cannot read the {name} file {path}: {error.strerror}.') from None
    return Secret(_without_final_line_break(content), SecretSource.FILE, f'the file {path}', name)


def from_terminal(terminal: Terminal, prompt: str, name: str = PASSPHRASE) -> Secret:
    """Ask at the controlling terminal, without echo."""
    return Secret(terminal.read_secret(prompt), SecretSource.TERMINAL, 'the terminal', name)


async def from_openbao(store: SecretStore, path: str, field: str, name: str) -> Secret:
    """The field of the OpenBao record. OpenBaoUnavailable passes through."""
    return Secret(await store.read_secret(path, field),
                  SecretSource.OPENBAO,
                  f'the OpenBao record {path}, field {field}',
                  name)


def _without_final_line_break(content: str) -> str:
    if content.endswith('\r\n'):
        return content[:-2]
    if content.endswith('\n'):
        return content[:-1]
    return content


# The private key passphrase


def passphrase_variable(mode: ServerMode) -> str:
    return secret_variable(mode, PASSPHRASE_SECRET)


def passphrase_variables() -> frozenset[str]:
    """The passphrase variables of both modes. No child process may inherit them."""
    return frozenset(secret_variables())


def unattended_sources_guidance(mode: ServerMode) -> str:
    return (f'Set the environment variable {passphrase_variable(mode)}, or name a protected file '
            f'that holds the passphrase with the keys.passphrase_path setting or the environment '
            f'variable {environment_name(mode, PASSPHRASE_PATH_SETTING)}.')


def configured_passphrase(mode: ServerMode, passphrase_path: Path | None) -> Secret | None:
    """The passphrase from the first unattended source, or None if none is configured."""
    passphrase = from_environment(passphrase_variable(mode))
    if passphrase is None and passphrase_path is not None:
        passphrase = from_file(passphrase_path)
    return passphrase


def require_compute_passphrase(passphrase_path: Path | None) -> Secret:
    """Compute mode never asks at a terminal and refuses an empty passphrase."""
    passphrase = configured_passphrase(ServerMode.COMPUTE, passphrase_path)
    if passphrase is None:
        raise SecretSourceError(f'No source supplies the private key passphrase. '
                                f'{unattended_sources_guidance(ServerMode.COMPUTE)}')
    if not passphrase.value:
        # An empty passphrase would make new compute private keys without encryption.
        raise SecretSourceError(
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


# The compute secrets


async def keycloak_client_secret(store: SecretStore) -> Secret:
    return await from_openbao(store, KEYCLOAK_SECRET_PATH, KEYCLOAK_SECRET_FIELD, KEYCLOAK_SECRET)


def openbao_token(path: Path) -> str:
    """The service token, read again for each request so that an agent can renew it.

    Raises SecretSourceError if the file cannot be read or holds only white space.
    """
    token = from_file(path, OPENBAO_TOKEN).value.strip()
    if not token:
        raise SecretSourceError(f'The {OPENBAO_TOKEN} file {path} is empty.')
    return token
