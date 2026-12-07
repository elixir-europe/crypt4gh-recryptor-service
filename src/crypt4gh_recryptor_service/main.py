import asyncio
from functools import partial
from pathlib import Path
from typing import NoReturn, TypeVar

from crypt4gh_recryptor_service import compute_server
from crypt4gh_recryptor_service.cert import setup_ssl_cert
from crypt4gh_recryptor_service.config import (ComputeSettings,
                                               load_settings,
                                               ServerMode,
                                               ServiceSettings,
                                               SettingsError,
                                               setup_files,
                                               UserSettings)
from crypt4gh_recryptor_service.passphrase import (configured_passphrase,
                                                   PassphraseSourceError,
                                                   require_compute_passphrase)
from crypt4gh_recryptor_service.terminal import ControllingTerminal
from crypt4gh_recryptor_service.user_keys import prepare_user_keys, UserKeys, UserKeyStartupError
import typer

app = typer.Typer()

SettingsT = TypeVar('SettingsT', bound=ServiceSettings)


def _fail(message: str) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(code=1)


def _configured(mode: ServerMode, kind: type[SettingsT]) -> SettingsT:
    """Complete the YAML file and load the settings, or stop with every problem."""
    try:
        setup_files(mode)
        settings = load_settings(mode)
    except SettingsError as error:
        _fail(str(error))
    assert isinstance(settings, kind)
    return settings


def _compute_passphrase(passphrase_path: Path | None) -> str:
    try:
        passphrase = require_compute_passphrase(passphrase_path)
    except PassphraseSourceError as error:
        _fail(f'{error} Compute mode does not ask for the passphrase.')
    typer.echo(passphrase.report())
    return passphrase.value


def _user_keys(settings: UserSettings) -> UserKeys:
    try:
        configured = configured_passphrase(ServerMode.USER, settings.keys.passphrase_path)
        return asyncio.run(prepare_user_keys(settings, configured, ControllingTerminal()))
    except (PassphraseSourceError, UserKeyStartupError) as error:
        _fail(str(error))


def _prepare_tls(settings: ServiceSettings) -> None:
    setup_ssl_cert(settings)


def _serve_compute(settings: ComputeSettings, passphrase: str) -> None:
    # TLS setup runs inside startup, after the OpenBao checks, so that they fail before mkcert
    # runs.
    try:
        asyncio.run(compute_server.serve(settings, passphrase, partial(_prepare_tls, settings)))
    except compute_server.ComputeStartupError as error:
        _fail(f'Compute startup failed: {error}')


def _serve_user(settings: UserSettings, passphrase: str | None) -> None:
    from crypt4gh_recryptor_service import user_server
    asyncio.run(user_server.serve(user_server.create_service(settings, passphrase)))


# Settings, passphrase and key checks come before TLS setup, so that they fail before mkcert runs.


@app.command()
def user() -> None:
    """Runs crypt4gh-recryptor-service in user mode"""
    settings = _configured(ServerMode.USER, UserSettings)
    keys = _user_keys(settings)
    setup_ssl_cert(settings)
    _serve_user(settings, keys.passphrase)


@app.command()
def compute() -> None:
    """Runs crypt4gh-recryptor-service in compute mode"""
    settings = _configured(ServerMode.COMPUTE, ComputeSettings)
    _serve_compute(settings, _compute_passphrase(settings.keys.passphrase_path))


if __name__ == '__main__':
    app()
