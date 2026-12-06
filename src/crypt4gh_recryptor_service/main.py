import asyncio
from pathlib import Path
from typing import cast, NoReturn

from crypt4gh_recryptor_service import compute_server
from crypt4gh_recryptor_service.cert import generate_uvicorn_ssl_cert_options, setup_ssl_cert
from crypt4gh_recryptor_service.config import (ComputeSettings,
                                               get_settings,
                                               ServerMode,
                                               setup_files,
                                               UserSettings)
from crypt4gh_recryptor_service.legacy_secrets import LegacySecretError, reject_legacy_passphrases
from crypt4gh_recryptor_service.passphrase import (configured_passphrase,
                                                   PassphraseSourceError,
                                                   require_configured_passphrase)
from crypt4gh_recryptor_service.terminal import ControllingTerminal
from crypt4gh_recryptor_service.user_keys import prepare_user_keys, UserKeys, UserKeyStartupError
from crypt4gh_recryptor_service.util import run_in_subprocess
from pydantic import ValidationError
import typer

app = typer.Typer()


def _fail(message: str) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(code=1)


def _compute_passphrase(passphrase_file: str) -> str:
    try:
        passphrase = require_configured_passphrase(passphrase_file)
    except PassphraseSourceError as error:
        _fail(f'{error} Compute mode does not ask for the passphrase.')
    typer.echo(passphrase.report())
    return passphrase.value


def _user_keys(settings: UserSettings) -> UserKeys:
    try:
        configured = configured_passphrase(settings.private_key_passphrase_file)
        return asyncio.run(prepare_user_keys(settings, configured, ControllingTerminal()))
    except (PassphraseSourceError, UserKeyStartupError) as error:
        _fail(str(error))


def _serve_compute(settings: ComputeSettings, passphrase: str) -> None:
    try:
        servers = compute_server.create_servers(settings, passphrase)
    except ValidationError as error:
        typer.echo(f'Invalid compute configuration: {error}', err=True)
        raise typer.Exit(code=1) from None
    asyncio.run(compute_server.serve_until_either_stops(servers))


def _serve_user(settings: UserSettings, passphrase: str | None) -> None:
    from crypt4gh_recryptor_service import user_server
    try:
        service = user_server.create_service(settings, passphrase)
    except ValidationError as error:
        typer.echo(f'Invalid user configuration: {error}', err=True)
        raise typer.Exit(code=1) from None
    asyncio.run(user_server.serve(service))


def _setup_and_run(server_mode: ServerMode) -> None:
    # Before the first settings load, which fails on a stored passphrase and shows it.
    try:
        reject_legacy_passphrases(server_mode)
    except LegacySecretError as error:
        _fail(str(error))
    setup_files(server_mode)
    settings = get_settings(server_mode)

    # Passphrase and key checks come before TLS setup, so that they fail before mkcert runs.
    if server_mode == ServerMode.COMPUTE:
        passphrase = _compute_passphrase(settings.private_key_passphrase_file)
        if settings.use_https:
            setup_ssl_cert(settings)
        _serve_compute(cast(ComputeSettings, settings), passphrase)
        return

    if server_mode == ServerMode.USER:
        user_settings = cast(UserSettings, settings)
        keys = _user_keys(user_settings)
        if settings.use_https:
            setup_ssl_cert(settings)
        _serve_user(user_settings, keys.passphrase)
        return

    if settings.use_https:
        setup_ssl_cert(settings)
    run_in_subprocess(
        f'uvicorn --host {settings.host} --port {settings.port} '
        f"{generate_uvicorn_ssl_cert_options(settings)}"
        f"{'--reload ' if settings.dev_mode else '--workers 4 '}"
        f'--app-dir {Path(__file__).parent} {server_mode.value}:app',
        verbose=settings.dev_mode)


@app.command()
def user() -> None:
    """Runs crypt4gh-recryptor-service in user mode"""
    _setup_and_run(ServerMode.USER)


@app.command()
def compute() -> None:
    """Runs crypt4gh-recryptor-service in compute mode"""
    _setup_and_run(ServerMode.COMPUTE)


if __name__ == '__main__':
    app()
