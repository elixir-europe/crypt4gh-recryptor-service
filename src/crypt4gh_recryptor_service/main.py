import asyncio
from typing import cast, NoReturn

from crypt4gh_recryptor_service import compute_server
from crypt4gh_recryptor_service.cert import setup_ssl_cert
from crypt4gh_recryptor_service.config import (ComputeSettings,
                                               get_settings,
                                               ServerMode,
                                               setup_files,
                                               UserSettings)
from crypt4gh_recryptor_service.legacy_secrets import LegacySecretError, reject_legacy_passphrases
from crypt4gh_recryptor_service.passphrase import (configured_passphrase,
                                                   PassphraseSourceError,
                                                   require_compute_passphrase)
from crypt4gh_recryptor_service.terminal import ControllingTerminal
from crypt4gh_recryptor_service.user_keys import prepare_user_keys, UserKeys, UserKeyStartupError
from pydantic import ValidationError
import typer

app = typer.Typer()


def _fail(message: str) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(code=1)


def _compute_passphrase(passphrase_file: str) -> str:
    try:
        passphrase = require_compute_passphrase(passphrase_file)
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
    # TLS setup runs inside startup, after the OpenBao checks, so that they fail before mkcert
    # runs.
    def prepare_tls() -> None:
        if settings.use_https:
            setup_ssl_cert(settings)

    try:
        asyncio.run(compute_server.serve(settings, passphrase, prepare_tls))
    except ValidationError as error:
        typer.echo(f'Invalid compute configuration: {error}', err=True)
        raise typer.Exit(code=1) from None
    except compute_server.ComputeStartupError as error:
        typer.echo(f'Compute startup failed: {error}', err=True)
        raise typer.Exit(code=1) from None


def _serve_user(settings: UserSettings, passphrase: str | None) -> None:
    from crypt4gh_recryptor_service import user_server
    try:
        service = user_server.create_service(settings, passphrase)
    except ValidationError as error:
        typer.echo(f'Invalid user configuration: {error}', err=True)
        raise typer.Exit(code=1) from None
    asyncio.run(user_server.serve(service))


def _setup_and_run(server_mode: ServerMode) -> None:
    # Settings loads also reject a stored passphrase. Check first, so that the command ends
    # with the guidance and no traceback.
    try:
        reject_legacy_passphrases(server_mode)
    except LegacySecretError as error:
        _fail(str(error))
    setup_files(server_mode)
    settings = get_settings(server_mode)

    # Passphrase and key checks come before TLS setup, so that they fail before mkcert runs.
    match server_mode:
        case ServerMode.COMPUTE:
            passphrase = _compute_passphrase(settings.private_key_passphrase_file)
            _serve_compute(cast(ComputeSettings, settings), passphrase)
        case ServerMode.USER:
            user_settings = cast(UserSettings, settings)
            keys = _user_keys(user_settings)
            if settings.use_https:
                setup_ssl_cert(settings)
            _serve_user(user_settings, keys.passphrase)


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
