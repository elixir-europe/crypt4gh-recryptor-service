import asyncio
from pathlib import Path
import subprocess
import sys
import time
from typing import cast

from crypt4gh_recryptor_service.cert import (generate_uvicorn_ssl_cert_options, setup_ssl_cert,
                                             validate_pulsar_client_certificate)
from crypt4gh_recryptor_service.compute_auth import keycloak_is_configured, keycloak_tls_context
from crypt4gh_recryptor_service.config import (ComputeSettings, get_settings, ServerMode,
                                               setup_files, UserSettings)
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
from crypt4gh_recryptor_service.util import run_in_subprocess
import typer

app = typer.Typer()


def _run_compute_listeners(settings: ComputeSettings):
    invalid_ports = (not 1 <= settings.port <= 65535 or
                     not 1 <= settings.pulsar_port <= 65535 or
                     settings.pulsar_port == settings.port)
    invalid_hosts = not settings.host.strip() or not settings.pulsar_host.strip()
    if (not settings.use_https or invalid_ports or invalid_hosts or
            not settings.pulsar_client_certificate or
            not keycloak_is_configured(settings)):
        raise ValueError('Required compute authentication configuration is missing')

    # Validate the pinned client certificate before either listener starts.
    validate_pulsar_client_certificate(settings.pulsar_client_certificate)
    keycloak_tls_context(settings)
    common = [sys.executable, '-m', 'uvicorn', '--app-dir', str(Path(__file__).parent),
              '--ssl-certfile', str(settings.certfile_path),
              '--ssl-keyfile', str(settings.keyfile_path)]
    commands = [
        [*common, '--host', settings.host, '--port', str(settings.port), 'compute:app'],
        [sys.executable, '-m', 'crypt4gh_recryptor_service.internal_listener'],
    ]
    processes = []
    try:
        for command in commands:
            processes.append(subprocess.Popen(command))
        while all(process.poll() is None for process in processes):
            time.sleep(0.1)
        raise RuntimeError('A compute listener stopped')
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            process.wait()


def _setup_and_run(server_mode: ServerMode):
    setup_files(server_mode)
    settings = get_settings(server_mode)

    if settings.use_https:
        setup_ssl_cert(settings)

    if server_mode == ServerMode.COMPUTE:
        _run_compute_listeners(cast(ComputeSettings, settings))
        return

    uvicorn_ssl_options = generate_uvicorn_ssl_cert_options(settings)

    if server_mode == ServerMode.USER:
        settings = cast(UserSettings, settings)
        keypair_paths = [settings.user_private_key_path, settings.user_public_key_path]
        if all(not key_path.exists() for key_path in keypair_paths):
            print('User key pair files do not exist. Generating new keypair...')

            private_key, public_key = keypair_paths
            asyncio.run(
                crypt4gh_generate_keypair(
                    Path(private_key),
                    Path(public_key),
                    settings.private_key_passphrase,
                    settings.private_key_comment,
                    verbose=settings.dev_mode))
        for key_path in keypair_paths:
            if not key_path.exists():
                raise ValueError(f'User key file "{key_path}" is missing!')

    run_in_subprocess(
        f'uvicorn --host {settings.host} --port {settings.port} '
        f'{uvicorn_ssl_options}{"--reload " if settings.dev_mode else "--workers 4 "}'
        f'--app-dir {Path(__file__).parent} {server_mode.value}:app',
        verbose=settings.dev_mode)


@app.command()
def user():
    """Runs crypt4gh-recryptor-service in user mode"""
    _setup_and_run(ServerMode.USER)


@app.command()
def compute():
    """Runs crypt4gh-recryptor-service in compute mode"""
    _setup_and_run(ServerMode.COMPUTE)


if __name__ == '__main__':
    app()
