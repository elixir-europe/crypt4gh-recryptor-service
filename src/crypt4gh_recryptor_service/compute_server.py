"""Serve the public and the internal (Pulsar) compute listeners from one process."""

import asyncio
from contextlib import asynccontextmanager
from functools import partial
import ssl
from typing import AsyncIterator, Callable

from crypt4gh_recryptor_service.app import create_app, report_malformed_headers
from crypt4gh_recryptor_service.compute import (generate_compute_keypair,
                                                internal_router,
                                                public_router)
from crypt4gh_recryptor_service.compute_auth import KeycloakIntrospector
from crypt4gh_recryptor_service.compute_store import ComputeStore, KeyPolicy
from crypt4gh_recryptor_service.config import ComputeKeycloakSettings, ComputeSettings
from crypt4gh_recryptor_service.openbao import OpenBaoKv, OpenBaoUnavailable
from crypt4gh_recryptor_service.passphrase_check import (check_compute_passphrase,
                                                         PassphraseCheckFailed)
from crypt4gh_recryptor_service.secret_sources import keycloak_client_secret
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI
from pydantic import SecretStr
from starlette.types import Lifespan
import uvicorn


def _trust_pinned_certificate_only(certificate: x509.Certificate,
                                   _config: uvicorn.Config,
                                   default_factory: Callable[[], ssl.SSLContext]) -> ssl.SSLContext:
    context = default_factory()
    context.load_verify_locations(
        cadata=certificate.public_bytes(serialization.Encoding.PEM).decode('ascii'))
    # Accept the pinned leaf certificate itself as trust anchor, not its issuing CA.
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


class ComputeStartupError(Exception):
    pass


def _public_lifespan(keycloak: ComputeKeycloakSettings,
                     client_secret: SecretStr,
                     store: ComputeStore) -> Lifespan[FastAPI]:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[dict]:
        async with KeycloakIntrospector.connect(keycloak, client_secret) as introspector:
            yield {'keycloak_introspector': introspector, 'compute_store': store}

    return lifespan


def _internal_lifespan(store: ComputeStore) -> Lifespan[FastAPI]:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[dict]:
        yield {'compute_store': store}

    return lifespan


def _public_app(keycloak: ComputeKeycloakSettings,
                client_secret: SecretStr,
                store: ComputeStore,
                passphrase: str) -> FastAPI:
    app = create_app(lifespan=_public_lifespan(keycloak, client_secret, store))
    app.state.private_key_passphrase = passphrase
    app.include_router(public_router)
    return app


def _internal_app(store: ComputeStore, passphrase: str) -> FastAPI:
    app = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, lifespan=_internal_lifespan(store))
    app.state.private_key_passphrase = passphrase
    report_malformed_headers(app)
    app.include_router(internal_router)
    return app


def _public_server(settings: ComputeSettings,
                   client_secret: SecretStr,
                   store: ComputeStore,
                   passphrase: str) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            _public_app(settings.keycloak, client_secret, store, passphrase),
            host=settings.host,
            port=settings.port,
            ssl_certfile=settings.cert_path,
            ssl_keyfile=settings.key_path,
        ))


def _internal_server(settings: ComputeSettings, store: ComputeStore,
                     passphrase: str) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            _internal_app(store, passphrase),
            host=settings.pulsar.host,
            port=settings.pulsar.port,
            ssl_certfile=settings.cert_path,
            ssl_keyfile=settings.key_path,
            ssl_cert_reqs=ssl.CERT_REQUIRED,
            ssl_context_factory=partial(_trust_pinned_certificate_only,
                                        settings.pulsar.client_certificate),
        ))


def _key_policy(settings: ComputeSettings) -> KeyPolicy:
    return KeyPolicy(
        key_id_prefix=settings.keys.id_prefix,
        lifetime=settings.keys.lifetime,
        minimum_remaining=settings.keys.min_remaining)


async def _keycloak_client_secret(kv: OpenBaoKv) -> SecretStr:
    try:
        return SecretStr((await keycloak_client_secret(kv)).value)
    except OpenBaoUnavailable:
        raise ComputeStartupError(
            'Unable to read the Keycloak client secret from OpenBao') from None


def _require_tls_files(settings: ComputeSettings) -> None:
    missing = [str(path) for path in (settings.cert_path, settings.key_path) if not path.is_file()]
    if missing:
        raise ComputeStartupError(f'TLS files are missing after TLS setup: {", ".join(missing)}')


def _no_tls_setup() -> None:
    pass


TlsSetup = Callable[[], object]


@asynccontextmanager
async def compute_servers(
        settings: ComputeSettings,
        passphrase: str,
        prepare_tls: TlsSetup = _no_tls_setup) -> AsyncIterator[list[uvicorn.Server]]:
    """Check OpenBao, then set up TLS and build both servers.

    OpenBao must supply the Keycloak client secret, and the passphrase must unlock the passphrase
    check record. Only then does prepare_tls run, so that mkcert does not run for a startup that
    fails. Raises ComputeStartupError for a failed check. No listener accepts requests before all
    checks succeed.
    """
    async with OpenBaoKv.connect(settings.openbao) as kv:
        client_secret = await _keycloak_client_secret(kv)
        try:
            await check_compute_passphrase(kv, passphrase)
        except PassphraseCheckFailed as error:
            raise ComputeStartupError(str(error)) from None
        prepare_tls()
        _require_tls_files(settings)
        store = ComputeStore(kv,
                             _key_policy(settings),
                             partial(generate_compute_keypair, settings.keys.comment, passphrase))
        yield [
            _public_server(settings, client_secret, store, passphrase),
            _internal_server(settings, store, passphrase)
        ]


async def serve(settings: ComputeSettings,
                passphrase: str,
                prepare_tls: TlsSetup = _no_tls_setup) -> None:
    async with compute_servers(settings, passphrase, prepare_tls) as servers:
        await serve_until_either_stops(servers)


async def serve_until_either_stops(servers: list[uvicorn.Server]) -> None:
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for server in servers:
        server.should_exit = True
    await asyncio.gather(*tasks)
