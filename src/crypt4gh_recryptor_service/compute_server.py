"""Serve the public and the internal (Pulsar) compute listeners from one process."""

import asyncio
from contextlib import AbstractAsyncContextManager, asynccontextmanager, AsyncExitStack
from functools import partial
import ssl
from typing import Any, AsyncIterator, Callable

from crypt4gh_recryptor_service.app import create_app, handle_validation_errors
from crypt4gh_recryptor_service.compute import (COMPUTE_KEYS_STATE,
                                                ComputeKeys,
                                                internal_router,
                                                public_router)
from crypt4gh_recryptor_service.compute_auth import KeycloakIntrospector
from crypt4gh_recryptor_service.compute_store import ComputeStore, KeyPolicy
from crypt4gh_recryptor_service.config import ComputeSettings
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair_material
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


ConnectIntrospector = Callable[[], AbstractAsyncContextManager[KeycloakIntrospector]]


def _lifespan(keys: ComputeKeys,
              connect_introspector: ConnectIntrospector | None = None) -> Lifespan[FastAPI]:
    """Give the requests of a listener the compute keys and, for the public listener, a token
    introspector."""
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[dict]:
        async with AsyncExitStack() as stack:
            state: dict[str, object] = {COMPUTE_KEYS_STATE: keys}
            if connect_introspector is not None:
                state['keycloak_introspector'] = await stack.enter_async_context(
                    connect_introspector())
            yield state

    return lifespan


def public_app(keys: ComputeKeys, connect_introspector: ConnectIntrospector) -> FastAPI:
    """The public listener's app. Its token checks use the introspector."""
    app = create_app(lifespan=_lifespan(keys, connect_introspector))
    app.include_router(public_router)
    return app


def internal_app(keys: ComputeKeys) -> FastAPI:
    """The internal (Pulsar) listener's app."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=_lifespan(keys))
    handle_validation_errors(app)
    app.include_router(internal_router)
    return app


def _server(app: FastAPI, settings: ComputeSettings, host: str, port: int,
            **tls: Any) -> uvicorn.Server:
    """A listener with the service certificate. Other TLS options come as keyword arguments."""
    return uvicorn.Server(
        uvicorn.Config(
            app,
            host=host,
            port=port,
            ssl_certfile=settings.cert_path,
            ssl_keyfile=settings.key_path,
            **tls))


def _public_server(settings: ComputeSettings, client_secret: SecretStr,
                   keys: ComputeKeys) -> uvicorn.Server:
    return _server(
        public_app(keys, partial(KeycloakIntrospector.connect, settings.keycloak, client_secret)),
        settings,
        settings.host,
        settings.port)


def _internal_server(settings: ComputeSettings, keys: ComputeKeys) -> uvicorn.Server:
    """The Pulsar listener: it accepts only the pinned client certificate."""
    return _server(
        internal_app(keys),
        settings,
        settings.pulsar.host,
        settings.pulsar.port,
        ssl_cert_reqs=ssl.CERT_REQUIRED,
        ssl_context_factory=partial(_trust_pinned_certificate_only,
                                    settings.pulsar.client_certificate))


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


TlsSetup = Callable[[], object]


@asynccontextmanager
async def compute_servers(settings: ComputeSettings, passphrase: str,
                          prepare_tls: TlsSetup) -> AsyncIterator[list[uvicorn.Server]]:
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
        generate_keypair = partial(crypt4gh_generate_keypair_material,
                                   passphrase,
                                   settings.keys.comment)
        keys = ComputeKeys(ComputeStore(kv, _key_policy(settings), generate_keypair), passphrase)
        yield [_public_server(settings, client_secret, keys), _internal_server(settings, keys)]


async def serve(settings: ComputeSettings, passphrase: str, prepare_tls: TlsSetup) -> None:
    async with compute_servers(settings, passphrase, prepare_tls) as servers:
        await serve_until_either_stops(servers)


async def serve_until_either_stops(servers: list[uvicorn.Server]) -> None:
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for server in servers:
        server.should_exit = True
    await asyncio.gather(*tasks)
