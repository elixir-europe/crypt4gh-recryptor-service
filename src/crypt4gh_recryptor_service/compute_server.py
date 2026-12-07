"""Serve the public and the internal (Pulsar) compute listeners from one process."""

import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta
from functools import partial
import ssl
from typing import Annotated, AsyncIterator, Callable, Literal

from crypt4gh_recryptor_service.app import create_app
from crypt4gh_recryptor_service.cert import PinnedClientCertificate
from crypt4gh_recryptor_service.compute import (generate_compute_keypair,
                                                internal_router,
                                                public_router)
from crypt4gh_recryptor_service.compute_auth import KeycloakConfig, KeycloakIntrospector
from crypt4gh_recryptor_service.compute_store import ComputeStore, KeyPolicy
from crypt4gh_recryptor_service.config import ComputeSettings
from crypt4gh_recryptor_service.openbao import OpenBaoConfig, OpenBaoKv, OpenBaoUnavailable
from crypt4gh_recryptor_service.passphrase_check import (check_compute_passphrase,
                                                         PassphraseCheckFailed)
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field, FilePath, model_validator, StringConstraints
from pydantic_core import InitErrorDetails, PydanticCustomError, ValidationError
from starlette.types import Lifespan
import uvicorn

KEYCLOAK_SECRET_PATH = 'keycloak'
KEYCLOAK_SECRET_FIELD = 'client_secret'
_KEYCLOAK_SETTINGS = ('keycloak_introspection_url',
                      'keycloak_ca',
                      'keycloak_issuer',
                      'keycloak_audience',
                      'keycloak_client_id')

Host = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Port = Annotated[int, Field(ge=1, le=65535)]


class ComputeListenersConfig(BaseModel):
    """Validated settings for the public and the Pulsar HTTPS listeners."""
    model_config = ConfigDict(frozen=True, from_attributes=True, hide_input_in_errors=True)

    use_https: Literal[True]
    host: Host
    port: Port
    certfile_path: FilePath
    keyfile_path: FilePath
    pulsar_host: Host
    pulsar_port: Port
    pulsar_client_certificate: PinnedClientCertificate

    @model_validator(mode='after')
    def _ports_differ(self) -> 'ComputeListenersConfig':
        if self.pulsar_port == self.port:
            raise ValueError('pulsar_port must differ from port')
        return self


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


def _public_lifespan(keycloak: KeycloakConfig, store: ComputeStore) -> Lifespan[FastAPI]:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[dict]:
        async with KeycloakIntrospector.connect(keycloak) as introspector:
            yield {'keycloak_introspector': introspector, 'compute_store': store}

    return lifespan


def _internal_lifespan(store: ComputeStore) -> Lifespan[FastAPI]:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[dict]:
        yield {'compute_store': store}

    return lifespan


def _public_app(keycloak: KeycloakConfig, store: ComputeStore, passphrase: str) -> FastAPI:
    app = create_app(lifespan=_public_lifespan(keycloak, store))
    app.state.private_key_passphrase = passphrase
    app.include_router(public_router)
    return app


def _internal_app(store: ComputeStore, passphrase: str) -> FastAPI:
    app = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, lifespan=_internal_lifespan(store))
    app.state.private_key_passphrase = passphrase
    app.include_router(internal_router)
    return app


def _public_server(config: ComputeListenersConfig,
                   keycloak: KeycloakConfig,
                   store: ComputeStore,
                   passphrase: str) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            _public_app(keycloak, store, passphrase),
            host=config.host,
            port=config.port,
            ssl_certfile=config.certfile_path,
            ssl_keyfile=config.keyfile_path,
        ))


def _internal_server(config: ComputeListenersConfig, store: ComputeStore,
                     passphrase: str) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            _internal_app(store, passphrase),
            host=config.pulsar_host,
            port=config.pulsar_port,
            ssl_certfile=config.certfile_path,
            ssl_keyfile=config.keyfile_path,
            ssl_cert_reqs=ssl.CERT_REQUIRED,
            ssl_context_factory=partial(_trust_pinned_certificate_only,
                                        config.pulsar_client_certificate),
        ))


def _reject_local_client_secret(settings: ComputeSettings) -> None:
    if settings.keycloak_client_secret:
        raise ValidationError.from_exception_data(
            'ComputeSettings',
            [
                InitErrorDetails(
                    type=PydanticCustomError(
                        'secret_in_openbao',
                        'must be provisioned in OpenBao, not configured locally'),
                    loc=('keycloak_client_secret',),
                    input='')
            ])


def _key_policy(settings: ComputeSettings) -> KeyPolicy:
    return KeyPolicy(
        key_id_prefix=settings.compute_key_id_prefix,
        lifetime=timedelta(seconds=settings.compute_key_expiration_delta_secs),
        minimum_remaining=timedelta(seconds=settings.compute_key_min_expiration_delta_req))


async def _keycloak_config(settings: ComputeSettings, kv: OpenBaoKv) -> KeycloakConfig:
    try:
        client_secret = await kv.read_secret(KEYCLOAK_SECRET_PATH, KEYCLOAK_SECRET_FIELD)
    except OpenBaoUnavailable:
        raise ComputeStartupError(
            'Unable to read the Keycloak client secret from OpenBao') from None
    values = {name: getattr(settings, name) for name in _KEYCLOAK_SETTINGS}
    return KeycloakConfig.model_validate(values | {'keycloak_client_secret': client_secret})


def _no_tls_setup() -> None:
    pass


@asynccontextmanager
async def compute_servers(
        settings: ComputeSettings,
        passphrase: str,
        prepare_tls: Callable[[], None] = _no_tls_setup) -> AsyncIterator[list[uvicorn.Server]]:
    """Check OpenBao, then set up TLS and build both servers.

    OpenBao must supply the Keycloak client secret, and the passphrase must unlock the passphrase
    check record. Only then does prepare_tls run, so that mkcert does not run for a startup that
    fails. The listener settings are validated after prepare_tls, because they name its
    certificate files. Raises ValidationError for invalid settings and ComputeStartupError for a
    failed check. No listener accepts requests before all checks succeed.
    """
    openbao = OpenBaoConfig.model_validate(settings)
    _reject_local_client_secret(settings)
    async with OpenBaoKv.connect(openbao) as kv:
        keycloak = await _keycloak_config(settings, kv)
        try:
            await check_compute_passphrase(kv, passphrase)
        except PassphraseCheckFailed as error:
            raise ComputeStartupError(str(error)) from None
        prepare_tls()
        config = ComputeListenersConfig.model_validate(settings)
        store = ComputeStore(kv,
                             _key_policy(settings),
                             partial(generate_compute_keypair, settings, passphrase))
        yield [
            _public_server(config, keycloak, store, passphrase),
            _internal_server(config, store, passphrase)
        ]


async def serve(settings: ComputeSettings,
                passphrase: str,
                prepare_tls: Callable[[], None] = _no_tls_setup) -> None:
    async with compute_servers(settings, passphrase, prepare_tls) as servers:
        await serve_until_either_stops(servers)


async def serve_until_either_stops(servers: list[uvicorn.Server]) -> None:
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for server in servers:
        server.should_exit = True
    await asyncio.gather(*tasks)
