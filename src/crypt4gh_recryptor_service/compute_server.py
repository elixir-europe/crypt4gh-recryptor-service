"""Serve the public and the internal (Pulsar) compute listeners from one process."""

import asyncio
from functools import partial
import ssl
from typing import Annotated, Callable, Literal

from crypt4gh_recryptor_service.app import create_app
from crypt4gh_recryptor_service.cert import PinnedClientCertificate
from crypt4gh_recryptor_service.compute import internal_router, public_router
from crypt4gh_recryptor_service.compute_auth import keycloak_lifespan, KeycloakConfig
from crypt4gh_recryptor_service.config import ComputeSettings
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field, FilePath, model_validator, StringConstraints
import uvicorn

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


def _public_app(keycloak: KeycloakConfig, passphrase: str) -> FastAPI:
    app = create_app(lifespan=keycloak_lifespan(keycloak))
    app.state.private_key_passphrase = passphrase
    app.include_router(public_router)
    return app


def _internal_app(passphrase: str) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.private_key_passphrase = passphrase
    app.include_router(internal_router)
    return app


def _public_server(config: ComputeListenersConfig, keycloak: KeycloakConfig,
                   passphrase: str) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            _public_app(keycloak, passphrase),
            host=config.host,
            port=config.port,
            ssl_certfile=config.certfile_path,
            ssl_keyfile=config.keyfile_path,
        ))


def _internal_server(config: ComputeListenersConfig, passphrase: str) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            _internal_app(passphrase),
            host=config.pulsar_host,
            port=config.pulsar_port,
            ssl_certfile=config.certfile_path,
            ssl_keyfile=config.keyfile_path,
            ssl_cert_reqs=ssl.CERT_REQUIRED,
            ssl_context_factory=partial(_trust_pinned_certificate_only,
                                        config.pulsar_client_certificate),
        ))


def create_servers(settings: ComputeSettings, passphrase: str) -> list[uvicorn.Server]:
    """Build the public and the Pulsar servers; raises ValidationError for invalid settings."""
    config = ComputeListenersConfig.model_validate(settings)
    keycloak = KeycloakConfig.model_validate(settings)
    return [_public_server(config, keycloak, passphrase), _internal_server(config, passphrase)]


async def serve_until_either_stops(servers: list[uvicorn.Server]) -> None:
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for server in servers:
        server.should_exit = True
    await asyncio.gather(*tasks)
