"""Serve the public and the Pulsar compute listeners from one process."""

import asyncio
import ssl
from typing import Annotated, Literal

from crypt4gh_recryptor_service.cert import PinnedClientCertificate
from crypt4gh_recryptor_service.compute import create_internal_app, create_public_app
from crypt4gh_recryptor_service.compute_auth import KeycloakConfig
from crypt4gh_recryptor_service.config import ComputeSettings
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


def _trust_pinned_certificate_only(_config: uvicorn.Config, default_factory) -> ssl.SSLContext:
    context = default_factory()
    # Accept the pinned leaf certificate itself as trust anchor, not its issuing CA.
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


def _public_server(config: ComputeListenersConfig, keycloak: KeycloakConfig) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            create_public_app(keycloak),
            host=config.host,
            port=config.port,
            ssl_certfile=config.certfile_path,
            ssl_keyfile=config.keyfile_path,
        ))


def _pulsar_server(config: ComputeListenersConfig) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            create_internal_app(),
            host=config.pulsar_host,
            port=config.pulsar_port,
            ssl_certfile=config.certfile_path,
            ssl_keyfile=config.keyfile_path,
            ssl_cert_reqs=ssl.CERT_REQUIRED,
            ssl_ca_certs=str(config.pulsar_client_certificate),
            ssl_context_factory=_trust_pinned_certificate_only,
        ))


def create_servers(settings: ComputeSettings) -> list[uvicorn.Server]:
    """Build the public and the Pulsar servers; raises ValidationError for invalid settings."""
    config = ComputeListenersConfig.model_validate(settings)
    keycloak = KeycloakConfig.model_validate(settings)
    return [_public_server(config, keycloak), _pulsar_server(config)]


async def serve_until_either_stops(servers: list[uvicorn.Server]) -> None:
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for server in servers:
        server.should_exit = True
    await asyncio.gather(*tasks)
