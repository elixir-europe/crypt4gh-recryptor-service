from collections.abc import Sequence
from contextlib import asynccontextmanager
import ssl
from typing import AsyncIterator

from crypt4gh_recryptor_service.config import ServerMode, validate_allowed_origins, VERSION
from crypt4gh_recryptor_service.models import InfoResponse
from fastapi import FastAPI
import httpx
from starlette.middleware.cors import CORSMiddleware
from starlette.types import Lifespan
import truststore


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[dict[str, httpx.AsyncClient]]:
    # Use the truststore of the local OS
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    # Initialise the Client on startup and add it to the state
    async with httpx.AsyncClient(verify=ctx) as client:
        yield {'client': client}
        # The Client closes on shutdown


def create_app(lifespan: Lifespan[FastAPI]) -> FastAPI:
    return FastAPI(lifespan=lifespan)


app = create_app(lifespan)


def configure_user_cors(fastapi_app: FastAPI, allowed_origins: Sequence[str]) -> None:
    """Allow browser access to user mode only from explicitly configured origins."""
    origins = validate_allowed_origins(list(allowed_origins))
    if not origins:
        return

    fastapi_app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_methods=['POST', 'GET'],
        allow_headers=['Content-Type'],
        max_age=3600,
    )


def service_info(mode: ServerMode) -> InfoResponse:
    return InfoResponse(version=VERSION, mode=mode.value)
