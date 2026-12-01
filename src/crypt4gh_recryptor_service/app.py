from contextlib import asynccontextmanager
import ssl
from typing import AsyncIterator

from crypt4gh_recryptor_service.config import Settings, VERSION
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
    app = FastAPI(lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=['*'],
        allow_credentials=True,
        allow_methods=['POST', 'GET'],
        allow_headers=['*'],
        max_age=3600,
    )
    return app


app = create_app(lifespan)


def common_info(settings: Settings) -> dict:
    return {'name': 'crypt4gh-recryptor-service', 'version': VERSION, 'mode': settings.dev_mode}
