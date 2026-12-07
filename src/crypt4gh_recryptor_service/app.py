from collections.abc import Sequence

from crypt4gh_recryptor_service.config import ServerMode, validate_allowed_origins, VERSION
from crypt4gh_recryptor_service.models import (InfoResponse,
                                               MALFORMED_HEADER_DETAIL,
                                               MALFORMED_HEADER_ERROR)
from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.responses import Response
from starlette.middleware.cors import CORSMiddleware
from starlette.types import Lifespan


def create_app(lifespan: Lifespan[FastAPI]) -> FastAPI:
    return FastAPI(lifespan=lifespan)


async def _request_validation_error(request: Request, exc: Exception) -> Response:
    """Give a header that is not strict base64 the same 422 body as an undecryptable one.

    No 422 body repeats the input: for a missing field, FastAPI's input is the whole request
    body, which can hold a header.
    """
    assert isinstance(exc, RequestValidationError)
    if any(error['type'] == MALFORMED_HEADER_ERROR for error in exc.errors()):
        return JSONResponse(status_code=422, content={'detail': MALFORMED_HEADER_DETAIL})
    errors = [{
        key: value for key, value in error.items() if key != 'input'
    } for error in exc.errors()]
    return JSONResponse(status_code=422, content={'detail': jsonable_encoder(errors)})


def handle_validation_errors(fastapi_app: FastAPI) -> None:
    fastapi_app.add_exception_handler(RequestValidationError, _request_validation_error)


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


async def get_private_key_passphrase(request: Request) -> str | None:
    """Request dependency: the passphrase that startup kept in the application's state.

    Asynchronous, so that FastAPI does not move this attribute read to a worker thread.
    """
    try:
        return request.app.state.private_key_passphrase
    except AttributeError:
        raise RuntimeError(
            'The application has no private key passphrase from startup. Start the service with '
            'the crypt4gh-recryptor-service command, not by serving the app directly.') from None
