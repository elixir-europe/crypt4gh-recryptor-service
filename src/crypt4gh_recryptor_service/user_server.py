"""One-worker HTTPS service and its startup sign-in."""

import asyncio
import base64
from contextlib import asynccontextmanager
from dataclasses import dataclass
from hashlib import sha256
import secrets
import time
from typing import Annotated, Callable
from urllib.parse import urlencode, urlsplit
import webbrowser

from crypt4gh_recryptor_service.app import configure_user_cors, report_malformed_headers
from crypt4gh_recryptor_service.config import UserKeycloakSettings, UserSettings
from crypt4gh_recryptor_service.user import router
from fastapi import FastAPI, HTTPException, Query, Request
import httpx
from pydantic import AfterValidator, BaseModel, Field, StrictFloat, StrictStr, ValidationError
import uvicorn


class CallbackQuery(BaseModel):
    """The query of the sign-in redirect. Other parameters, such as the issuer, are ignored."""
    state: str | None = None
    code: str | None = None
    error: str | None = None


def _bearer(token_type: str) -> str:
    if token_type.lower() != 'bearer':
        raise ValueError('Not a bearer token')
    return token_type


class TokenResponse(BaseModel):
    """The token endpoint response fields that the service uses."""
    access_token: StrictStr = Field(min_length=1)
    expires_in: StrictFloat = Field(gt=0, allow_inf_nan=False)
    token_type: Annotated[StrictStr, AfterValidator(_bearer)]


class SignIn:
    def __init__(self, config: UserKeycloakSettings) -> None:
        self.config = config
        self.state = secrets.token_urlsafe(32)
        self.verifier = secrets.token_urlsafe(64)
        self.token: str | None = None
        self.expires_at = 0.0

    def authorization_url(self) -> str:
        digest = sha256(self.verifier.encode()).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b'=').decode()
        return self.config.issuer + '/protocol/openid-connect/auth?' + urlencode({
            'response_type': 'code',
            'client_id': self.config.client_id,
            'redirect_uri': self.config.callback_url,
            'scope': 'openid',
            'state': self.state,
            'code_challenge': challenge,
            'code_challenge_method': 'S256',
        })

    def valid_token(self) -> str | None:
        if time.monotonic() >= self.expires_at:
            self.token = None
        return self.token

    async def callback(self, query: CallbackQuery, client: httpx.AsyncClient) -> None:
        state, code, error = query.state, query.code, query.error
        if (not self.state or not state or not state.isascii() or
                not secrets.compare_digest(state, self.state)):
            raise HTTPException(400, 'Invalid sign-in response')
        if not code and not error:
            raise HTTPException(400, 'Invalid sign-in response')
        verifier = self.verifier
        self.state = self.verifier = ''
        if error:
            raise HTTPException(502, 'Sign-in failed')
        exchange_started = time.monotonic()
        try:
            token_url = self.config.issuer + '/protocol/openid-connect/token'
            response = await client.post(
                token_url,
                data={
                    'grant_type': 'authorization_code',
                    'code': code,
                    'client_id': self.config.client_id,
                    'redirect_uri': self.config.callback_url,
                    'code_verifier': verifier
                })
            response.raise_for_status()
            token = TokenResponse.model_validate_json(response.content)
        except (httpx.HTTPError, ValidationError):
            raise HTTPException(502, 'Sign-in failed') from None
        self.token = token.access_token
        self.expires_at = exchange_started + token.expires_in


@dataclass(frozen=True)
class UserService:
    app: FastAPI
    server: uvicorn.Server
    sign_in: SignIn


def create_service(settings: UserSettings, passphrase: str | None) -> UserService:
    sign_in = SignIn(settings.keycloak)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        keycloak_client = httpx.AsyncClient(verify=settings.keycloak.tls_context(), trust_env=False)
        compute_client = httpx.AsyncClient(verify=settings.compute.tls_context(), trust_env=False)
        async with keycloak_client as keycloak, compute_client as compute:
            app.state.keycloak_client = keycloak
            app.state.compute_client = compute
            yield

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.sign_in = sign_in
    app.state.private_key_passphrase = passphrase
    app.state.settings = settings
    configure_user_cors(app, settings.allowed_origins)
    report_malformed_headers(app)
    app.include_router(router)

    @app.get(urlsplit(settings.keycloak.callback_url).path)
    async def callback(request: Request, query: Annotated[CallbackQuery,
                                                          Query()]) -> dict[str, str]:
        await sign_in.callback(query, request.app.state.keycloak_client)
        return {'detail': 'Sign-in complete'}

    server_config = uvicorn.Config(
        app,
        host=settings.host,
        port=settings.port,
        ssl_certfile=str(settings.cert_path),
        ssl_keyfile=str(settings.key_path),
        access_log=False)
    server = uvicorn.Server(server_config)
    return UserService(app, server, sign_in)


async def serve(service: UserService, browser: Callable[[str], bool] = webbrowser.open) -> None:
    task = asyncio.create_task(service.server.serve())
    try:
        while not service.server.started:
            if task.done():
                await task
                return
            await asyncio.sleep(0.01)
        url = service.sign_in.authorization_url()
        try:
            opened = await asyncio.to_thread(browser, url)
        except Exception:
            opened = False
        if not opened:
            print(url, flush=True)
        await task
    finally:
        service.server.should_exit = True
        if not task.done():
            await task
