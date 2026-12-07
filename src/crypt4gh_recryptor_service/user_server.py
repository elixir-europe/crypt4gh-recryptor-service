"""One-worker HTTPS service and its startup sign-in."""

import asyncio
import base64
from contextlib import asynccontextmanager
from hashlib import sha256
import math
import secrets
import time
from typing import Callable
from urllib.parse import urlencode, urlsplit
import webbrowser

from crypt4gh_recryptor_service.app import configure_user_cors
from crypt4gh_recryptor_service.config import UserKeycloakSettings, UserSettings
from crypt4gh_recryptor_service.user import router
from fastapi import FastAPI, HTTPException, Request
import httpx
import uvicorn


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

    async def callback(self, request: Request, client: httpx.AsyncClient) -> None:
        state = request.query_params.get('state')
        code = request.query_params.get('code')
        error = request.query_params.get('error')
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
            payload = response.json()
            token, lifetime = payload['access_token'], payload['expires_in']
            if (not isinstance(token, str) or not token or isinstance(lifetime, bool) or
                    not isinstance(lifetime, (int, float)) or not math.isfinite(lifetime) or
                    lifetime <= 0 or payload.get('token_type', '').lower() != 'bearer'):
                raise ValueError('Invalid token response')
        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
            raise HTTPException(502, 'Sign-in failed') from None
        self.token = token
        self.expires_at = exchange_started + lifetime


class UserService:
    def __init__(self, app: FastAPI, server: uvicorn.Server, sign_in: SignIn) -> None:
        self.app = app
        self.server = server
        self.sign_in = sign_in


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
    app.include_router(router)

    @app.get(urlsplit(settings.keycloak.callback_url).path)
    async def callback(request: Request) -> dict[str, str]:
        await sign_in.callback(request, request.app.state.keycloak_client)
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
