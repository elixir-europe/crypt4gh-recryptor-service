"""Exercise sign-in at user service startup over real TLS with controlled Keycloak and compute.

The Keycloak token endpoint and the compute key service are local test doubles, because the
ordinary suite must not depend on a running Keycloak or compute service. A recording browser
stands in for the user's browser: it receives the sign-in URL, and the test plays the browser's
part by asking the Keycloak double for a code and following the redirect to the callback.
TLS, PKCE and Crypt4GH operations stay real. The opt-in browser test in tests/integration covers
a real browser and a real Keycloak.
"""

import asyncio
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import functools
from hashlib import sha256
from http.client import HTTPMessage
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import time
from typing import Annotated, Callable, cast, ContextManager, Iterator, NamedTuple
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import crypt4gh.keys
from crypt4gh_recryptor_service import user_server
from crypt4gh_recryptor_service.config import ServerMode, UserSettings
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
import httpx
from nacl.public import PrivateKey
from pydantic import ValidationError
import pytest

from crypt4gh_test_data import header_for, public_key_pem, session_keys
from local_services import (bound_to_process_streams,
                            captured_output,
                            cors_preflight,
                            free_port,
                            HttpsTestServer,
                            serving_in_thread,
                            tls_client)
from service_settings import loaded_settings, write_service_state
from tls_certificates import TlsMaterial

ACCESS_TOKEN = 'synthetic-user-access-token'
REFRESH_TOKEN = 'synthetic-user-refresh-token'
CLIENT_ID = 'test-recryptor-user'
REALM_PATH = '/realms/test'
GALAXY_ORIGIN = 'https://galaxy.example.org'
OTHER_ORIGIN = 'https://not-galaxy.example.org'
COMPUTE_KEYPAIR_ID = 'cnk:synthetic'
USER_KEY_PASSPHRASE = 'non-secret-user-key-passphrase'

UserKeys = tuple[Path, Path]


class Endpoints(NamedTuple):
    keycloak_issuer: str
    compute_port: int


# For tests in which the user service must never contact Keycloak or compute.
OFFLINE_ENDPOINTS = Endpoints(f'https://keycloak.invalid{REALM_PATH}', 61358)


def _json(status: int, payload: dict[str, object]) -> tuple[int, bytes]:
    return status, json.dumps(payload).encode()


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(sha256(verifier.encode()).digest()).rstrip(b'=').decode()


class FakeKeycloak(HttpsTestServer):
    """Issues codes for sign-in URLs and exchanges them, with PKCE, at the token endpoint."""
    def __init__(self, tls: TlsMaterial, token_lifetime: int) -> None:
        super().__init__(tls)
        self.token_lifetime = token_lifetime
        self.reject_exchange = False
        self.pending_codes: dict[str, dict[str, str]] = {}
        self.issued_codes: list[str] = []
        self.verifiers: list[str] = []
        self.token_requests = 0

    @property
    def issuer(self) -> str:
        return f'{self.base_url}{REALM_PATH}'

    def authorize(self, sign_in_url: str) -> str:
        """Play the browser and Keycloak: sign in and return the redirect to the callback."""
        params = _query(sign_in_url)
        code = f'synthetic-code-{secrets.token_hex(8)}'
        self.pending_codes[code] = params
        self.issued_codes.append(code)
        return _with_query(params['redirect_uri'], code=code, state=params['state'])

    def handle_post(self, path: str, headers: HTTPMessage, body: bytes) -> tuple[int, bytes]:
        self.token_requests += 1
        form = _single_values(body.decode())
        self.verifiers.append(form.get('code_verifier', ''))
        authorization = self.pending_codes.pop(form.get('code', ''), None)
        if (path != f'{REALM_PATH}/protocol/openid-connect/token' or authorization is None or
                self.reject_exchange or form.get('grant_type') != 'authorization_code' or
                form.get('client_id') != CLIENT_ID or
                form.get('redirect_uri') != authorization['redirect_uri'] or
                _s256(form.get('code_verifier', '')) != authorization['code_challenge']):
            return _json(400, {'error': 'invalid_grant'})
        return _json(
            200,
            {
                'access_token': ACCESS_TOKEN,
                'token_type': 'Bearer',
                'expires_in': self.token_lifetime,
                'refresh_token': REFRESH_TOKEN,
                'scope': authorization['scope'],
            })


class FakeCompute(HttpsTestServer):
    """Compute key service that records each request and returns a real compute public key."""
    def __init__(self, tls: TlsMaterial) -> None:
        super().__init__(tls)
        self.private_key = PrivateKey.generate()
        self.authorizations: list[str | None] = []

    @property
    def port(self) -> int:
        return self.server_instance.server_port

    def handle_post(self, path: str, headers: HTTPMessage, body: bytes) -> tuple[int, bytes]:
        self.authorizations.append(headers.get('Authorization'))
        if path != '/get_compute_key_info':
            return _json(404, {})
        expires = datetime.now(timezone.utc) + timedelta(days=1)
        return _json(
            200,
            {
                'crypt4gh_compute_public_key': public_key_pem(self.private_key),
                'crypt4gh_compute_keypair_id': COMPUTE_KEYPAIR_ID,
                'crypt4gh_compute_keypair_expiration_date': expires.isoformat(timespec='seconds'),
            })


class RecordingBrowser:
    """Stands in for webbrowser.open; records each URL and whether the listener accepted it."""
    def __init__(self, port: int, can_open: bool) -> None:
        self.port = port
        self.can_open = can_open
        self.urls: list[str] = []
        self.listener_ready: list[bool] = []

    def __call__(self, url: str) -> bool:
        self.listener_ready.append(_accepts_connections(self.port))
        self.urls.append(url)
        return self.can_open


class UserService(NamedTuple):
    url: str
    tls: TlsMaterial
    browser: RecordingBrowser
    keycloak: FakeKeycloak
    compute: FakeCompute
    user_public_key: Path
    root: Path
    capfd: pytest.CaptureFixture[str]

    def client(self) -> httpx.Client:
        return tls_client(self.tls)

    def follow_redirect(self, callback_url: str) -> httpx.Response:
        with self.client() as client:
            return client.get(callback_url)

    def complete_sign_in(self) -> httpx.Response:
        return self.follow_redirect(self.keycloak.authorize(self.browser.urls[-1]))

    def recrypt(self,
                session_key: bytes = b'\x01' * 32,
                headers: dict[str, str] | None = None) -> httpx.Response:
        user_public = crypt4gh.keys.get_public_key(self.user_public_key)
        with self.client() as client:
            return client.post(
                f'{self.url}/recrypt_header',
                json={'crypt4gh_header': header_for(user_public, session_key)},
                headers=headers)

    def output(self) -> str:
        return captured_output(self.capfd)

    def files_containing(self, *values: str) -> list[Path]:
        return [
            path for path in self.root.rglob('*')
            if path.is_file() and any(value.encode() in path.read_bytes() for value in values)
        ]


def _accepts_connections(port: int) -> bool:
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=1):
            return True
    except OSError:
        return False


def _single_values(query: str) -> dict[str, str]:
    return {name: value for name, [value] in parse_qs(query).items()}


def _query(url: str) -> dict[str, str]:
    return _single_values(urlsplit(url).query)


def _with_query(url: str, **changes: str | None) -> str:
    """Return url with query parameters replaced; None removes a parameter."""
    parts = urlsplit(url)
    query = _single_values(parts.query) | changes
    kept = {name: value for name, value in query.items() if value is not None}
    return urlunsplit(parts._replace(query=urlencode(kept)))


def _recrypted_session_keys(response: httpx.Response, recipient: PrivateKey) -> list[bytes]:
    return session_keys(response.json()['crypt4gh_header'], recipient)


@pytest.fixture(scope='module')
def user_key_pairs(
    tmp_path_factory: Annotated[pytest.TempPathFactory,
                                pytest.fixture]) -> Callable[[str], UserKeys]:
    """User key pairs, generated once per passphrase through the real Crypt4GH runner."""
    @functools.cache
    def generate(passphrase: str) -> UserKeys:
        directory = tmp_path_factory.mktemp('user-keys')
        keys = directory / 'user_key.priv', directory / 'user_key.pub'
        asyncio.run(crypt4gh_generate_keypair(*keys, passphrase, 'test'))
        return keys

    return generate


@pytest.fixture
def user_key_passphrase() -> str:
    """Parametrize to give the user key the configured passphrase, as main.py does."""
    return ''


@pytest.fixture
def token_lifetime() -> int:
    """Parametrize to change the access-token lifetime, in seconds, that Keycloak grants."""
    return 300


@pytest.fixture
def allowed_origins() -> list[str]:
    """Parametrize to configure the browser origins allowed to call the user service."""
    return []


@pytest.fixture
def settings_overrides() -> dict[str, str]:
    """Parametrize to change individual user settings."""
    return {}


@pytest.fixture
def browser_can_open() -> bool:
    """Parametrize to simulate a machine on which no browser can be opened."""
    return True


@pytest.fixture
def fake_keycloak(tls: Annotated[TlsMaterial, pytest.fixture],
                  token_lifetime: Annotated[int, pytest.fixture]) -> Iterator[FakeKeycloak]:
    keycloak = FakeKeycloak(tls, token_lifetime)
    keycloak.start()
    yield keycloak
    keycloak.close()


@pytest.fixture
def fake_compute(tls: Annotated[TlsMaterial, pytest.fixture]) -> Iterator[FakeCompute]:
    compute = FakeCompute(tls)
    compute.start()
    yield compute
    compute.close()


@pytest.fixture
def endpoints(fake_keycloak: Annotated[FakeKeycloak, pytest.fixture],
              fake_compute: Annotated[FakeCompute, pytest.fixture]) -> Endpoints:
    """Where the user service finds Keycloak and compute.

    Parametrize with OFFLINE_ENDPOINTS so that the HTTPS doubles do not start.
    """
    return Endpoints(fake_keycloak.issuer, fake_compute.port)


@pytest.fixture
def port() -> int:
    return free_port()


@pytest.fixture
def user_settings(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        port: Annotated[int, pytest.fixture],
        endpoints: Annotated[Endpoints, pytest.fixture],
        user_key_pairs: Annotated[Callable[[str], UserKeys], pytest.fixture],
        user_key_passphrase: Annotated[str, pytest.fixture],
        allowed_origins: Annotated[list[str], pytest.fixture],
        settings_overrides: Annotated[dict[str, str], pytest.fixture]) -> Iterator[UserSettings]:
    write_service_state(
        tmp_path,
        ServerMode.USER,
        tls,
        {
            'port': port,
            'compute_host': '127.0.0.1',
            'compute_port': endpoints.compute_port,
            'allowed_origins': allowed_origins,
        })
    settings = {
        'dev_mode': 'false',
        'private_key_passphrase': user_key_passphrase,
        'keycloak_issuer': endpoints.keycloak_issuer,
        'keycloak_client_id': CLIENT_ID,
        'keycloak_callback_url': f'https://127.0.0.1:{port}/auth/callback',
        'keycloak_ca': str(tls.ca),
        'compute_ca': str(tls.ca),
    } | settings_overrides
    with loaded_settings(tmp_path, ServerMode.USER, monkeypatch, settings) as loaded:
        user = cast(UserSettings, loaded)
        private_key, public_key = user_key_pairs(user_key_passphrase)
        shutil.copy(private_key, user.user_private_key_path)
        shutil.copy(public_key, user.user_public_key_path)
        yield user


@pytest.fixture
def start_user_service(
    tmp_path: Annotated[Path, pytest.fixture],
    monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
    capfd: Annotated[pytest.CaptureFixture[str], pytest.fixture],
    tls: Annotated[TlsMaterial, pytest.fixture],
    port: Annotated[int, pytest.fixture],
    fake_keycloak: Annotated[FakeKeycloak, pytest.fixture],
    fake_compute: Annotated[FakeCompute, pytest.fixture],
    browser_can_open: Annotated[bool, pytest.fixture],
    user_settings: Annotated[UserSettings, pytest.fixture]
) -> Callable[[], ContextManager[UserService]]:
    """Start the user service; each start is a fresh process-equivalent with its own browser."""
    @contextmanager
    def start() -> Iterator[UserService]:
        browser = RecordingBrowser(port, browser_can_open)
        with bound_to_process_streams(monkeypatch):
            service = user_server.create_service(user_settings)
        with serving_in_thread(
                user_server.serve(service, browser), [service.server],
                ready=lambda: bool(browser.urls),
                description='user service sign-in'):
            yield UserService(f'https://127.0.0.1:{port}',
                              tls,
                              browser,
                              fake_keycloak,
                              fake_compute,
                              user_settings.user_public_key_path,
                              tmp_path,
                              capfd)

    return start


@pytest.fixture
def user_service(
    start_user_service: Annotated[Callable[[], ContextManager[UserService]], pytest.fixture]
) -> Iterator[UserService]:
    with start_user_service() as service:
        yield service


def test_browser_opens_once_after_listener_accepts_connections(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert user_service.browser.listener_ready == [True]


def test_sign_in_url_requests_authorization_code_with_s256_pkce(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    [url] = user_service.browser.urls
    params = _query(url)

    assert url.startswith(f'{user_service.keycloak.issuer}/protocol/openid-connect/auth?')
    assert params['response_type'] == 'code'
    assert params['client_id'] == CLIENT_ID
    assert params['redirect_uri'] == f'{user_service.url}/auth/callback'
    assert 'openid' in params['scope'].split()
    assert params['code_challenge_method'] == 'S256'
    assert params['state'] and params['code_challenge']


def test_recryption_before_sign_in_is_refused_without_contacting_compute(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    response = user_service.recrypt()

    assert response.status_code == 401
    assert user_service.compute.authorizations == []


@pytest.mark.parametrize('user_key_passphrase',
                         [
                             pytest.param('', id='key-without-passphrase'),
                             pytest.param(USER_KEY_PASSPHRASE, id='key-with-configured-passphrase'),
                         ])
def test_signed_in_recryption_sends_token_only_to_compute(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert user_service.complete_sign_in().status_code == 200
    session_key = os.urandom(32)

    response = user_service.recrypt(session_key)

    assert response.status_code == 200
    assert user_service.compute.authorizations == [f'Bearer {ACCESS_TOKEN}']
    assert response.json()['crypt4gh_compute_keypair_id'] == COMPUTE_KEYPAIR_ID
    assert _recrypted_session_keys(response, user_service.compute.private_key) == [session_key]
    assert ACCESS_TOKEN not in response.text


def test_later_requests_reuse_the_sign_in(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    user_service.complete_sign_in()

    responses = [user_service.recrypt() for _ in range(2)]

    assert [response.status_code for response in responses] == [200, 200]
    assert len(user_service.browser.urls) == 1
    assert user_service.keycloak.token_requests == 1


@pytest.mark.parametrize('token_lifetime', [1])
def test_expired_sign_in_is_refused_without_contacting_compute(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    user_service.complete_sign_in()
    time.sleep(1.5)

    response = user_service.recrypt()

    assert response.status_code == 401
    assert user_service.compute.authorizations == []


def test_restart_starts_a_new_sign_in_and_forgets_the_token(
    start_user_service: Annotated[Callable[[], ContextManager[UserService]],
                                  pytest.fixture]) -> None:
    with start_user_service() as first:
        first.complete_sign_in()
        assert first.recrypt().status_code == 200
    with start_user_service() as second:
        response = second.recrypt()

    assert response.status_code == 401
    assert _query(second.browser.urls[0])['state'] != _query(first.browser.urls[0])['state']
    assert len(second.compute.authorizations) == 1


@pytest.mark.parametrize('tampering', [
    {
        'state': 'unmatched-state'
    },
    {
        'state': None
    },
    {
        'code': None
    },
])
def test_unmatched_or_incomplete_callback_is_rejected_and_sign_in_stays_pending(
        user_service: Annotated[UserService, pytest.fixture], tampering: dict[str,
                                                                              str | None]) -> None:
    callback = user_service.keycloak.authorize(user_service.browser.urls[0])

    response = user_service.follow_redirect(_with_query(callback, **tampering))

    assert response.status_code == 400
    assert user_service.recrypt().status_code == 401
    assert user_service.follow_redirect(callback).status_code == 200


def test_replayed_callback_is_rejected(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    callback = user_service.keycloak.authorize(user_service.browser.urls[0])
    assert user_service.follow_redirect(callback).status_code == 200

    assert user_service.follow_redirect(callback).status_code == 400


@pytest.mark.parametrize('failure', ['keycloak_error', 'rejected_exchange'])
def test_failed_sign_in_uses_up_the_pending_sign_in(user_service: Annotated[UserService,
                                                                            pytest.fixture],
                                                    failure: str) -> None:
    callback = user_service.keycloak.authorize(user_service.browser.urls[0])
    if failure == 'keycloak_error':
        failed_callback = _with_query(callback, code=None, error='access_denied')
    else:
        user_service.keycloak.reject_exchange = True
        failed_callback = callback

    assert user_service.follow_redirect(failed_callback).status_code == 502
    user_service.keycloak.reject_exchange = False
    assert user_service.follow_redirect(callback).status_code == 400
    assert user_service.recrypt().status_code == 401


def test_no_request_starts_a_sign_in(user_service: Annotated[UserService, pytest.fixture]) -> None:
    with user_service.client() as client:
        statuses = {
            path: client.get(f'{user_service.url}{path}').status_code
            for path in ('/auth', '/auth/login', '/auth/start', '/login', '/auth/callback/start')
        }

    assert set(statuses.values()) == {404}
    assert len(user_service.browser.urls) == 1


def test_tokens_are_not_written_to_disk(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    user_service.complete_sign_in()
    assert user_service.recrypt().status_code == 200

    assert user_service.files_containing(ACCESS_TOKEN, REFRESH_TOKEN) == []


def test_logs_and_responses_omit_sign_in_secrets(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    state = _query(user_service.browser.urls[0])['state']
    rejected = user_service.follow_redirect(
        _with_query(
            user_service.keycloak.authorize(user_service.browser.urls[0]), state='unmatched-state'))
    signed_in = user_service.complete_sign_in()
    recrypted = user_service.recrypt()

    output = rejected.text + signed_in.text + recrypted.text + user_service.output()
    sign_in_secrets = [
        ACCESS_TOKEN,
        REFRESH_TOKEN,
        state,
        *user_service.keycloak.issued_codes,
        *user_service.keycloak.verifiers
    ]
    assert all(secret not in output for secret in sign_in_secrets)


@pytest.mark.parametrize('browser_can_open', [False])
def test_without_a_browser_the_sign_in_url_is_shown_on_the_terminal_but_not_logged(
        user_service: Annotated[UserService, pytest.fixture],
        caplog: Annotated[pytest.LogCaptureFixture, pytest.fixture]) -> None:
    [url] = user_service.browser.urls

    assert url in user_service.output()
    assert _query(url)['state'] not in caplog.text
    assert user_service.complete_sign_in().status_code == 200


@pytest.mark.parametrize('allowed_origins', [[GALAXY_ORIGIN]])
def test_only_the_configured_galaxy_origin_can_use_recryption_from_a_browser(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    user_service.complete_sign_in()
    recrypt_url = f'{user_service.url}/recrypt_header'

    with user_service.client() as client:
        allowed = cors_preflight(client, recrypt_url, GALAXY_ORIGIN)
        other = cors_preflight(client, recrypt_url, OTHER_ORIGIN)
    recrypted = user_service.recrypt(headers={'Origin': GALAXY_ORIGIN})

    assert allowed.status_code == 200
    assert allowed.headers['access-control-allow-origin'] == GALAXY_ORIGIN
    assert recrypted.headers['access-control-allow-origin'] == GALAXY_ORIGIN
    assert 'access-control-allow-origin' not in other.headers


@pytest.mark.parametrize('endpoints', [pytest.param(OFFLINE_ENDPOINTS, id='offline')])
@pytest.mark.parametrize('settings_overrides',
                         [
                             {
                                 'keycloak_issuer': ''
                             },
                             {
                                 'keycloak_issuer': f'http://127.0.0.1{REALM_PATH}'
                             },
                             {
                                 'keycloak_issuer': f'https://user:password@127.0.0.1{REALM_PATH}'
                             },
                             {
                                 'keycloak_client_id': ''
                             },
                             {
                                 'keycloak_callback_url': 'http://localhost:61357/auth/callback'
                             },
                             {
                                 'keycloak_ca': 'missing-ca.pem'
                             },
                             {
                                 'compute_ca': 'missing-ca.pem'
                             },
                         ])
def test_invalid_setting_is_named_at_startup(
        user_settings: Annotated[UserSettings, pytest.fixture],
        settings_overrides: Annotated[dict[str, str], pytest.fixture]) -> None:
    [setting] = settings_overrides

    with pytest.raises(ValidationError) as error:
        user_server.create_service(user_settings)

    assert [problem['loc'] for problem in error.value.errors()] == [(setting,)]
    assert 'password' not in str(error.value)
