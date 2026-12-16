"""Exercise sign-in at user service startup over real TLS with controlled Keycloak and compute.

The Keycloak token endpoint and the compute key service are local test doubles, because the
ordinary suite must not depend on a running Keycloak or compute service. A recording browser
stands in for the user's browser: it receives the sign-in URL, and the test plays the browser's
part by asking the Keycloak double for a code and following the redirect to the callback.
One test starts the real `user` command, with a recording BROWSER command in place of the
browser. TLS, PKCE and Crypt4GH operations stay real. The opt-in browser test in
tests/integration covers a real browser and a real Keycloak.
"""

import asyncio
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from email.message import Message
import functools
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import threading
import time
from typing import Annotated, Callable, cast, ContextManager, Iterator, NamedTuple
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import crypt4gh.keys
from crypt4gh_recryptor_service import user_server
from crypt4gh_recryptor_service.config import (environment_name,
                                               ServerMode,
                                               SettingsError,
                                               UserSettings,
                                               VERSION)
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
from crypt4gh_recryptor_service.secret_sources import passphrase_variable
from crypt4gh_recryptor_service.user_keys import CONSENT_PROMPT
from cryptography.hazmat.primitives import serialization
import httpx
from nacl.public import PrivateKey
import pytest
import yaml

from crypt4gh_test_data import header_for, public_key_pem, session_keys
from fenced_service import TerminalSession
from local_services import (bound_to_process_streams,
                            captured_streams,
                            cors_preflight,
                            free_port,
                            HttpsTestServer,
                            RecordedLogs,
                            recording_logs,
                            serving_in_thread,
                            start_service_command,
                            stop_process_group,
                            tls_client,
                            without_pytest_capture_handlers)
from service_settings import (as_environment,
                              as_yaml_mapping,
                              environment_without_settings,
                              loaded_settings,
                              make_key_directories,
                              PLACEHOLDER_KEYCLOAK,
                              write_service_state)
from tls_certificates import CertificateAuthority, TlsMaterial, write_identity

ACCESS_TOKEN = 'synthetic-user-access-token'
REFRESH_TOKEN = 'synthetic-user-refresh-token'
CLIENT_ID = 'test-recryptor-user'
REALM_PATH = '/realms/test'
GALAXY_ORIGIN = 'https://galaxy.example.org'
OTHER_ORIGIN = 'https://not-galaxy.example.org'
COMPUTE_KEYPAIR_ID = 'cnk:synthetic'
COMPUTE_MIN_REMAINING_SECS = 86400
COMPUTE_ERROR_MARKER = 'synthetic-compute-error-detail'
USER_KEY_PASSPHRASE = 'non-secret-user-key-passphrase'
PASSPHRASE_VARIABLE = passphrase_variable(ServerMode.USER)
TOKEN_LIFETIME_FOR_EXPIRY = 3

UserKeys = tuple[Path, Path]
Identity = tuple[Path, Path]


class Endpoints(NamedTuple):
    keycloak_issuer: str
    compute_port: int


# For tests in which the user service must never contact Keycloak or compute.
OFFLINE_ENDPOINTS = Endpoints(f'https://keycloak.invalid{REALM_PATH}', 61358)


def _json(status: int, payload: dict[str, object]) -> tuple[int, bytes]:
    return status, json.dumps(payload).encode()


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(sha256(verifier.encode()).digest()).rstrip(b'=').decode()


class MockKeycloakAuthorizationCodeFlow(HttpsTestServer):
    """Issues codes for sign-in URLs and exchanges them, with PKCE, at the token endpoint."""
    def __init__(self, tls: TlsMaterial, token_lifetime: int, identity: Identity | None) -> None:
        super().__init__(tls, identity)
        self.token_lifetime = token_lifetime
        self.exchange_delay = 0.0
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

    def handle_post(self, path: str, headers: Message, body: bytes) -> tuple[int, bytes]:
        self.token_requests += 1
        time.sleep(self.exchange_delay)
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


class MockComputeKeyInfoEndpoint(HttpsTestServer):
    """Compute key service that records each request and returns a real compute public key."""
    def __init__(self, tls: TlsMaterial, identity: Identity | None) -> None:
        super().__init__(tls, identity)
        self.private_key = PrivateKey.generate()
        self.authorizations: list[str | None] = []
        self.requests: list[object] = []
        self.error_status: int | None = None
        self.error_payload: dict[str, object] = {'detail': COMPUTE_ERROR_MARKER}
        self.min_remaining_secs: int | None = COMPUTE_MIN_REMAINING_SECS

    @property
    def port(self) -> int:
        return self.server_instance.server_port

    def handle_post(self, path: str, headers: Message, body: bytes) -> tuple[int, bytes]:
        self.authorizations.append(headers.get('Authorization'))
        self.requests.append(json.loads(body) if body else None)
        if path != '/get_compute_key_info':
            return _json(404, {})
        if self.error_status is not None:
            return _json(self.error_status, self.error_payload)
        expires = datetime.now(timezone.utc) + timedelta(days=1)
        key_info: dict[str, object] = {
            'crypt4gh_compute_public_key': public_key_pem(self.private_key),
            'crypt4gh_compute_keypair_id': COMPUTE_KEYPAIR_ID,
            'crypt4gh_compute_keypair_expiration_date': expires.isoformat(timespec='seconds'),
        }
        if self.min_remaining_secs is not None:
            key_info['crypt4gh_compute_keypair_min_remaining_secs'] = self.min_remaining_secs
        return _json(200, key_info)


class RecordingBrowser:
    """Stands in for webbrowser.open; records each URL and whether the service answered HTTPS.

    The check runs inside the call, as a browser would connect while it opens. A service that
    blocks its event loop while it opens the browser cannot answer, and the check fails.
    """
    def __init__(self, service_url: str, tls: TlsMaterial, can_open: bool) -> None:
        self.service_url = service_url
        self.tls = tls
        self.can_open = can_open
        self.urls: list[str] = []
        self.service_answered: list[bool] = []

    def __call__(self, url: str) -> bool:
        self.service_answered.append(self._service_answers_https())
        self.urls.append(url)
        return self.can_open

    def _service_answers_https(self) -> bool:
        try:
            with tls_client(self.tls, timeout=2) as client:
                return client.get(f'{self.service_url}/info').status_code == 200
        except httpx.HTTPError:
            return False


class CommandBrowser:
    """A BROWSER command for a service run as a real command; it records each URL in a file."""
    def __init__(self, directory: Path) -> None:
        self.urls_file = directory / 'browser-urls.txt'
        self.command = directory / 'record-browser'
        self.command.write_text(f'#!{sys.executable}\nimport sys\n'
                                f'with open({str(self.urls_file)!r}, "a") as urls:\n'
                                '    urls.write(sys.argv[1] + "\\n")\n')
        self.command.chmod(0o755)

    @property
    def urls(self) -> list[str]:
        return self.urls_file.read_text().splitlines() if self.urls_file.exists() else []


class UserService(NamedTuple):
    url: str
    tls: TlsMaterial
    browser: RecordingBrowser
    keycloak: MockKeycloakAuthorizationCodeFlow
    compute: MockComputeKeyInfoEndpoint
    user_public_key: Path
    root: Path
    capfd: pytest.CaptureFixture[str]
    logs: RecordedLogs

    def client(self) -> httpx.Client:
        return tls_client(self.tls)

    def follow_redirect(self, callback_url: str) -> httpx.Response:
        return _follow_redirect(self.tls, callback_url)

    def complete_sign_in(self) -> httpx.Response:
        return self.follow_redirect(self.keycloak.authorize(self.browser.urls[-1]))

    def recrypt(self,
                session_key: bytes = b'\x01' * 32,
                headers: dict[str, str] | None = None) -> httpx.Response:
        return _recrypt(self.tls, self.url, self.user_public_key, session_key, headers)

    def streams(self) -> tuple[str, str]:
        """Standard output and standard error of the service since the last read."""
        return captured_streams(self.capfd)

    def streams_until(self,
                      condition: Callable[[str, str], bool],
                      timeout: float = 5) -> tuple[str, str]:
        """Read standard output and standard error until condition holds or timeout passes."""
        output = errors = ''
        deadline = time.monotonic() + timeout
        while True:
            new_output, new_errors = self.streams()
            output, errors = output + new_output, errors + new_errors
            if condition(output, errors) or time.monotonic() > deadline:
                return output, errors
            time.sleep(0.05)

    def service_logs(self) -> str:
        """Log records from the service's threads, without the test's own HTTP client logs."""
        return self.logs.text_outside(threading.current_thread())

    def files_containing(self, *values: str) -> list[Path]:
        return [
            path for path in self.root.rglob('*')
            if path.is_file() and any(value.encode() in path.read_bytes() for value in values)
        ]


def _follow_redirect(tls: TlsMaterial, callback_url: str) -> httpx.Response:
    with tls_client(tls) as client:
        return client.get(callback_url)


def _recrypt(tls: TlsMaterial,
             service_url: str,
             user_public_key: Path,
             session_key: bytes,
             headers: dict[str, str] | None = None) -> httpx.Response:
    user_public = crypt4gh.keys.get_public_key(user_public_key)
    with tls_client(tls) as client:
        return client.post(
            f'{service_url}/recrypt_header',
            json={'crypt4gh_header': header_for(user_public, session_key)},
            headers=headers)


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


def _wrong_host_identity(tls: TlsMaterial, service: str) -> Identity:
    """A certificate from the trusted test CA, but for a host name the service is not at."""
    return write_identity(tls.directory,
                          f'{service}-wrong-host',
                          *tls.authority.issue_server(['wrong-host.test']))


def _untrusted_ca(tls: TlsMaterial) -> Path:
    path = tls.directory / 'untrusted-ca.pem'
    path.write_bytes(CertificateAuthority().certificate.public_bytes(serialization.Encoding.PEM))
    return path


@pytest.fixture(scope='module')
def user_keypairs(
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
def configured_passphrase(user_key_passphrase: Annotated[str, pytest.fixture]) -> str:
    """Parametrize to change the passphrase that startup gives the service."""
    return user_key_passphrase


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
def callback_path() -> str:
    return '/auth/callback'


@pytest.fixture
def browser_can_open() -> bool:
    """Parametrize to simulate a machine on which no browser can be opened."""
    return True


@pytest.fixture
def keycloak_tls_fault() -> str | None:
    """Parametrize with 'untrusted-ca' or 'wrong-host' to make Keycloak's certificate unusable."""
    return None


@pytest.fixture
def compute_tls_fault() -> str | None:
    """Parametrize with 'untrusted-ca' or 'wrong-host' to make compute's certificate unusable."""
    return None


@pytest.fixture
def mock_keycloak_authorization_code_flow(
    tls: Annotated[TlsMaterial, pytest.fixture],
    token_lifetime: Annotated[int, pytest.fixture],
    keycloak_tls_fault: Annotated[str | None, pytest.fixture]
) -> Iterator[MockKeycloakAuthorizationCodeFlow]:
    identity = _wrong_host_identity(tls, 'keycloak') if keycloak_tls_fault == 'wrong-host' else None
    keycloak = MockKeycloakAuthorizationCodeFlow(tls, token_lifetime, identity)
    keycloak.start()
    yield keycloak
    keycloak.close()


@pytest.fixture
def mock_compute_key_info_endpoint(
    tls: Annotated[TlsMaterial, pytest.fixture],
    compute_tls_fault: Annotated[str | None,
                                 pytest.fixture]) -> Iterator[MockComputeKeyInfoEndpoint]:
    identity = _wrong_host_identity(tls, 'compute') if compute_tls_fault == 'wrong-host' else None
    compute = MockComputeKeyInfoEndpoint(tls, identity)
    compute.start()
    yield compute
    compute.close()


@pytest.fixture
def endpoints(
    mock_keycloak_authorization_code_flow: Annotated[MockKeycloakAuthorizationCodeFlow,
                                                     pytest.fixture],
    mock_compute_key_info_endpoint: Annotated[MockComputeKeyInfoEndpoint,
                                              pytest.fixture]) -> Endpoints:
    """Where the user service finds Keycloak and compute.

    Parametrize with OFFLINE_ENDPOINTS so that the HTTPS doubles do not start.
    """
    return Endpoints(mock_keycloak_authorization_code_flow.issuer,
                     mock_compute_key_info_endpoint.port)


@pytest.fixture
def port() -> int:
    return free_port()


@pytest.fixture
def user_settings_values(
        tls: Annotated[TlsMaterial, pytest.fixture],
        port: Annotated[int, pytest.fixture],
        endpoints: Annotated[Endpoints, pytest.fixture],
        keycloak_tls_fault: Annotated[str | None, pytest.fixture],
        compute_tls_fault: Annotated[str | None, pytest.fixture],
        callback_path: Annotated[str, pytest.fixture],
        settings_overrides: Annotated[dict[str, str], pytest.fixture]) -> dict[str, str]:
    """The user settings an operator would set as C4GH_RECRYPTOR_ variables."""
    return {
        'keycloak.issuer':
            endpoints.keycloak_issuer,
        'keycloak.client_id':
            CLIENT_ID,
        'keycloak.callback_url':
            f'https://127.0.0.1:{port}{callback_path}',
        'keycloak.ca_path':
            str(_untrusted_ca(tls) if keycloak_tls_fault == 'untrusted-ca' else tls.ca),
        'compute.ca_path':
            str(_untrusted_ca(tls) if compute_tls_fault == 'untrusted-ca' else tls.ca),
    } | settings_overrides


@pytest.fixture
def user_state(tmp_path: Annotated[Path, pytest.fixture],
               tls: Annotated[TlsMaterial, pytest.fixture],
               port: Annotated[int, pytest.fixture],
               endpoints: Annotated[Endpoints, pytest.fixture],
               allowed_origins: Annotated[list[str], pytest.fixture]) -> Path:
    """The working directory with the YAML settings and the test server certificate."""
    return write_service_state(
        tmp_path,
        ServerMode.USER,
        tls,
        {
            'port': port,
            'compute.host': '127.0.0.1',
            'compute.port': endpoints.compute_port,
            'allowed_origins': allowed_origins,
        })


@pytest.fixture
def user_settings(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        user_state: Annotated[Path, pytest.fixture],
        user_keypairs: Annotated[Callable[[str], UserKeys], pytest.fixture],
        user_key_passphrase: Annotated[str, pytest.fixture],
        user_settings_values: Annotated[dict[str, str], pytest.fixture]) -> Iterator[UserSettings]:
    with loaded_settings(tmp_path, ServerMode.USER, monkeypatch, user_settings_values) as loaded:
        user = cast(UserSettings, loaded)
        private_key, public_key = user_keypairs(user_key_passphrase)
        make_key_directories(user)
        shutil.copy(private_key, user.keys.private_key_path)
        shutil.copy(public_key, user.keys.public_key_path)
        yield user


@pytest.fixture
def start_user_service(
    tmp_path: Annotated[Path, pytest.fixture],
    monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
    capfd: Annotated[pytest.CaptureFixture[str], pytest.fixture],
    tls: Annotated[TlsMaterial, pytest.fixture],
    port: Annotated[int, pytest.fixture],
    mock_keycloak_authorization_code_flow: Annotated[MockKeycloakAuthorizationCodeFlow,
                                                     pytest.fixture],
    mock_compute_key_info_endpoint: Annotated[MockComputeKeyInfoEndpoint, pytest.fixture],
    browser_can_open: Annotated[bool, pytest.fixture],
    user_settings: Annotated[UserSettings, pytest.fixture],
    configured_passphrase: Annotated[str, pytest.fixture],
) -> Callable[[], ContextManager[UserService]]:
    """Start the user service; each start is a fresh process-equivalent with its own browser."""
    @contextmanager
    def start() -> Iterator[UserService]:
        url = f'https://127.0.0.1:{port}'
        browser = RecordingBrowser(url, tls, browser_can_open)
        with recording_logs(monkeypatch) as logs, without_pytest_capture_handlers(monkeypatch):
            with bound_to_process_streams(monkeypatch):
                service = user_server.create_service(user_settings, configured_passphrase)
            with serving_in_thread(
                    user_server.serve(service, browser), [service.server],
                    ready=lambda: bool(browser.urls),
                    description='user service sign-in'):
                yield UserService(url,
                                  tls,
                                  browser,
                                  mock_keycloak_authorization_code_flow,
                                  mock_compute_key_info_endpoint,
                                  user_settings.keys.public_key_path,
                                  tmp_path,
                                  capfd,
                                  logs)

    return start


@pytest.fixture
def user_service(
    start_user_service: Annotated[Callable[[], ContextManager[UserService]], pytest.fixture]
) -> Iterator[UserService]:
    with start_user_service() as service:
        yield service


DEFAULT_CALLBACK_URL = 'https://localhost:61357/auth/callback'
EXPLICIT_CALLBACK_URL = 'https://example.test:1234/auth/callback'
OTHER_CALLBACK_URL = 'https://other.test:4321/auth/callback'
YAML_CALLBACK = {'keycloak.callback_url': EXPLICIT_CALLBACK_URL}
OTHER_YAML_CALLBACK = {'keycloak.callback_url': OTHER_CALLBACK_URL}
CALLBACK_URL_CASES = [
    ({}, {}, DEFAULT_CALLBACK_URL),
    (YAML_CALLBACK, {}, EXPLICIT_CALLBACK_URL),
    (OTHER_YAML_CALLBACK, YAML_CALLBACK, EXPLICIT_CALLBACK_URL),
]


@pytest.mark.parametrize(('configured', 'override', 'expected'),
                         CALLBACK_URL_CASES,
                         ids=['omitted', 'yaml', 'environment-override'])
def test_callback_url_configuration(tmp_path: Path,
                                    monkeypatch: pytest.MonkeyPatch,
                                    configured: dict[str, str],
                                    override: dict[str, str],
                                    expected: str) -> None:
    state = tmp_path / ServerMode.USER.default_working_dir
    state.mkdir()
    (state / 'c4gh_config.yml').write_text(yaml.safe_dump(as_yaml_mapping(configured)))

    with loaded_settings(tmp_path, ServerMode.USER, monkeypatch,
                         PLACEHOLDER_KEYCLOAK | override) as settings:
        assert cast(UserSettings, settings).keycloak.callback_url == expected


def _settings_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settings: dict[str,
                                                                                    str]) -> str:
    with pytest.raises(SettingsError) as error:
        with loaded_settings(tmp_path, ServerMode.USER, monkeypatch, settings):
            pass
    return str(error.value)


def test_browser_opens_once_after_the_service_answers_https(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert user_service.browser.service_answered == [True]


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


@pytest.mark.parametrize('callback_path', ['/auth/callback/'])
def test_callback_with_trailing_slash_is_preserved_and_served(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert _query(
        user_service.browser.urls[0])['redirect_uri'] == (f'{user_service.url}/auth/callback/')
    assert user_service.complete_sign_in().status_code == 200
    assert user_service.recrypt().status_code == 200


@pytest.mark.usefixtures('user_state')
@pytest.mark.parametrize('callback_path', ['/custom/callback'])
def test_unsupported_callback_path_is_rejected_at_startup(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        user_settings_values: Annotated[dict[str, str], pytest.fixture]) -> None:
    message = _settings_error(tmp_path, monkeypatch, user_settings_values)

    assert 'keycloak.callback_url' in message and 'Unsupported callback path' in message


def test_user_command_opens_one_sign_in_and_serves_recryption_after_it(
        tmp_path: Annotated[Path, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        port: Annotated[int, pytest.fixture],
        mock_keycloak_authorization_code_flow: Annotated[MockKeycloakAuthorizationCodeFlow,
                                                         pytest.fixture],
        mock_compute_key_info_endpoint: Annotated[MockComputeKeyInfoEndpoint, pytest.fixture],
        user_settings: Annotated[UserSettings, pytest.fixture],
        user_settings_values: Annotated[dict[str, str], pytest.fixture],
        configured_passphrase: Annotated[str, pytest.fixture]) -> None:
    browser = CommandBrowser(tmp_path)
    environment = (
        environment_without_settings() | as_environment(ServerMode.USER, user_settings_values) | {
            PASSPHRASE_VARIABLE: configured_passphrase, 'BROWSER': str(browser.command)
        })
    output_path = tmp_path / 'user-command.log'
    with open(output_path, 'wb') as output:
        process = start_service_command(tmp_path, 'user', environment, output.fileno())
    try:
        deadline = time.monotonic() + 20
        while not browser.urls and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        assert browser.urls, f'no sign-in was opened:\n{output_path.read_text()[-3000:]}'
        session_key = os.urandom(32)

        signed_in = _follow_redirect(
            tls, mock_keycloak_authorization_code_flow.authorize(browser.urls[0]))
        response = _recrypt(tls,
                            f'https://127.0.0.1:{port}',
                            user_settings.keys.public_key_path,
                            session_key)

        assert signed_in.status_code == 200
        assert response.status_code == 200
        assert _recrypted_session_keys(response,
                                       mock_compute_key_info_endpoint.private_key) == [session_key]
        assert len(browser.urls) == 1, 'every worker would open its own sign-in'
    finally:
        stop_process_group(process)


@pytest.mark.parametrize('configured_passphrase', [USER_KEY_PASSPHRASE])
def test_user_command_generates_the_user_keypair_after_consent(
        tmp_path: Annotated[Path, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        port: Annotated[int, pytest.fixture],
        mock_keycloak_authorization_code_flow: Annotated[MockKeycloakAuthorizationCodeFlow,
                                                         pytest.fixture],
        mock_compute_key_info_endpoint: Annotated[MockComputeKeyInfoEndpoint, pytest.fixture],
        user_settings: Annotated[UserSettings, pytest.fixture],
        user_settings_values: Annotated[dict[str, str], pytest.fixture],
        configured_passphrase: Annotated[str, pytest.fixture]) -> None:
    # The user_settings fixture has already copied a key pair into the working directory; remove
    # it so the command must generate one itself, as it would on first start.
    private_key = user_settings.keys.private_key_path
    public_key = user_settings.keys.public_key_path
    private_key.unlink(missing_ok=True)
    public_key.unlink(missing_ok=True)
    assert not private_key.exists() and not public_key.exists()

    browser = CommandBrowser(tmp_path)
    environment = (
        environment_without_settings() | as_environment(ServerMode.USER, user_settings_values) | {
            PASSPHRASE_VARIABLE: configured_passphrase, 'BROWSER': str(browser.command)
        })
    # Generation needs consent at the controlling terminal.
    session = TerminalSession('user', tmp_path, environment)
    process = session.process
    try:
        session.expect(CONSENT_PROMPT)
        session.send('yes')
        deadline = time.monotonic() + 20
        while not browser.urls and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        assert browser.urls, session.output
        assert private_key.is_file() and public_key.is_file()
        crypt4gh.keys.get_private_key(private_key, lambda: configured_passphrase)
        session_key = os.urandom(32)

        signed_in = _follow_redirect(
            tls, mock_keycloak_authorization_code_flow.authorize(browser.urls[0]))
        response = _recrypt(tls, f'https://127.0.0.1:{port}', public_key, session_key)

        assert signed_in.status_code == 200
        assert response.status_code == 200
        assert _recrypted_session_keys(response,
                                       mock_compute_key_info_endpoint.private_key) == [session_key]
    finally:
        session.stop()
        session.close()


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
    assert user_service.compute.requests == [{
        'crypt4gh_user_public_key': user_service.user_public_key.read_text()
    }]
    assert response.json()['crypt4gh_compute_keypair_id'] == COMPUTE_KEYPAIR_ID
    assert _recrypted_session_keys(response, user_service.compute.private_key) == [session_key]
    assert ACCESS_TOKEN not in response.text


@pytest.mark.parametrize('compute_min_remaining_secs', [COMPUTE_MIN_REMAINING_SECS, None])
def test_recryption_passes_on_the_minimum_remaining_lifetime_that_compute_reports(
        user_service: Annotated[UserService, pytest.fixture],
        compute_min_remaining_secs: int | None) -> None:
    # None stands for a compute part released before the field existed: Galaxy then decides.
    user_service.compute.min_remaining_secs = compute_min_remaining_secs
    assert user_service.complete_sign_in().status_code == 200

    response = user_service.recrypt()

    assert response.status_code == 200
    assert response.json()['crypt4gh_compute_keypair_min_remaining_secs'] == (
        compute_min_remaining_secs)


@pytest.mark.parametrize('configured_passphrase', [USER_KEY_PASSPHRASE])
def test_unencrypted_user_key_works_with_configured_passphrase(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert user_service.complete_sign_in().status_code == 200
    session_key = os.urandom(32)

    response = user_service.recrypt(session_key)

    assert response.status_code == 200
    assert _recrypted_session_keys(response, user_service.compute.private_key) == [session_key]


def test_later_requests_reuse_the_sign_in(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    user_service.complete_sign_in()

    responses = [user_service.recrypt() for _ in range(2)]

    assert [response.status_code for response in responses] == [200, 200]
    assert len(user_service.browser.urls) == 1
    assert user_service.keycloak.token_requests == 1


@pytest.mark.parametrize('token_lifetime', [TOKEN_LIFETIME_FOR_EXPIRY])
def test_expired_sign_in_is_refused_without_contacting_compute_or_signing_in_again(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert user_service.complete_sign_in().status_code == 200
    signed_in_at = time.monotonic()
    assert user_service.recrypt().status_code == 200
    time.sleep(max(0.0, signed_in_at + TOKEN_LIFETIME_FOR_EXPIRY + 0.5 - time.monotonic()))

    response = user_service.recrypt()

    assert response.status_code == 401
    assert len(user_service.browser.urls) == 1
    assert user_service.keycloak.token_requests == 1
    assert len(user_service.compute.authorizations) == 1


@pytest.mark.parametrize('token_lifetime', [1])
def test_expiry_accounts_for_time_spent_exchanging_code(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    user_service.keycloak.exchange_delay = 1.2
    assert user_service.complete_sign_in().status_code == 200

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


@pytest.mark.parametrize('compute_status', [401, 503])
def test_compute_error_gives_bad_gateway_without_its_detail_and_keeps_the_sign_in(
        user_service: Annotated[UserService, pytest.fixture], compute_status: int) -> None:
    assert user_service.complete_sign_in().status_code == 200
    user_service.compute.error_status = compute_status

    failed = user_service.recrypt()
    user_service.compute.error_status = None
    recovered = user_service.recrypt()

    assert failed.status_code == 502
    assert COMPUTE_ERROR_MARKER not in failed.text
    assert 'crypt4gh_header' not in failed.text
    assert recovered.status_code == 200


def test_recognized_claim_conflict_gives_fixed_guidance_without_upstream_details(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert user_service.complete_sign_in().status_code == 200
    user_service.compute.error_status = 409
    user_service.compute.error_payload = {
        'detail': {
            'code': 'key_claim_conflict', 'message': COMPUTE_ERROR_MARKER
        }
    }
    response = user_service.recrypt()
    text = response.text.lower()
    assert response.status_code == 502
    assert 'account' in text
    assert 'earlier' in text or 'previous' in text
    assert 'exploit' in text or 'attack' in text
    assert 'may' in text or 'possible' in text or 'might' in text
    assert 'new' in text and ('keypair' in text or 'key pair' in text)
    assert 'new data' in text
    assert 'existing data' in text and ('not' in text or 'cannot' in text)
    for secret in (ACCESS_TOKEN, COMPUTE_ERROR_MARKER, COMPUTE_KEYPAIR_ID, 'crypt4gh_header'):
        assert secret not in response.text


def test_unrecognized_409_does_not_relay_upstream_detail(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert user_service.complete_sign_in().status_code == 200
    user_service.compute.error_status = 409
    response = user_service.recrypt()
    assert response.status_code == 502
    assert COMPUTE_ERROR_MARKER not in response.text
    assert 'crypt4gh_header' not in response.text


@pytest.mark.parametrize('compute_tls_fault', ['untrusted-ca', 'wrong-host'])
def test_unverified_compute_certificate_gets_no_token_and_gives_bad_gateway(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert user_service.complete_sign_in().status_code == 200

    response = user_service.recrypt()

    assert response.status_code == 502
    assert 'crypt4gh_header' not in response.text
    assert user_service.compute.authorizations == []


@pytest.mark.parametrize('keycloak_tls_fault', ['untrusted-ca', 'wrong-host'])
def test_unverified_keycloak_certificate_fails_sign_in(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    callback = user_service.keycloak.authorize(user_service.browser.urls[0])

    response = user_service.follow_redirect(callback)

    assert response.status_code == 502
    assert user_service.keycloak.token_requests == 0
    assert user_service.recrypt().status_code == 401
    assert user_service.compute.authorizations == []


@pytest.mark.parametrize('tampering',
                         [
                             {
                                 'state': 'unmatched-state'
                             },
                             {
                                 'state': 'unmatched-é'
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
    assert user_service.keycloak.token_requests == 0
    assert user_service.compute.authorizations == []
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


@pytest.mark.parametrize('token_lifetime', [10**400])
def test_excessive_token_lifetime_fails_sign_in_safely(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    callback = user_service.keycloak.authorize(user_service.browser.urls[0])

    response = user_service.follow_redirect(callback)

    assert response.status_code == 502
    assert ACCESS_TOKEN not in response.text
    assert user_service.follow_redirect(callback).status_code == 400
    assert user_service.recrypt().status_code == 401
    assert user_service.compute.authorizations == []


def test_no_request_starts_a_sign_in(user_service: Annotated[UserService, pytest.fixture]) -> None:
    with user_service.client() as client:
        statuses = {
            path: client.get(f'{user_service.url}{path}').status_code
            for path in ('/auth', '/auth/login', '/auth/start', '/login', '/auth/callback/start')
        }

    assert set(statuses.values()) == {404}
    assert len(user_service.browser.urls) == 1


def test_info_reports_service_name_version_and_mode(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    with user_service.client() as client:
        response = client.get(f'{user_service.url}/info')

    assert response.status_code == 200
    assert response.json() == {
        'name': 'crypt4gh-recryptor-service',
        'version': VERSION,
        'mode': 'user',
    }


def test_tokens_are_not_written_to_disk(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    user_service.complete_sign_in()
    assert user_service.recrypt().status_code == 200

    assert user_service.files_containing(ACCESS_TOKEN, REFRESH_TOKEN) == []


@pytest.mark.parametrize('sign_in_outcome', ['signed-in', 'rejected-exchange'])
def test_logs_and_responses_omit_sign_in_secrets(user_service: Annotated[UserService,
                                                                         pytest.fixture],
                                                 sign_in_outcome: str) -> None:
    sign_in_url = user_service.browser.urls[0]
    state = _query(sign_in_url)['state']
    unmatched = _with_query(user_service.keycloak.authorize(sign_in_url), state='unmatched-state')
    user_service.keycloak.reject_exchange = sign_in_outcome == 'rejected-exchange'

    responses = [
        user_service.follow_redirect(unmatched),
        user_service.complete_sign_in(),
        user_service.recrypt(),
    ]

    expected = [400, 200, 200] if sign_in_outcome == 'signed-in' else [400, 502, 401]
    assert [response.status_code for response in responses] == expected
    output = ''.join(response.text for response in responses)
    output += ''.join(user_service.streams()) + user_service.service_logs()
    sign_in_secrets = [
        ACCESS_TOKEN,
        REFRESH_TOKEN,
        state,
        *user_service.keycloak.issued_codes,
        *user_service.keycloak.verifiers,
    ]
    assert all(secret not in output for secret in sign_in_secrets)


def test_with_a_browser_the_sign_in_url_is_not_printed(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    [url] = user_service.browser.urls
    state = _query(url)['state']

    # Read after the sign-in, which follows the browser call, so a late print is included.
    signed_in = user_service.complete_sign_in()
    output, errors = user_service.streams()

    assert signed_in.status_code == 200
    assert state not in output + errors + signed_in.text


@pytest.mark.parametrize('browser_can_open', [False])
def test_without_a_browser_the_sign_in_url_is_printed_once_to_standard_output_only(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    [url] = user_service.browser.urls
    state = _query(url)['state']

    # The service prints only after the browser call returns, so wait for the print.
    printed, errors = user_service.streams_until(lambda output, _: url in output)
    signed_in = user_service.follow_redirect(user_service.keycloak.authorize(url))
    later_output, later_errors = user_service.streams()

    output = printed + later_output
    assert output.count(url) == 1
    assert state not in output.replace(url, '', 1)
    assert state not in errors + later_errors
    assert state not in user_service.service_logs()
    assert signed_in.status_code == 200
    assert state not in signed_in.text


@pytest.mark.parametrize('allowed_origins', [[GALAXY_ORIGIN]])
def test_only_the_configured_galaxy_origin_can_use_recryption_from_a_browser(
        user_service: Annotated[UserService, pytest.fixture]) -> None:
    assert user_service.complete_sign_in().status_code == 200
    recrypt_url = f'{user_service.url}/recrypt_header'
    session_key = os.urandom(32)

    with user_service.client() as client:
        allowed = cors_preflight(client, recrypt_url, GALAXY_ORIGIN)
        other = cors_preflight(client, recrypt_url, OTHER_ORIGIN)
    recrypted = user_service.recrypt(session_key, headers={'Origin': GALAXY_ORIGIN})

    assert allowed.status_code == 200
    assert allowed.headers['access-control-allow-origin'] == GALAXY_ORIGIN
    assert recrypted.status_code == 200
    assert recrypted.headers['access-control-allow-origin'] == GALAXY_ORIGIN
    assert _recrypted_session_keys(recrypted, user_service.compute.private_key) == [session_key]
    assert 'access-control-allow-origin' not in other.headers


@pytest.mark.parametrize('endpoints', [pytest.param(OFFLINE_ENDPOINTS, id='offline')])
@pytest.mark.parametrize('settings_overrides',
                         [
                             {
                                 'keycloak.issuer': ''
                             },
                             {
                                 'keycloak.issuer': f'http://127.0.0.1{REALM_PATH}'
                             },
                             {
                                 'keycloak.issuer': f'https://user:password@127.0.0.1{REALM_PATH}'
                             },
                             {
                                 'keycloak.client_id': ''
                             },
                             {
                                 'keycloak.callback_url': 'http://localhost:61357/auth/callback'
                             },
                             {
                                 'keycloak.ca_path': 'missing-ca.pem'
                             },
                             {
                                 'compute.ca_path': 'missing-ca.pem'
                             },
                         ])
@pytest.mark.usefixtures('user_state')
def test_invalid_setting_is_named_at_startup(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        user_settings_values: Annotated[dict[str, str], pytest.fixture],
        settings_overrides: Annotated[dict[str, str], pytest.fixture]) -> None:
    [setting] = settings_overrides

    message = _settings_error(tmp_path, monkeypatch, user_settings_values)

    [problem] = message.splitlines()[1:]
    assert problem.startswith(f'{setting} ')
    assert environment_name(ServerMode.USER, tuple(setting.split('.'))) in problem
    assert 'password' not in message
