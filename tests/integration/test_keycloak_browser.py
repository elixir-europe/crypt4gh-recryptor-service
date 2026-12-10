"""Opt-in real Keycloak, OpenBao, browser, user-service and compute-listener acceptance test.

The Galaxy page is fulfilled locally because this test does not run a Galaxy instance.
The browser, Keycloak, TLS connections, service listeners and Crypt4GH operations are real.
"""

import asyncio
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import threading
import time
from typing import Iterator

import crypt4gh.keys
from crypt4gh_recryptor_service import user_server
from crypt4gh_recryptor_service.config import ServerMode
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair
from crypt4gh_recryptor_service.secret_sources import passphrase_variable
import httpx
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import header_for, public_key_pem, session_keys
from local_services import (docker_image_digest,
                            docker_output,
                            environment_setting,
                            free_port,
                            HttpsTestServer,
                            PrerequisiteError,
                            report_once,
                            serving_in_thread,
                            start_service_command,
                            stop_process_group,
                            tls_client)
from openbao_server import MOUNT as OPENBAO_MOUNT
from openbao_server import PATH_PREFIX as OPENBAO_PATH_PREFIX
from openbao_server import running_openbao
from service_settings import (as_environment,
                              environment_without_settings,
                              loaded_settings,
                              make_key_directories,
                              write_service_state)

pytestmark = pytest.mark.skipif(
    os.environ.get('RUN_KEYCLOAK_BROWSER_TEST') != '1',
    reason='set RUN_KEYCLOAK_BROWSER_TEST=1 to run')

KEYCLOAK_IMAGE_ENVIRONMENT = 'C4GH_TEST_KEYCLOAK_IMAGE'
DEFAULT_KEYCLOAK_IMAGE = 'quay.io/keycloak/keycloak:26.1.4'
REALM = 'recryptor-test'
PUBLIC_CLIENT = 'user-service'
COMPUTE_CLIENT = 'compute-service'
CLIENT_SECRET = 'test-compute-client-secret'
USERNAME = 'test-user'
PASSWORD = 'test-password'
GALAXY_ORIGIN = 'https://galaxy.example.org'
COMPUTE_PASSPHRASE_VARIABLE = passphrase_variable(ServerMode.COMPUTE)
USER_PASSPHRASE_VARIABLE = passphrase_variable(ServerMode.USER)

# A realm import that defines clientScopes gets none of Keycloak's built-in scopes, so define
# basic here. Since Keycloak 25 it adds the sub claim, which compute requires.
BASIC_SCOPE = {
    'name':
        'basic',
    'protocol':
        'openid-connect',
    'protocolMappers': [{
        'name': 'sub',
        'protocol': 'openid-connect',
        'protocolMapper': 'oidc-sub-mapper',
        'config': {
            'access.token.claim': 'true', 'introspection.token.claim': 'true'
        },
    }],
}
COMPUTE_AUDIENCE_SCOPE = {
    'name':
        'compute-audience',
    'protocol':
        'openid-connect',
    'protocolMappers': [{
        'name': 'compute-audience',
        'protocol': 'openid-connect',
        'protocolMapper': 'oidc-audience-mapper',
        'config': {
            'included.client.audience': COMPUTE_CLIENT,
            'access.token.claim': 'true',
            'id.token.claim': 'false',
        },
    }],
}


def realm_import(callback: str) -> dict:
    return {
        'realm':
            REALM,
        'enabled':
            True,
        'sslRequired':
            'external',
        'users': [{
            'username': USERNAME,
            'enabled': True,
            'email': 'test-user@example.org',
            'firstName': 'Test',
            'lastName': 'User',
            'emailVerified': True,
            'credentials': [{
                'type': 'password', 'value': PASSWORD, 'temporary': False
            }]
        }],
        'clientScopes': [BASIC_SCOPE, COMPUTE_AUDIENCE_SCOPE],
        'clients': [
            {
                'clientId':
                    PUBLIC_CLIENT,
                'enabled':
                    True,
                'publicClient':
                    True,
                'standardFlowEnabled':
                    True,
                'directAccessGrantsEnabled':
                    False,
                'redirectUris': [callback],
                'webOrigins': [],
                'attributes': {
                    'pkce.code.challenge.method': 'S256'
                },
                'defaultClientScopes': [
                    'basic', 'web-origins', 'profile', 'email', 'roles', 'compute-audience'
                ]
            },
            {
                'clientId': COMPUTE_CLIENT,
                'enabled': True,
                'publicClient': False,
                'secret': CLIENT_SECRET,
                'standardFlowEnabled': False,
                'directAccessGrantsEnabled': False,
                'serviceAccountsEnabled': False
            },
        ],
    }


def command_label(args: tuple[str, ...]) -> tuple[str, str | None]:
    program = args[0] if args[0] in {'docker', 'mkcert'} else 'external command'
    known_copy_destination = None
    if program == 'docker' and len(args) > 1 and args[1] in {'create', 'cp', 'start', 'rm'}:
        program += f' {args[1]}'
        if args[1] == 'cp' and len(args) > 3:
            destination = args[3].split(':', 1)[-1]
            labels = {
                '/opt/keycloak/conf/server.pem': 'certificate',
                '/opt/keycloak/conf/server-key.pem': 'private key',
                '/opt/keycloak/data/': 'realm'
            }
            if destination in labels:
                program += f' ({labels[destination]})'
                known_copy_destination = destination
    return program, known_copy_destination


def copy_path_detail(args: tuple[str, ...], destination: str | None, stderr: str) -> str:
    if destination is None or len(args) <= 3:
        return ''
    if Path(args[2]).exists():
        detail = '; local source exists'
    else:
        detail = '; local source is missing or inaccessible'
    if str(Path(destination).parent).lower() in stderr:
        detail += '; destination parent mentioned by Docker'
    return detail


def command(*args: str) -> str:
    program, known_copy_destination = command_label(args)
    print(f'Keycloak fixture: {program} starting', file=sys.stderr, flush=True)
    try:
        result = subprocess.run(
            args,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180)
        print(f'Keycloak fixture: {program} complete', file=sys.stderr, flush=True)
        return result.stdout.strip()
    except subprocess.CalledProcessError as error:
        detail = f'exit status {error.returncode}'
        stderr = error.stderr.lower() if isinstance(error.stderr, str) else ''
        if 'no such file or directory' in stderr or 'could not find the file' in stderr:
            detail += '; path not found' + copy_path_detail(args, known_copy_destination, stderr)
        elif 'permission denied' in stderr:
            detail += '; permission denied'
    except subprocess.TimeoutExpired:
        detail = 'timed out'
    except OSError:
        detail = 'could not start'
    pytest.fail(
        f'{program} command failed ({detail}); check the documented prerequisites', pytrace=False)


def report_keycloak_startup(name: str, discovery: str) -> None:
    """Report fixed classifications only; container logs can contain secrets."""
    try:
        logs = subprocess.run(['docker', 'logs', '--tail', '100', name],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,
                              text=True,
                              timeout=5,
                              check=False)
        text = (logs.stdout + logs.stderr).lower()
        if logs.returncode:
            summary = 'container logs unavailable'
        elif 'permission denied' in text:
            summary = 'container logs contain a permission-denied marker'
        elif 'error' in text:
            summary = 'container logs contain an error marker'
        else:
            summary = 'no recognized startup error in container logs'
    except (OSError, subprocess.SubprocessError, UnicodeError):
        summary = 'container logs unavailable'
    print(f'Keycloak startup diagnostics: {discovery}; {summary}', file=sys.stderr, flush=True)


def keycloak_image() -> str:
    """Return the image that C4GH_TEST_KEYCLOAK_IMAGE names, or else the pinned image."""
    try:
        return environment_setting(KEYCLOAK_IMAGE_ENVIRONMENT) or DEFAULT_KEYCLOAK_IMAGE
    except PrerequisiteError as error:
        pytest.fail(str(error), pytrace=False)


def describe_keycloak(name: str, image: str) -> str:
    """Name the version that the running Keycloak reports and the image it came from."""
    output = docker_output('exec', name, '/opt/keycloak/bin/kc.sh', '--version')
    version = next((line.removeprefix('Keycloak ').strip()
                    for line in output.splitlines()
                    if line.startswith('Keycloak ')),
                   'unknown')
    digest = docker_image_digest(image)
    return f'Keycloak test server: version {version}, container {image} ({digest})'


@contextmanager
def keycloak_container(tmp_path: Path, tls, port: int, callback: str) -> Iterator[str]:
    import_dir = tmp_path / 'import'
    import_dir.mkdir()
    realm_file = import_dir / 'realm.json'
    realm_file.write_text(json.dumps(realm_import(callback)))
    realm_file.chmod(0o644)
    image = keycloak_image()
    name = f'recryptor-keycloak-{secrets.token_hex(8)}'
    issuer = f'https://127.0.0.1:{port}/realms/{REALM}'
    created = False
    started = False
    ready = False
    discovery = 'no discovery response'
    try:
        command('docker',
                'create',
                '--rm',
                '--name',
                name,
                '--publish',
                f'127.0.0.1:{port}:8443',
                '--env',
                f'KC_HOSTNAME=https://127.0.0.1:{port}',
                '--env',
                'KC_HTTP_ENABLED=false',
                '--env',
                'KC_HTTPS_CERTIFICATE_FILE=/opt/keycloak/conf/server.pem',
                '--env',
                'KC_HTTPS_CERTIFICATE_KEY_FILE=/opt/keycloak/conf/server-key.pem',
                image,
                'start-dev',
                '--import-realm')
        created = True
        # These are disposable test values under pytest's private temporary directory.
        tls.server_certificate.chmod(0o644)
        tls.server_key.chmod(0o644)
        for source, destination in (
                (tls.server_certificate, '/opt/keycloak/conf/server.pem'),
                (tls.server_key, '/opt/keycloak/conf/server-key.pem'),
                (import_dir, '/opt/keycloak/data/')):
            command('docker', 'cp', str(source), f'{name}:{destination}')
        command('docker', 'start', name)
        started = True
        print('Keycloak fixture: waiting for Keycloak discovery', file=sys.stderr, flush=True)
        deadline = time.monotonic() + 120
        with httpx.Client(verify=str(tls.ca), trust_env=False, timeout=2) as client:
            while True:
                try:
                    response = client.get(f'{issuer}/.well-known/openid-configuration')
                    discovery = f'discovery HTTP {response.status_code}'
                    if response.status_code == 200:
                        assert response.json()['issuer'] == issuer
                        ready = True
                        print(
                            'Keycloak fixture: Keycloak discovery ready',
                            file=sys.stderr,
                            flush=True)
                        report_once(describe_keycloak(name, image))
                        break
                except httpx.ConnectError:
                    discovery = 'discovery connection error'
                except httpx.TimeoutException:
                    discovery = 'discovery timeout'
                except httpx.HTTPError:
                    discovery = 'discovery HTTP error'
                if time.monotonic() >= deadline:
                    pytest.fail('Keycloak did not become ready')
                time.sleep(0.5)
        yield issuer
    finally:
        if created:
            prior_failure = sys.exc_info()[0] is not None
            try:
                if started and not ready:
                    report_keycloak_startup(name, discovery)
            finally:
                try:
                    command('docker', 'rm', '--force', name)
                except pytest.fail.Exception:
                    if not prior_failure:
                        raise
                    print(
                        'Keycloak container cleanup failed; container may remain',
                        file=sys.stderr,
                        flush=True)


def mkcert_server_tls(tmp_path: Path, tls):
    ca_dir = Path(command('mkcert', '-CAROOT'))
    ca = ca_dir / 'rootCA.pem'
    if not ca.is_file() or not (ca_dir / 'rootCA-key.pem').is_file():
        pytest.fail(
            'An existing mkcert CA certificate and signing key are required; '
            'set up mkcert trust in your own shell before running this test',
            pytrace=False)
    certificate = tmp_path / 'mkcert-server.pem'
    key = tmp_path / 'mkcert-server-key.pem'
    command('mkcert',
            '-cert-file',
            str(certificate),
            '-key-file',
            str(key),
            'localhost',
            '127.0.0.1')
    return tls._replace(ca=ca, server_certificate=certificate, server_key=key)


def complete_browser_sign_in(page, sign_in_url: str, callback: str, browser_error: type[Exception]):
    stage = 'opening the sign-in page'
    try:
        page.goto(sign_in_url)
        stage = 'entering credentials'
        page.locator('#username').fill(USERNAME)
        page.locator('#password').fill(PASSWORD)
        stage = 'submitting credentials'
        page.locator('#kc-login').click()
        stage = 'waiting for the callback'
        page.wait_for_url(f'{callback}?*')
        stage = 'reading the callback page'
        return page.locator('body').inner_text()
    except browser_error:
        pass
    pytest.fail(
        f'Browser sign-in failed while {stage}; check browser trust and Keycloak availability',
        pytrace=False)


def detect_browser_fallback(stream, fallback: threading.Event) -> None:
    for line in stream:
        if b'/protocol/openid-connect/auth?' in line:
            fallback.set()


def confirm_browser_opened(stream, timeout: float) -> bool:
    if not stream.isatty():
        return False
    ready, _, _ = select.select([stream], [], [], timeout)
    return bool(ready) and stream.readline().strip().lower() == 'y'


def wait_for_user_service(client, url: str, process, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        if process.poll() is not None or time.monotonic() >= deadline:
            pytest.fail('The user service did not become ready', pytrace=False)
        try:
            if client.get(f'{url}/info').status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)


def wait_for_manual_recryption(client,
                               url: str,
                               payload: dict,
                               process,
                               fallback: threading.Event,
                               timeout: float):
    deadline = time.monotonic() + timeout
    while True:
        if fallback.is_set():
            pytest.fail('The service could not open the browser automatically', pytrace=False)
        if process.poll() is not None:
            pytest.fail('The user service stopped before sign-in completed', pytrace=False)
        try:
            response = client.post(url, json=payload)
        except httpx.HTTPError:
            response = None
        if response is None:
            pytest.fail('The local user service could not be reached', pytrace=False)
        if response.status_code == 200:
            return response
        if response.status_code != 401:
            pytest.fail(f'User recryption failed with HTTP {response.status_code}', pytrace=False)
        if time.monotonic() >= deadline:
            pytest.fail('Sign-in timeout', pytrace=False)
        time.sleep(0.25)


def finish_manual_user_service(process, readers) -> None:
    prior_failure = sys.exc_info()[0] is not None
    issues = []
    try:
        stop_process_group(process)
    except (Exception, pytest.fail.Exception):
        issues.append('user service cleanup failed')
    reader_failed = False
    for reader in readers:
        try:
            reader.join(timeout=10)
            reader_failed = reader.is_alive() or reader_failed
        except RuntimeError:
            reader_failed = True
    if reader_failed:
        issues.append('user service output reader did not stop')
    if issues:
        message = '; '.join(issues)
        if prior_failure:
            print(f'Cleanup warning: {message}', file=sys.stderr, flush=True)
        else:
            pytest.fail(message, pytrace=False)


@contextmanager
def manual_user_service(working_dir: Path, environment: dict[str, str]):
    process = start_service_command(working_dir, 'user', environment, subprocess.PIPE)
    fallback = threading.Event()
    readers = []
    try:
        for stream in (process.stdout, process.stderr):
            reader = threading.Thread(
                target=detect_browser_fallback, args=(stream, fallback), daemon=True)
            reader.start()
            readers.append(reader)
        yield process, fallback
    finally:
        finish_manual_user_service(process, readers)


@contextmanager
def compute_openbao(tmp_path: Path, tls) -> Iterator[dict[str, str]]:
    """Run OpenBao with the compute client secret; yield the compute settings for it.

    The server is selected as in the OpenBao integration tests: by default a container from the
    pinned image, which this Docker-based test can always run.
    """
    print('Keycloak fixture: starting OpenBao', file=sys.stderr, flush=True)
    try:
        with running_openbao(tmp_path / 'openbao', tls) as openbao:
            token_file = openbao.provision(CLIENT_SECRET)
            yield {
                'openbao.address': openbao.address,
                'openbao.ca_path': str(tls.ca),
                'openbao.token_path': str(token_file),
                'openbao.mount': OPENBAO_MOUNT,
                'openbao.path_prefix': OPENBAO_PATH_PREFIX,
            }
    except PrerequisiteError as error:
        pytest.fail(f'OpenBao: {error}; check the documented prerequisites', pytrace=False)


@contextmanager
def compute_listener(tmp_path: Path, tls, issuer: str, public_port: int,
                     pulsar_port: int) -> Iterator[str]:
    write_service_state(tmp_path, ServerMode.COMPUTE, tls, {'port': public_port})
    with compute_openbao(tmp_path, tls) as openbao_settings:
        yield from _compute_listener(tmp_path,
                                     tls,
                                     issuer,
                                     public_port,
                                     pulsar_port,
                                     openbao_settings)


def _compute_listener(tmp_path: Path,
                      tls,
                      issuer: str,
                      public_port: int,
                      pulsar_port: int,
                      openbao_settings: dict[str, str]) -> Iterator[str]:
    settings = {
        'pulsar.host': '127.0.0.1',
        'pulsar.port': str(pulsar_port),
        'pulsar.client_certificate_path': str(tls.client_certificate),
        'keycloak.introspection_url': f'{issuer}/protocol/openid-connect/token/introspect',
        'keycloak.ca_path': str(tls.ca),
        'keycloak.issuer': issuer,
        'keycloak.audience': COMPUTE_CLIENT,
        'keycloak.client_id': COMPUTE_CLIENT,
    } | openbao_settings
    process = start_service_command(
        tmp_path,
        'compute',
        environment_without_settings() | as_environment(ServerMode.COMPUTE, settings) |
        {COMPUTE_PASSPHRASE_VARIABLE: 'test-compute-passphrase'},
        subprocess.DEVNULL)
    url = f'https://127.0.0.1:{public_port}'
    try:
        print('Keycloak fixture: waiting for compute listener', file=sys.stderr, flush=True)
        deadline = time.monotonic() + 30
        with tls_client(tls, timeout=2) as client:
            while True:
                try:
                    response = client.post(
                        f'{url}/get_compute_key_info',
                        json={'crypt4gh_user_public_key': public_key_pem(PrivateKey.generate())})
                    if response.status_code == 401:
                        print(
                            'Keycloak fixture: compute listener ready', file=sys.stderr, flush=True)
                        break
                except httpx.HTTPError:
                    pass
                if process.poll() is not None or time.monotonic() >= deadline:
                    pytest.fail('Compute listener did not become ready')
                time.sleep(0.1)
        yield url
    finally:
        prior_failure = sys.exc_info()[0] is not None
        cleanup_failed = False
        try:
            stop_process_group(process)
        except (Exception, pytest.fail.Exception):
            cleanup_failed = True
        if cleanup_failed:
            if prior_failure:
                print(
                    'Cleanup warning: compute listener cleanup failed', file=sys.stderr, flush=True)
            else:
                pytest.fail('Compute listener cleanup failed', pytrace=False)
        else:
            print('Keycloak fixture: compute listener stopped', file=sys.stderr, flush=True)


def test_browser_sign_in_and_galaxy_recryption_with_real_keycloak(tmp_path, tls, monkeypatch):
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.fail('Install Playwright and Chromium as documented before selecting this test')

    untrusted_tls = tls
    tls = mkcert_server_tls(tmp_path, tls)
    keycloak_port = free_port()
    user_port = free_port(keycloak_port)
    compute_port = free_port(keycloak_port, user_port)
    pulsar_port = free_port(keycloak_port, user_port, compute_port)
    callback = f'https://127.0.0.1:{user_port}/auth/callback'
    with keycloak_container(tmp_path, tls, keycloak_port, callback) as issuer:
        with compute_listener(tmp_path, tls, issuer, compute_port, pulsar_port) as compute_url:
            write_service_state(
                tmp_path,
                ServerMode.USER,
                tls,
                {
                    'port': user_port,
                    'compute.host': '127.0.0.1',
                    'compute.port': compute_port,
                    'allowed_origins': [GALAXY_ORIGIN],
                })
            settings = {
                'keycloak.issuer': issuer,
                'keycloak.client_id': PUBLIC_CLIENT,
                'keycloak.callback_url': callback,
                'keycloak.ca_path': str(tls.ca),
                'compute.ca_path': str(tls.ca)
            }
            with loaded_settings(tmp_path, ServerMode.USER, monkeypatch, settings) as user_settings:
                make_key_directories(user_settings)
                asyncio.run(
                    crypt4gh_generate_keypair(user_settings.keys.private_key_path,
                                              user_settings.keys.public_key_path,
                                              '',
                                              'test'))
                service = user_server.create_service(user_settings, '')
                sign_in_urls = []

                def browser(url):
                    sign_in_urls.append(url)
                    return True

                with serving_in_thread(
                        user_server.serve(service, browser), [service.server],
                        ready=lambda: bool(sign_in_urls),
                        description='user service'):
                    with sync_playwright() as playwright:
                        chromium = playwright.chromium.launch()
                        try:
                            page = chromium.new_page()
                            untrusted = HttpsTestServer(untrusted_tls)
                            untrusted.start()
                            try:
                                with pytest.raises(
                                        PlaywrightError, match='ERR_CERT_AUTHORITY_INVALID'):
                                    page.goto(untrusted.base_url)
                            finally:
                                untrusted.close()
                            result = complete_browser_sign_in(page,
                                                              sign_in_urls[0],
                                                              callback,
                                                              PlaywrightError)
                            assert 'Sign-in complete' in result

                            page.route(
                                f'{GALAXY_ORIGIN}/',
                                lambda route: route.fulfill(
                                    status=200, content_type='text/html', body='<html></html>'))
                            page.goto(f'{GALAXY_ORIGIN}/')
                            session_key = os.urandom(32)
                            public_key = crypt4gh.keys.get_public_key(
                                user_settings.keys.public_key_path)
                            payload = {'crypt4gh_header': header_for(public_key, session_key)}
                            response = page.evaluate(
                                """async ({url, payload}) => {
                                const response = await fetch(url, {method: 'POST',
                                    headers: {'Content-Type': 'application/json'},
                                    body: JSON.stringify(payload)});
                                return {status: response.status, body: await response.json()};
                            }""",
                                {
                                    'url': f'https://127.0.0.1:{user_port}/recrypt_header',
                                    'payload': payload
                                })
                            assert response['status'] == 200
                            key_id = response['body']['crypt4gh_compute_keypair_id']
                            assert key_id
                            job_key = PrivateKey.generate()
                            with tls_client(tls, tls.client_certificate, tls.client_key) as client:
                                result = client.post(
                                    f'https://127.0.0.1:{pulsar_port}/recrypt_header_to_job_key',
                                    json={
                                        'crypt4gh_header': response['body']['crypt4gh_header'],
                                        'crypt4gh_compute_keypair_id': key_id,
                                        'crypt4gh_job_public_key': public_key_pem(job_key)
                                    })
                            assert result.status_code == 200
                            assert session_keys(result.json()['crypt4gh_header'],
                                                job_key) == [session_key]
                            with tls_client(tls) as client:
                                denied = client.post(
                                    f'{compute_url}/get_compute_key_info',
                                    json={
                                        'crypt4gh_user_public_key':
                                            user_settings.keys.public_key_path.read_text()
                                    })
                            assert denied.status_code == 401
                        finally:
                            chromium.close()


@pytest.mark.skipif(
    os.environ.get('RUN_KEYCLOAK_MANUAL_BROWSER_TEST') != '1',
    reason='set RUN_KEYCLOAK_MANUAL_BROWSER_TEST=1 for interactive test')
def test_production_browser_launch_with_manual_sign_in(tmp_path, tls, monkeypatch):
    if not sys.stdin.isatty():
        pytest.fail('The manual browser test requires a terminal and pytest -s', pytrace=False)

    tls = mkcert_server_tls(tmp_path, tls)
    keycloak_port = free_port()
    user_port = free_port(keycloak_port)
    compute_port = free_port(keycloak_port, user_port)
    pulsar_port = free_port(keycloak_port, user_port, compute_port)
    callback = f'https://127.0.0.1:{user_port}/auth/callback'
    with keycloak_container(tmp_path, tls, keycloak_port, callback) as issuer:
        with compute_listener(tmp_path, tls, issuer, compute_port, pulsar_port):
            write_service_state(tmp_path,
                                ServerMode.USER,
                                tls,
                                {
                                    'port': user_port,
                                    'compute.host': '127.0.0.1',
                                    'compute.port': compute_port,
                                })
            settings = {
                'keycloak.issuer': issuer,
                'keycloak.client_id': PUBLIC_CLIENT,
                'keycloak.callback_url': callback,
                'keycloak.ca_path': str(tls.ca),
                'compute.ca_path': str(tls.ca)
            }
            with loaded_settings(tmp_path, ServerMode.USER, monkeypatch, settings) as user_settings:
                make_key_directories(user_settings)
                asyncio.run(
                    crypt4gh_generate_keypair(user_settings.keys.private_key_path,
                                              user_settings.keys.public_key_path,
                                              '',
                                              'test'))
                public_key = crypt4gh.keys.get_public_key(user_settings.keys.public_key_path)
                session_key = os.urandom(32)
                payload = {'crypt4gh_header': header_for(public_key, session_key)}
                environment = (
                    environment_without_settings() | as_environment(ServerMode.USER, settings) | {
                        USER_PASSPHRASE_VARIABLE: ''
                    })
                with manual_user_service(tmp_path, environment) as (process, fallback):
                    with tls_client(tls, timeout=2) as client:
                        url = f'https://127.0.0.1:{user_port}'
                        wait_for_user_service(client, url, process, timeout=30)

                        print(
                            'Did the default browser open automatically? '
                            'Enter y within 60 seconds:',
                            flush=True)
                        if not confirm_browser_opened(sys.stdin, 60):
                            pytest.fail(
                                'Automatic browser opening was not confirmed', pytrace=False)
                        print(
                            'Sign in with the disposable test account within 180 seconds.',
                            flush=True)
                        response = wait_for_manual_recryption(
                            client,
                            f'{url}/recrypt_header',
                            payload,
                            process,
                            fallback,
                            timeout=180)
                        key_id = response.json()['crypt4gh_compute_keypair_id']
                        job_key = PrivateKey.generate()
                        with tls_client(tls, tls.client_certificate, tls.client_key) as pulsar:
                            recrypted = pulsar.post(
                                f'https://127.0.0.1:{pulsar_port}/recrypt_header_to_job_key',
                                json={
                                    'crypt4gh_header': response.json()['crypt4gh_header'],
                                    'crypt4gh_compute_keypair_id': key_id,
                                    'crypt4gh_job_public_key': public_key_pem(job_key)
                                })
                        assert recrypted.status_code == 200
                        assert session_keys(recrypted.json()['crypt4gh_header'],
                                            job_key) == [session_key]
                if fallback.is_set():
                    pytest.fail(
                        'The service could not open the browser automatically', pytrace=False)
