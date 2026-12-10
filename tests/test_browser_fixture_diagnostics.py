"""Check startup diagnostics without Docker or a network service.

Docker and Keycloak are external to this check, so their process and HTTP boundaries are faked.
"""

from contextlib import contextmanager
from hashlib import sha256
import io
from pathlib import Path
import subprocess
import threading
from types import SimpleNamespace

import httpx
import pytest

from integration import test_keycloak_browser as browser_test
import local_services
import openbao_server


def test_fallback_detection_does_not_print_sign_in_url(capsys):
    secret = b'synthetic-state'
    output = io.BytesIO(b'https://keycloak.test/protocol/openid-connect/auth?state=' + secret
                        + b'\n')
    fallback = threading.Event()

    browser_test.detect_browser_fallback(output, fallback)

    assert fallback.is_set()
    captured = capsys.readouterr()
    assert secret.decode() not in captured.out + captured.err


def test_reader_cleanup_reports_failure_without_masking_primary_error(monkeypatch, capsys):
    reader = SimpleNamespace(join=lambda timeout: None, is_alive=lambda: True)
    monkeypatch.setattr(browser_test, 'stop_process_group', lambda process: None)

    with pytest.raises(ValueError, match='primary failure'):
        try:
            raise ValueError('primary failure')
        finally:
            browser_test.finish_manual_user_service(object(), [reader])

    assert 'output reader' in capsys.readouterr().err.lower()


def test_reader_cleanup_failure_fails_a_successful_test(monkeypatch):
    reader = SimpleNamespace(join=lambda timeout: None, is_alive=lambda: True)
    monkeypatch.setattr(browser_test, 'stop_process_group', lambda process: None)

    with pytest.raises(pytest.fail.Exception, match='output reader'):
        browser_test.finish_manual_user_service(object(), [reader])


def test_reader_join_exception_does_not_mask_primary_error(monkeypatch, capsys):
    def fail_join(timeout):
        raise RuntimeError('synthetic-sensitive-reader-error')

    reader = SimpleNamespace(join=fail_join, is_alive=lambda: True)
    monkeypatch.setattr(browser_test, 'stop_process_group', lambda process: None)

    with pytest.raises(ValueError, match='primary failure'):
        try:
            raise ValueError('primary failure')
        finally:
            browser_test.finish_manual_user_service(object(), [reader])

    assert 'output reader' in capsys.readouterr().err.lower()


def test_reader_start_failure_still_stops_user_service(monkeypatch):
    stopped = []
    process = SimpleNamespace(stdout=object(), stderr=object())

    class BrokenReader:
        def __init__(self, **kwargs):
            pass

        def start(self):
            raise RuntimeError('reader start failed')

    monkeypatch.setattr(browser_test, 'start_service_command', lambda *args: process)
    monkeypatch.setattr(browser_test, 'stop_process_group', stopped.append)
    monkeypatch.setattr(browser_test.threading, 'Thread', BrokenReader)

    with pytest.raises(RuntimeError, match='reader start failed'):
        with browser_test.manual_user_service(Path('/unused'), {}):
            pytest.fail('reader start failure must not yield')

    assert stopped == [process]


@contextmanager
def _without_openbao(*args):
    """Replace the OpenBao process: these tests check listener progress and cleanup output."""
    yield {}


def test_compute_cleanup_does_not_mask_primary_error(tmp_path, tls, monkeypatch, capsys):
    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, json):
            return SimpleNamespace(status_code=401)

    def failed_cleanup(process):
        raise RuntimeError('synthetic-sensitive-cleanup-detail')

    monkeypatch.setattr(browser_test, 'compute_openbao', _without_openbao)
    monkeypatch.setattr(browser_test, 'start_service_command', lambda *args: object())
    monkeypatch.setattr(browser_test, 'stop_process_group', failed_cleanup)
    monkeypatch.setattr(browser_test, 'tls_client', lambda *args, **kwargs: Client())

    with pytest.raises(ValueError, match='primary failure'):
        with browser_test.compute_listener(tmp_path, tls, 'https://test.invalid', 12345, 12346):
            raise ValueError('primary failure')

    output = capsys.readouterr().err
    assert 'compute listener cleanup failed' in output.lower()
    assert 'synthetic-sensitive-cleanup-detail' not in output


@pytest.mark.parametrize('answer,ready,expected', [
    ('y\n', True, True),
    ('n\n', True, False),
    ('', False, False),
])
def test_browser_confirmation_is_bounded_and_requires_yes(monkeypatch, answer, ready, expected):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    terminal = Terminal(answer)
    monkeypatch.setattr(browser_test.select,
                        'select',
                        lambda *args: ([terminal] if ready else [], [], []))
    assert browser_test.confirm_browser_opened(terminal, 1) is expected


def test_browser_confirmation_rejects_non_interactive_input():
    assert not browser_test.confirm_browser_opened(io.StringIO('y\n'), 1)


def test_user_service_readiness_is_bounded():
    class Client:
        def get(self, url):
            return SimpleNamespace(status_code=200)

    browser_test.wait_for_user_service(
        Client(), 'https://test.invalid', SimpleNamespace(poll=lambda: None), timeout=1)
    with pytest.raises(pytest.fail.Exception):
        browser_test.wait_for_user_service(
            Client(), 'https://test.invalid', SimpleNamespace(poll=lambda: 1), timeout=1)


def test_manual_recryption_waits_for_sign_in_and_rejects_fallback():
    class Client:
        def __init__(self):
            self.statuses = iter([401, 200])

        def post(self, url, json):
            return SimpleNamespace(status_code=next(self.statuses))

    process = SimpleNamespace(poll=lambda: None)
    fallback = threading.Event()
    response = browser_test.wait_for_manual_recryption(
        Client(),
        'https://test.invalid/recrypt_header', {'crypt4gh_header': 'synthetic'},
        process,
        fallback,
        timeout=1)
    assert response.status_code == 200

    fallback.set()
    with pytest.raises(pytest.fail.Exception):
        browser_test.wait_for_manual_recryption(
            Client(),
            'https://test.invalid/recrypt_header', {'crypt4gh_header': 'synthetic'},
            process,
            fallback,
            timeout=1)


def test_manual_recryption_fails_on_timeout_without_exposing_payload():
    class Client:
        def post(self, url, json):
            return SimpleNamespace(status_code=401, text='synthetic-sensitive-response')

    with pytest.raises(pytest.fail.Exception) as error:
        browser_test.wait_for_manual_recryption(
            Client(),
            'https://test.invalid/recrypt_header', {'crypt4gh_header': 'synthetic-secret'},
            SimpleNamespace(poll=lambda: None),
            threading.Event(),
            timeout=0)

    assert 'timeout' in str(error.value).lower()
    assert 'synthetic-secret' not in str(error.value)
    assert 'synthetic-sensitive-response' not in str(error.value)


def test_manual_recryption_connection_error_does_not_leak_exception():
    class Client:
        def post(self, url, json):
            raise httpx.ConnectError('synthetic-sensitive-detail')

    with pytest.raises(pytest.fail.Exception) as error:
        browser_test.wait_for_manual_recryption(
            Client(),
            'https://test.invalid/recrypt_header', {'crypt4gh_header': 'synthetic-secret'},
            SimpleNamespace(poll=lambda: None),
            threading.Event(),
            timeout=1)

    assert 'synthetic-sensitive-detail' not in str(error.value)
    assert 'synthetic-secret' not in str(error.value)
    assert error.value.__context__ is None


def test_browser_sign_in_failure_does_not_disclose_authorization_url():
    secret = 'synthetic-sign-in-state'

    class BrowserPage:
        def goto(self, url):
            raise RuntimeError(f'failed to open {url}')

    with pytest.raises(pytest.fail.Exception) as error:
        browser_test.complete_browser_sign_in(BrowserPage(),
                                              f'https://example.test/?state={secret}',
                                              'https://localhost/auth/callback',
                                              RuntimeError)

    assert secret not in str(error.value)
    assert error.value.__context__ is None


@pytest.mark.parametrize('missing', ['certificate', 'signing-key'])
def test_mkcert_requires_existing_ca_before_generating_test_certificate(
        tmp_path, tls, monkeypatch, missing):
    calls = []
    ca_dir = tmp_path / 'mkcert-ca'
    ca_dir.mkdir()
    if missing != 'certificate':
        (ca_dir / 'rootCA.pem').write_text('test CA certificate')
    if missing != 'signing-key':
        (ca_dir / 'rootCA-key.pem').write_text('synthetic CA private key')

    def mkcert(*args):
        calls.append(args)
        return str(ca_dir)

    monkeypatch.setattr(browser_test, 'command', mkcert)

    with pytest.raises(pytest.fail.Exception) as error:
        browser_test.mkcert_server_tls(tmp_path, tls)

    assert 'CA' in str(error.value)
    assert calls == [('mkcert', '-CAROOT')]
    assert (ca_dir / 'rootCA.pem').exists() == (missing != 'certificate')
    assert (ca_dir / 'rootCA-key.pem').exists() == (missing != 'signing-key')


def test_mkcert_generates_disposable_server_identity_from_existing_ca(tmp_path, tls, monkeypatch):
    ca_dir = tmp_path / 'mkcert-ca'
    ca_dir.mkdir()
    ca = ca_dir / 'rootCA.pem'
    ca.write_text('test CA certificate')
    (ca_dir / 'rootCA-key.pem').write_text('synthetic CA private key')
    calls = []

    def mkcert(*args):
        calls.append(args)
        if args[1] == '-CAROOT':
            return str(ca_dir)
        Path(args[args.index('-cert-file') + 1]).write_bytes(b'test server certificate')
        Path(args[args.index('-key-file') + 1]).write_bytes(b'test server private key')
        return ''

    monkeypatch.setattr(browser_test, 'command', mkcert)

    result = browser_test.mkcert_server_tls(tmp_path, tls)

    assert result.ca == ca
    assert result.server_certificate.read_bytes() == b'test server certificate'
    assert result.server_key.read_bytes() == b'test server private key'
    assert result.client_certificate == tls.client_certificate
    assert result.client_key == tls.client_key
    assert len(calls) == 2
    assert calls[1][-2:] == ('localhost', '127.0.0.1')
    assert all('-install' not in call for call in calls)


def test_successful_docker_steps_report_progress_without_exposing_arguments(monkeypatch, capsys):
    marker = 'synthetic-sensitive-argument'

    def docker(args, **kwargs):
        return SimpleNamespace(stdout=marker, stderr=marker, returncode=0)

    monkeypatch.setattr(browser_test.subprocess, 'run', docker)
    browser_test.command('docker', 'create', marker)

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert 'docker create' in output
    assert 'complete' in output.lower()
    assert marker not in output


def test_compute_listener_reports_safe_startup_and_shutdown_progress(tmp_path,
                                                                     tls,
                                                                     monkeypatch,
                                                                     capsys):
    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, json):
            return SimpleNamespace(status_code=401)

    monkeypatch.setattr(browser_test, 'compute_openbao', _without_openbao)
    monkeypatch.setattr(browser_test, 'start_service_command', lambda *args: object())
    monkeypatch.setattr(browser_test, 'stop_process_group', lambda process: None)
    monkeypatch.setattr(browser_test, 'tls_client', lambda *args, **kwargs: Client())

    with browser_test.compute_listener(tmp_path, tls, 'https://test.invalid', 12345, 12346):
        pass

    output = capsys.readouterr().err.lower()
    assert 'waiting for compute listener' in output
    assert 'compute listener ready' in output
    assert 'compute listener stopped' in output


@pytest.mark.parametrize('operation', ['create', 'cp', 'start', 'rm'])
def test_docker_failure_names_operation_without_disclosing_output(monkeypatch, operation):
    marker = 'synthetic-sensitive-docker-output'

    def docker(args, **kwargs):
        raise subprocess.CalledProcessError(
            1, args, output=marker, stderr=f'No such file or directory: {marker}')

    monkeypatch.setattr(browser_test.subprocess, 'run', docker)

    with pytest.raises(pytest.fail.Exception) as error:
        browser_test.command('docker', operation, marker)

    message = str(error.value)
    assert f'docker {operation}' in message
    assert 'exit status 1' in message
    assert 'path not found' in message
    assert marker not in message
    assert error.value.__context__ is None


def test_keycloak_starts_with_fixture_files_when_host_bind_mounts_are_unavailable(
        tmp_path, tls, monkeypatch, capsys):
    """A fake Docker boundary models a daemon that cannot see host bind sources."""
    files = {}
    calls = []

    def docker(args, **kwargs):
        calls.append(args)
        if args[1] == 'cp':
            destination = args[3].split(':', 1)[1]
            source = Path(args[2])
            if source.is_dir():
                files[f'{destination}import/realm.json'] = (source / 'realm.json').read_bytes()
            elif source.stat().st_mode & 0o004:
                files[destination] = source.read_bytes()
        return SimpleNamespace(stdout='', stderr='', returncode=0)

    class KeycloakClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url):
            assert files.get('/opt/keycloak/conf/server.pem') == tls.server_certificate.read_bytes()
            copied_key = files.get('/opt/keycloak/conf/server-key.pem', b'')
            assert sha256(copied_key).digest() == sha256(tls.server_key.read_bytes()).digest()
            assert b'recryptor-test' in files.get('/opt/keycloak/data/import/realm.json', b'')
            return SimpleNamespace(
                status_code=200,
                json=lambda: {'issuer': 'https://127.0.0.1:12345/realms/'
                                        'recryptor-test'})

    reported = []
    monkeypatch.setattr(browser_test.subprocess, 'run', docker)
    monkeypatch.setattr(browser_test.httpx, 'Client', KeycloakClient)
    monkeypatch.setattr(browser_test, 'report_once', reported.append)
    monkeypatch.setenv(browser_test.KEYCLOAK_IMAGE_ENVIRONMENT, 'registry.test/keycloak:1')

    with browser_test.keycloak_container(tmp_path,
                                         tls,
                                         12345,
                                         'https://localhost:12346/auth/callback') as issuer:
        assert issuer == 'https://127.0.0.1:12345/realms/recryptor-test'

    output = capsys.readouterr().err
    assert 'waiting for keycloak discovery' in output.lower()
    assert 'keycloak discovery ready' in output.lower()
    assert reported == [
        'Keycloak test server: version unknown, container '
        'registry.test/keycloak:1 (digest unknown)'
    ]
    assert any(
        tuple(args[-3:]) == ('registry.test/keycloak:1', 'start-dev', '--import-realm')
        for args in calls)
    assert any(list(args[1:3]) == ['rm', '--force'] for args in calls)


def test_copy_failure_cleans_up_created_keycloak_without_disclosing_output(
        tmp_path, tls, monkeypatch, capsys):
    calls = []
    marker = 'synthetic-secret-from-docker'

    def docker(args, **kwargs):
        calls.append(args)
        if args[1] == 'cp':
            raise subprocess.CalledProcessError(1, args, output=marker, stderr=marker)
        return SimpleNamespace(stdout='', stderr='', returncode=0)

    monkeypatch.setattr(browser_test.subprocess, 'run', docker)

    with pytest.raises(pytest.fail.Exception) as error:
        with browser_test.keycloak_container(tmp_path,
                                             tls,
                                             12345,
                                             'https://localhost:12346/auth/callback'):
            pytest.fail('a failed copy must not start Keycloak')

    captured = capsys.readouterr()
    assert marker not in str(error.value) + captured.out + captured.err
    assert error.value.__context__ is None
    assert any(list(args[1:3]) == ['rm', '--force'] for args in calls)
    assert not any(args[1] == 'start' for args in calls)


def test_cleanup_failure_does_not_hide_copy_failure(tmp_path, tls, monkeypatch, capsys):
    marker = 'synthetic-sensitive-output'

    def docker(args, **kwargs):
        if args[1] in {'cp', 'rm'}:
            raise subprocess.CalledProcessError(1, args, stderr=marker)
        return SimpleNamespace(stdout='', stderr='', returncode=0)

    monkeypatch.setattr(browser_test.subprocess, 'run', docker)

    with pytest.raises(pytest.fail.Exception) as error:
        with browser_test.keycloak_container(tmp_path,
                                             tls,
                                             12345,
                                             'https://localhost:12346/auth/callback'):
            pytest.fail('a failed copy must not start Keycloak')

    captured = capsys.readouterr()
    assert 'docker cp' in str(error.value)
    assert 'cleanup failed' in captured.err.lower()
    assert marker not in str(error.value) + captured.out + captured.err


def test_realm_copy_failure_identifies_input_without_exposing_paths(tmp_path, tls, monkeypatch):
    marker = 'synthetic-sensitive-docker-output'

    def docker(args, **kwargs):
        if args[1] == 'cp' and args[3].endswith('/opt/keycloak/data/'):
            raise subprocess.CalledProcessError(
                1, args, stderr=f'Could not find the file /opt/keycloak/data/import: {marker}')
        return SimpleNamespace(stdout='', stderr='', returncode=0)

    monkeypatch.setattr(browser_test.subprocess, 'run', docker)

    with pytest.raises(pytest.fail.Exception) as error:
        with browser_test.keycloak_container(tmp_path,
                                             tls,
                                             12345,
                                             'https://localhost:12346/auth/callback'):
            pytest.fail('a failed copy must not start Keycloak')

    assert 'realm' in str(error.value).lower()
    assert 'local source exists' in str(error.value).lower()
    assert 'destination parent mentioned' in str(error.value).lower()
    assert str(tmp_path) not in str(error.value)


def test_interrupted_startup_reports_safe_keycloak_diagnostics_and_cleans_up(
        tmp_path, tls, monkeypatch, capsys):
    calls = []
    marker = 'synthetic-secret-in-container-log'

    def docker(args, **kwargs):
        calls.append(args)
        output = f'Permission denied {marker}' if args[1] == 'logs' else ''
        return SimpleNamespace(stdout=output, stderr=marker, returncode=0)

    class InterruptedClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url):
            raise KeyboardInterrupt

    monkeypatch.setattr(browser_test.subprocess, 'run', docker)
    monkeypatch.setattr(browser_test.httpx, 'Client', InterruptedClient)

    with pytest.raises(KeyboardInterrupt):
        with browser_test.keycloak_container(tmp_path,
                                             tls,
                                             12345,
                                             'https://localhost:12346/auth/callback'):
            pytest.fail('the interrupted startup must not yield')

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert 'permission' in output.lower()
    assert marker not in output
    assert any(list(args[1:3]) == ['rm', '--force'] for args in calls)


def test_interrupted_startup_reports_connection_failure_when_logs_are_unavailable(
        tmp_path, tls, monkeypatch, capsys):
    marker = 'synthetic-secret-in-errors'

    def docker(args, **kwargs):
        return SimpleNamespace(
            stdout=marker, stderr=marker, returncode=1 if args[1] == 'logs' else 0)

    class DisconnectedClient:
        def __init__(self, **kwargs):
            self.attempts = 0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url):
            self.attempts += 1
            if self.attempts == 1:
                raise httpx.ConnectError(marker)
            raise KeyboardInterrupt

    monkeypatch.setattr(browser_test.subprocess, 'run', docker)
    monkeypatch.setattr(browser_test.httpx, 'Client', DisconnectedClient)
    monkeypatch.setattr(browser_test.time, 'sleep', lambda _: None)

    with pytest.raises(KeyboardInterrupt):
        with browser_test.keycloak_container(tmp_path,
                                             tls,
                                             12345,
                                             'https://localhost:12346/auth/callback'):
            pytest.fail('the interrupted startup must not yield')

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert 'connection error' in output.lower()
    assert 'logs unavailable' in output.lower()
    assert marker not in output


def test_failed_openbao_start_fails_the_test_and_removes_the_server(tmp_path, tls, monkeypatch):
    events = []

    class FailingServer:
        def start(self):
            events.append('start')
            raise openbao_server.OpenBaoTestError('docker start failed (exit status 1)')

        def close(self):
            events.append('close')

    monkeypatch.setattr(openbao_server, 'configured_openbao', lambda *args: FailingServer())

    with pytest.raises(pytest.fail.Exception) as error:
        with browser_test.compute_openbao(tmp_path, tls):
            pytest.fail('a failed start must not yield')

    assert 'docker start failed' in str(error.value)
    assert events == ['start', 'close']


def test_empty_keycloak_image_setting_is_refused(monkeypatch):
    monkeypatch.setenv(browser_test.KEYCLOAK_IMAGE_ENVIRONMENT, '')

    with pytest.raises(pytest.fail.Exception, match='C4GH_TEST_KEYCLOAK_IMAGE is set but empty'):
        browser_test.keycloak_image()


@pytest.mark.parametrize('setting', [None, 'registry.test/keycloak:1'])
def test_keycloak_image_is_pinned_unless_the_setting_names_another(monkeypatch, setting):
    monkeypatch.delenv(browser_test.KEYCLOAK_IMAGE_ENVIRONMENT, raising=False)
    if setting:
        monkeypatch.setenv(browser_test.KEYCLOAK_IMAGE_ENVIRONMENT, setting)

    assert browser_test.keycloak_image() == (setting or 'quay.io/keycloak/keycloak:26.1.4')


@pytest.mark.parametrize('output,version',
                         [
                             ('Keycloak 26.1.4\nJVM: 21.0.6 (Red Hat, Inc.)\n', '26.1.4'),
                             ('', 'unknown'),
                         ])
def test_keycloak_description_names_version_image_and_digest(monkeypatch, output, version):
    answers = {
        'exec': output,
        'image': 'quay.io/keycloak/keycloak@sha256:' + 'a' * 64,
    }
    monkeypatch.setattr(browser_test, 'docker_output', lambda *args: answers[args[0]])
    monkeypatch.setattr(local_services, 'docker_output', lambda *args: answers[args[0]])

    description = browser_test.describe_keycloak('name', 'quay.io/keycloak/keycloak:26.1.4')

    assert description == (f'Keycloak test server: version {version}, container '
                           f'quay.io/keycloak/keycloak:26.1.4 '
                           f'(quay.io/keycloak/keycloak@sha256:{"a" * 64})')
