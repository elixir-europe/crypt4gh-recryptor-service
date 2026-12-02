"""Check startup diagnostics without Docker or a network service.

Docker and Keycloak are external to this check, so their process and HTTP boundaries are faked.
"""

from pathlib import Path
from hashlib import sha256
import subprocess
from types import SimpleNamespace

import httpx
import pytest

from integration import test_keycloak_browser as browser_test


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


def test_compute_listener_reports_safe_startup_and_shutdown_progress(
        tmp_path, tls, monkeypatch, capsys):
    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, json):
            return SimpleNamespace(status_code=401)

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
        raise subprocess.CalledProcessError(1, args, output=marker,
                                            stderr=f'No such file or directory: {marker}')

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
            if source.stat().st_mode & 0o004:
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
            return SimpleNamespace(status_code=200,
                                   json=lambda: {'issuer': 'https://127.0.0.1:12345/realms/'
                                                           'recryptor-test'})

    monkeypatch.setattr(browser_test.subprocess, 'run', docker)
    monkeypatch.setattr(browser_test.httpx, 'Client', KeycloakClient)

    with browser_test.keycloak_container(tmp_path, tls, 12345,
                                         'https://localhost:12346/auth/callback') as issuer:
        assert issuer == 'https://127.0.0.1:12345/realms/recryptor-test'

    output = capsys.readouterr().err
    assert 'waiting for keycloak discovery' in output.lower()
    assert 'keycloak discovery ready' in output.lower()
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
        with browser_test.keycloak_container(tmp_path, tls, 12345,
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
        with browser_test.keycloak_container(tmp_path, tls, 12345,
                                             'https://localhost:12346/auth/callback'):
            pytest.fail('a failed copy must not start Keycloak')

    captured = capsys.readouterr()
    assert 'docker cp' in str(error.value)
    assert 'cleanup failed' in captured.err.lower()
    assert marker not in str(error.value) + captured.out + captured.err


def test_realm_copy_failure_identifies_input_without_exposing_paths(tmp_path, tls, monkeypatch):
    marker = 'synthetic-sensitive-docker-output'

    def docker(args, **kwargs):
        if args[1] == 'cp' and args[3].endswith('/realm.json'):
            raise subprocess.CalledProcessError(
                1, args, stderr=f'Could not find the file /opt/keycloak/data/import: {marker}')
        return SimpleNamespace(stdout='', stderr='', returncode=0)

    monkeypatch.setattr(browser_test.subprocess, 'run', docker)

    with pytest.raises(pytest.fail.Exception) as error:
        with browser_test.keycloak_container(tmp_path, tls, 12345,
                                             'https://localhost:12346/auth/callback'):
            pytest.fail('a failed copy must not start Keycloak')

    assert 'realm' in str(error.value).lower()
    assert 'local source is a regular file' in str(error.value).lower()
    assert 'destination parent mentioned' in str(error.value).lower()
    assert marker not in str(error.value)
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
        with browser_test.keycloak_container(tmp_path, tls, 12345,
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
        return SimpleNamespace(stdout=marker, stderr=marker,
                               returncode=1 if args[1] == 'logs' else 0)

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
        with browser_test.keycloak_container(tmp_path, tls, 12345,
                                             'https://localhost:12346/auth/callback'):
            pytest.fail('the interrupted startup must not yield')

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert 'connection error' in output.lower()
    assert 'logs unavailable' in output.lower()
    assert marker not in output
