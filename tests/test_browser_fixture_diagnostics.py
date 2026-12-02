"""Check startup diagnostics without Docker or a network service.

Docker and Keycloak are external to this check, so their process and HTTP boundaries are faked.
"""

from types import SimpleNamespace

import httpx
import pytest

from integration import test_keycloak_browser as browser_test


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
