"""Run services and HTTPS test doubles locally, over real TLS from the test CA."""

import asyncio
from collections.abc import Callable, Coroutine, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any
import warnings

import httpx
import pytest
import uvicorn

from tls_certificates import TlsMaterial

# Starts a service command as its operator would, but keeps the test CA's server certificate
# in place of the mkcert certificate that the command would otherwise create and install.
SERVICE_LAUNCHER = ('from crypt4gh_recryptor_service import cert; '
                    'cert.setup_ssl_cert = lambda settings: None; '
                    'from crypt4gh_recryptor_service.main import app; app()')


def free_port(*excluded: int) -> int:
    while True:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        if port not in excluded:
            return port


def tls_client(tls: TlsMaterial,
               certificate: Path | None = None,
               key: Path | None = None,
               timeout: float = 10) -> httpx.Client:
    """A client that trusts only the test CA and, given a certificate, presents it."""
    context = ssl.create_default_context(cafile=str(tls.ca))
    if certificate is not None:
        context.load_cert_chain(certificate, key)
    return httpx.Client(verify=context, trust_env=False, timeout=timeout)


def captured_streams(capfd: pytest.CaptureFixture[str]) -> tuple[str, str]:
    """Standard output and error since the last read; a logging failure fails the test."""
    captured = capfd.readouterr()
    assert '--- Logging error ---' not in captured.out + captured.err
    return captured.out, captured.err


def captured_output(capfd: pytest.CaptureFixture[str]) -> str:
    return ''.join(captured_streams(capfd))


def start_service_command(working_dir: Path, mode: str, env: Mapping[str, str],
                          output: int | None) -> subprocess.Popen[bytes]:
    return subprocess.Popen([sys.executable, '-c', SERVICE_LAUNCHER, mode],
                            cwd=working_dir,
                            env=dict(env),
                            stdout=output,
                            stderr=output,
                            start_new_session=True)


def stop_process_group(process: subprocess.Popen[bytes], timeout: float = 10) -> None:
    """Stop a command started with start_new_session=True, including its child processes."""
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        warnings.warn(
            'Test service did not stop in time and was forcibly terminated',
            RuntimeWarning,
            stacklevel=2)


def cors_preflight(client: httpx.Client,
                   url: str,
                   origin: str,
                   request_headers: str = 'content-type') -> httpx.Response:
    return client.options(
        url,
        headers={
            'Origin': origin,
            'Access-Control-Request-Method': 'POST',
            'Access-Control-Request-Headers': request_headers,
        })


@contextmanager
def bound_to_process_streams(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Create uvicorn servers inside this block so that capfd captures their logs.

    pytest swaps sys.stdout and sys.stderr between test phases. Log handlers that uvicorn
    binds to the process streams stay visible to capfd at file-descriptor level.
    """
    with monkeypatch.context() as streams:
        streams.setattr(sys, 'stdout', sys.__stdout__)
        streams.setattr(sys, 'stderr', sys.__stderr__)
        yield


@contextmanager
def serving_in_thread(service: Coroutine[Any, Any, None],
                      servers: Sequence[uvicorn.Server],
                      ready: Callable[[], bool],
                      description: str,
                      stop_timeout: float = 10) -> Iterator[None]:
    """Run service in a background thread until ready() holds; stop the servers on exit.

    A failure in the service fails the test, and so does a service that does not stop.
    """
    failures: list[BaseException] = []

    def run() -> None:
        try:
            asyncio.run(service)
        except BaseException as failure:  # Raised again in the test's thread.
            failures.append(failure)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not ready():
            if failures:
                raise failures[0]
            if not thread.is_alive() or time.monotonic() > deadline:
                pytest.fail(f'{description} did not start')
            time.sleep(0.01)
        yield
    finally:
        for server in servers:
            server.should_exit = True
        thread.join(timeout=stop_timeout)
    if thread.is_alive():
        pytest.fail(f'{description} did not stop')
    if failures:
        raise failures[0]


@contextmanager
def without_pytest_capture_handlers(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Let services see only the log handlers that a deployment would have.

    pytest attaches its capture handlers to every logger that does not propagate, such as
    uvicorn's access logger. uvicorn writes access records whenever that logger has a
    handler, so under pytest it would write records, with request URLs, that a deployment
    does not write. pytest's handlers still receive every record.
    """
    def has_deployment_handlers(logger: logging.Logger) -> bool:
        current: logging.Logger | None = logger
        while current is not None:
            if any(not _is_pytest_handler(handler) for handler in current.handlers):
                return True
            if not current.propagate:
                return False
            current = current.parent
        return False

    with monkeypatch.context() as patch:
        patch.setattr(logging.Logger, 'hasHandlers', has_deployment_handlers)
        yield


def _is_pytest_handler(handler: logging.Handler) -> bool:
    return type(handler).__module__.startswith('_pytest.')


class RecordedLogs:
    def __init__(self) -> None:
        self.records: list[logging.LogRecord] = []

    @property
    def text(self) -> str:
        return self._format(self.records)

    def text_outside(self, thread: threading.Thread) -> str:
        """Records not made in thread, for example without the test's own HTTP client logs."""
        return self._format(record for record in self.records if record.thread != thread.ident)

    @staticmethod
    def _format(records: Iterable[logging.LogRecord]) -> str:
        formatter = logging.Formatter('%(name)s %(levelname)s %(message)s')
        return '\n'.join(formatter.format(record) for record in records)


@contextmanager
def recording_logs(monkeypatch: pytest.MonkeyPatch) -> Iterator[RecordedLogs]:
    """Record every log record from every logger, at every level, for secrecy checks.

    caplog misses records that a secret could be in: uvicorn's loggers do not propagate to
    the root logger, uvicorn replaces their handlers when a server starts, and records below
    the configured level are never created. Records are taken after logger filters, so a
    redacting filter is respected, and before levels or handlers drop them. Output that
    would have appeared still appears.
    """
    logs = RecordedLogs()
    is_enabled_for = logging.Logger.isEnabledFor
    call_handlers = logging.Logger.callHandlers

    def record_then_call_handlers(logger: logging.Logger, record: logging.LogRecord) -> None:
        logs.records.append(record)
        if is_enabled_for(logger, record.levelno):
            call_handlers(logger, record)

    with monkeypatch.context() as patch:
        patch.setattr(logging.Logger, 'isEnabledFor', lambda logger, level: True)
        patch.setattr(logging.Logger, 'callHandlers', record_then_call_handlers)
        yield logs


class HttpsTestServer:
    """A local HTTPS server in a background thread, with the test CA's server certificate.

    Subclasses answer POST requests in handle_post and GET requests in handle_get with a
    status and a body. A non-empty body is sent as JSON. None closes the connection without a
    response. Header names are case-insensitive, as in HTTP. Give identity, a (certificate,
    key) pair, to present another server certificate.
    """
    def __init__(self, tls: TlsMaterial, identity: tuple[Path, Path] | None = None) -> None:
        self.server_instance = ThreadingHTTPServer(('127.0.0.1', 0), self._handler())
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*(identity or (tls.server_certificate, tls.server_key)))
        self.server_instance.socket = context.wrap_socket(
            self.server_instance.socket, server_side=True)
        self.thread = threading.Thread(
            target=self.server_instance.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)

    @property
    def base_url(self) -> str:
        return f'https://127.0.0.1:{self.server_instance.server_port}'

    def start(self) -> None:
        self.thread.start()

    def close(self) -> None:
        self.server_instance.shutdown()
        self.server_instance.server_close()
        self.thread.join(timeout=5)

    def handle_post(self, path: str, headers: Message, body: bytes) -> tuple[int, bytes] | None:
        raise NotImplementedError

    def handle_get(self, path: str, headers: Message) -> tuple[int, bytes] | None:
        return 405, b''

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        test_server = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
                self._respond(test_server.handle_post(self.path, self.headers, body))

            def do_GET(self) -> None:
                self._respond(test_server.handle_get(self.path, self.headers))

            def _respond(self, answer: tuple[int, bytes] | None) -> None:
                if answer is None:
                    self.close_connection = True
                    return
                status, content = answer
                self.send_response(status)
                if content:
                    self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def log_message(self, format: str, *args: object) -> None:
                pass

        return Handler


class PrerequisiteError(RuntimeError):
    """A prerequisite of an opt-in test is missing or misconfigured."""


def environment_setting(name: str) -> str | None:
    """Return a test environment variable; refuse one that is set but empty."""
    value = os.environ.get(name)
    if value == '':
        raise PrerequisiteError(f'{name} is set but empty')
    return value


_pytest_config: pytest.Config | None = None
_reported: set[str] = set()


def set_pytest_config(config: pytest.Config) -> None:
    global _pytest_config
    _pytest_config = config


def report_once(line: str) -> None:
    """Show a line about the test environment, such as a server version, once per run.

    The line goes to the terminal even when pytest captures output, so that results can be
    traced to the server that produced them. It must not contain secrets.
    """
    if line in _reported:
        return
    _reported.add(line)
    reporter = _pytest_config and _pytest_config.pluginmanager.get_plugin('terminalreporter')
    if reporter is None:
        print(line, file=sys.stderr, flush=True)
        return
    capture = _pytest_config.pluginmanager.get_plugin('capturemanager')
    with capture.global_and_fixture_disabled() if capture else nullcontext():
        reporter.write_line(line)


def docker_output(*args: str) -> str:
    """Return the output of an informational docker command, or '' if it fails."""
    try:
        result = subprocess.run(['docker', *args],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL,
                                text=True,
                                timeout=60,
                                check=False)
    except (OSError, subprocess.SubprocessError):
        return ''
    return result.stdout.strip() if result.returncode == 0 else ''


def docker_image_digest(image: str) -> str:
    digests = docker_output('image', 'inspect', '--format', '{{join .RepoDigests ", "}}', image)
    return digests or 'digest unknown'
