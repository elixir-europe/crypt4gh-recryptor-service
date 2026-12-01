"""Run services and HTTPS test doubles locally, over real TLS from the test CA."""

import asyncio
from collections.abc import Callable, Coroutine, Iterator, Sequence
from contextlib import contextmanager
from http.client import HTTPMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
from typing import Any

import httpx
import pytest
import uvicorn

from tls_certificates import TlsMaterial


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


def captured_output(capfd: pytest.CaptureFixture[str]) -> str:
    """Process output since the last read; a logging failure is itself a test failure."""
    captured = capfd.readouterr()
    output = captured.out + captured.err
    assert '--- Logging error ---' not in output
    return output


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
                      description: str) -> Iterator[None]:
    """Run service in a background thread until ready() holds; stop the servers on exit."""
    thread = threading.Thread(target=asyncio.run, args=(service,))
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not ready():
            if not thread.is_alive() or time.monotonic() > deadline:
                pytest.fail(f'{description} did not start')
            time.sleep(0.01)
        yield
    finally:
        for server in servers:
            server.should_exit = True
        thread.join(timeout=10)


class HttpsTestServer:
    """A local HTTPS server in a background thread, with the test CA's server certificate.

    Subclasses answer POST requests in handle_post with a status and a body. A non-empty
    body is sent as JSON. Header names in handle_post are case-insensitive, as in HTTP.
    """
    def __init__(self, tls: TlsMaterial) -> None:
        self.server_instance = ThreadingHTTPServer(('127.0.0.1', 0), self._handler())
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls.server_certificate, tls.server_key)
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

    def handle_post(self, path: str, headers: HTTPMessage, body: bytes) -> tuple[int, bytes]:
        raise NotImplementedError

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        test_server = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
                status, content = test_server.handle_post(self.path, self.headers, body)
                self.send_response(status)
                if content:
                    self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def log_message(self, format: str, *args: object) -> None:
                pass

        return Handler
