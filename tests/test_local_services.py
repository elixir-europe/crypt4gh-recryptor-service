"""Check the test utilities that run services, so that service failures cannot pass unseen."""

import asyncio
import logging
import logging.config
import signal
import subprocess
import sys
import threading
import time

from _pytest.logging import LogCaptureHandler
import pytest
from uvicorn.config import LOGGING_CONFIG

from local_services import (recording_logs,
                            serving_in_thread,
                            stop_process_group,
                            without_pytest_capture_handlers)

MARKER = 'synthetic-log-marker'


def test_process_group_that_ignores_termination_is_killed() -> None:
    script = ('import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); '
              'print("ready", flush=True); time.sleep(60)')
    process = subprocess.Popen([sys.executable, '-u', '-c', script],
                               stdout=subprocess.PIPE,
                               start_new_session=True)
    try:
        assert process.stdout.readline() == b'ready\n'
        with pytest.warns(RuntimeWarning, match='forcibly terminated'):
            stop_process_group(process, timeout=0.1)
        assert process.returncode == -signal.SIGKILL
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()


def test_a_service_failure_after_readiness_fails_the_test() -> None:
    started = threading.Event()

    async def failing_service() -> None:
        started.set()
        raise RuntimeError('service failed after readiness')

    with pytest.raises(RuntimeError, match='service failed after readiness'):
        with serving_in_thread(failing_service(), [], ready=started.is_set, description='service'):
            time.sleep(0.1)


def test_a_service_that_does_not_stop_fails_the_test() -> None:
    started, release = threading.Event(), threading.Event()

    async def service_ignoring_shutdown() -> None:
        started.set()
        while not release.is_set():
            await asyncio.sleep(0.01)

    try:
        with pytest.raises(pytest.fail.Exception, match='service did not stop'):
            with serving_in_thread(
                    service_ignoring_shutdown(), [],
                    ready=started.is_set,
                    description='service',
                    stop_timeout=0.2):
                pass
    finally:
        release.set()


def test_log_recording_includes_uvicorn_and_unhandled_info_records(
        monkeypatch: pytest.MonkeyPatch) -> None:
    with recording_logs(monkeypatch) as logs:
        # uvicorn applies its own logging configuration when a server is created.
        logging.config.dictConfig(LOGGING_CONFIG)
        logging.getLogger('uvicorn.error').info('uvicorn %s', MARKER)
        logging.getLogger('uvicorn.access').info('access %s', MARKER)
        logging.getLogger('crypt4gh_recryptor_service.example').info('service %s', MARKER)

    assert f'uvicorn {MARKER}' in logs.text
    assert f'access {MARKER}' in logs.text
    assert f'service {MARKER}' in logs.text


def test_log_recording_respects_a_redacting_logger_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    logger = logging.getLogger('crypt4gh_recryptor_service.redacted')
    monkeypatch.setattr(logger, 'filters', [lambda record: MARKER not in record.getMessage()])

    with recording_logs(monkeypatch) as logs:
        logger.warning('secret %s', MARKER)

    assert MARKER not in logs.text


def test_log_text_outside_a_thread_keeps_records_from_other_threads(
        monkeypatch: pytest.MonkeyPatch) -> None:
    logger = logging.getLogger('crypt4gh_recryptor_service.example')
    with recording_logs(monkeypatch) as logs:
        logger.info('test thread %s', MARKER)
        service = threading.Thread(target=logger.info, args=('service thread %s', MARKER))
        service.start()
        service.join()

    text = logs.text_outside(threading.current_thread())
    assert f'service thread {MARKER}' in text
    assert f'test thread {MARKER}' not in text


def test_hidden_pytest_capture_handlers_do_not_count_as_service_log_handlers(
        monkeypatch: pytest.MonkeyPatch) -> None:
    # pytest attaches capture handlers to loggers that do not propagate, such as uvicorn's
    # access logger. uvicorn then writes access records that a deployment would not write.
    access_logger = logging.getLogger('test_local_services.access')
    monkeypatch.setattr(access_logger, 'propagate', False)
    monkeypatch.setattr(access_logger, 'handlers', [LogCaptureHandler()])

    with without_pytest_capture_handlers(monkeypatch):
        seen_with_only_pytest_handlers = access_logger.hasHandlers()
        access_logger.addHandler(logging.StreamHandler())
        seen_with_a_deployment_handler = access_logger.hasHandlers()

    assert not seen_with_only_pytest_handlers
    assert seen_with_a_deployment_handler
