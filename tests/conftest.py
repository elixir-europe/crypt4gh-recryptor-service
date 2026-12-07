"""Shared fixtures, and a test session that does not read the caller's service state."""

import os
from pathlib import Path
import shutil
import tempfile
from typing import Annotated

import pytest

from local_services import set_pytest_config
from service_settings import is_settings_variable
from tls_certificates import create_tls_material, TlsMaterial

_session_directories: list[tuple[str, str]] = []


def pytest_configure(config: pytest.Config) -> None:
    """Run the session in a new, empty directory and without the caller's settings variables.

    The service reads .env and its working directory from the current directory, and its settings
    and secrets from C4GH_RECRYPTOR_ variables. Without this, a developer's own
    c4gh_recryptor_user directory or variables change or break the tests.
    """
    for name in [name for name in os.environ if is_settings_variable(name)]:
        del os.environ[name]
    session_directory = tempfile.mkdtemp(prefix='c4gh-recryptor-tests-')
    _session_directories.append((os.getcwd(), session_directory))
    os.chdir(session_directory)
    # report_once writes through this configuration's terminal reporter.
    set_pytest_config(config)


def pytest_unconfigure(config: pytest.Config) -> None:
    while _session_directories:
        original, session_directory = _session_directories.pop()
        os.chdir(original)
        shutil.rmtree(session_directory, ignore_errors=True)


@pytest.fixture
def expired_client() -> bool:
    """Parametrize to make the pinned Pulsar client certificate expired."""
    return False


@pytest.fixture
def tls(tmp_path: Annotated[Path, pytest.fixture],
        expired_client: Annotated[bool, pytest.fixture]) -> TlsMaterial:
    return create_tls_material(tmp_path, expired_client=expired_client)


@pytest.fixture
def anyio_backend() -> str:
    """Async tests (marked anyio) run on asyncio, as the service does."""
    return 'asyncio'
