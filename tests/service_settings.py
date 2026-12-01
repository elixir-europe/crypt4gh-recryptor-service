"""Configure a service as its operator does: a working directory and C4GH_RECRYPTOR_ variables."""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
from typing import Any

from crypt4gh_recryptor_service.config import (get_compute_settings,
                                               get_settings,
                                               get_user_settings,
                                               ServerMode,
                                               Settings,
                                               setup_files)
import pytest
import yaml

from tls_certificates import TlsMaterial

SETTINGS_ENV_PREFIX = 'C4GH_RECRYPTOR_'


def as_environment(settings: Mapping[str, str]) -> dict[str, str]:
    return {f'{SETTINGS_ENV_PREFIX}{name.upper()}': value for name, value in settings.items()}


def environment_without_settings() -> dict[str, str]:
    return {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(SETTINGS_ENV_PREFIX)
    }


def write_service_state(root: Path, mode: ServerMode, tls: TlsMaterial,
                        config: Mapping[str, Any]) -> Path:
    """Create the working directory with the test server certificate and c4gh_config.yml."""
    state = root / f'c4gh_recryptor_{mode.value}'
    certs = state / 'certs'
    certs.mkdir(parents=True)
    shutil.copy(tls.server_certificate, certs / 'server.pem')
    shutil.copy(tls.server_key, certs / 'server-key.pem')
    files = {'host': '127.0.0.1', 'ssl_certfile': 'server.pem', 'ssl_keyfile': 'server-key.pem'}
    (state / 'c4gh_config.yml').write_text(yaml.safe_dump(files | dict(config)))
    return state


@contextmanager
def loaded_settings(root: Path,
                    mode: ServerMode,
                    monkeypatch: pytest.MonkeyPatch,
                    settings: Mapping[str, str]) -> Iterator[Settings]:
    """Load settings from root and only the given variables, as the service would."""
    for name in [name for name in os.environ if name.startswith(SETTINGS_ENV_PREFIX)]:
        monkeypatch.delenv(name)
    for name, value in as_environment(settings).items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(root)
    _clear_cached_settings()
    setup_files(mode)
    try:
        yield get_settings(mode)
    finally:
        _clear_cached_settings()


def _clear_cached_settings() -> None:
    get_user_settings.cache_clear()
    get_compute_settings.cache_clear()
