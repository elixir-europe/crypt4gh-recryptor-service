"""Configure a service as its operator does: working directory, YAML and C4GH_RECRYPTOR_ names.

Tests give settings as flat mappings keyed by the dotted field path, such as `pulsar.port`, so that
they can be combined with `|`. The environment names come from the production models.
"""

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
from typing import Any

from crypt4gh_recryptor_service.config import (ENV_PREFIX,
                                               environment_name,
                                               load_settings,
                                               merge_settings,
                                               ServerMode,
                                               ServiceSettings,
                                               setup_files,
                                               UserSettings)
from crypt4gh_recryptor_service.settings_types import WORKING_DIR_CONTEXT
import pytest
import yaml

from tls_certificates import TlsMaterial

SERVER_CERTIFICATE = 'certs/server.pem'
PLACEHOLDER_KEYCLOAK = {
    'keycloak.issuer': 'https://keycloak.test/realms/test',
    'keycloak.client_id': 'test-user-client',
}
SERVER_KEY = 'certs/server-key.pem'


def _path(name: str) -> tuple[str, ...]:
    return tuple(name.split('.'))


def _text(value: Any) -> str:
    return json.dumps(value) if isinstance(value, list) else str(value)


def as_environment(mode: ServerMode, settings: Mapping[str, Any]) -> dict[str, str]:
    """The settings as the mode's environment variables."""
    return {environment_name(mode, _path(name)): _text(value) for name, value in settings.items()}


def as_yaml_mapping(settings: Mapping[str, Any]) -> dict[str, Any]:
    """The settings as the nested mapping of the YAML file."""
    nested: dict[str, Any] = {}
    for name, value in settings.items():
        *sections, field = _path(name)
        target = nested
        for section in sections:
            target = target.setdefault(section, {})
        target[field] = value
    return nested


def user_settings(working_dir: Path, settings: Mapping[str, Any] | None = None) -> UserSettings:
    """User settings for a test that does not sign in: the Keycloak client is a placeholder."""
    return UserSettings.model_validate(
        as_yaml_mapping(PLACEHOLDER_KEYCLOAK | dict(settings or {})),
        context={WORKING_DIR_CONTEXT: working_dir})


def placeholder_compute_settings(directory: Path, tls: TlsMaterial) -> dict[str, Any]:
    """Valid compute settings for a test that stops before it uses Keycloak or OpenBao."""
    token = directory / 'placeholder-openbao-token'
    token.write_text('placeholder-token\n')
    return {
        'keycloak.introspection_url': 'https://keycloak.test/introspect',
        'keycloak.issuer': 'https://keycloak.test/realms/test',
        'keycloak.audience': 'compute-service',
        'keycloak.client_id': 'test-compute-client',
        'pulsar.port': 61359,
        'pulsar.client_certificate_path': str(tls.client_certificate),
        'openbao.address': 'https://openbao.test',
        'openbao.token_path': str(token),
        'openbao.mount': 'secret',
        'openbao.path_prefix': 'recryptor',
    }


def placeholder_settings(mode: ServerMode, directory: Path, tls: TlsMaterial) -> dict[str, Any]:
    """The required settings of the mode, with placeholder values."""
    if mode == ServerMode.USER:
        return dict(PLACEHOLDER_KEYCLOAK)
    return placeholder_compute_settings(directory, tls)


def make_key_directories(settings: UserSettings) -> None:
    """Create the directories of the user key paths, as key generation would."""
    for path in (settings.keys.private_key_path, settings.keys.public_key_path):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)


def is_settings_variable(name: str) -> bool:
    return name.upper().startswith(ENV_PREFIX)


def remove_variables(monkeypatch: pytest.MonkeyPatch,
                     is_removed: Callable[[str], bool] = is_settings_variable) -> None:
    """Remove the settings variables, or the variables that is_removed selects, for one test."""
    for name in [name for name in os.environ if is_removed(name)]:
        monkeypatch.delenv(name)


def environment_without_settings() -> dict[str, str]:
    return {name: value for name, value in os.environ.items() if not is_settings_variable(name)}


def write_service_state(root: Path, mode: ServerMode, tls: TlsMaterial,
                        config: Mapping[str, Any]) -> Path:
    """Create the working directory with the test server certificate and c4gh_config.yml."""
    state = root / mode.default_working_dir
    (state / SERVER_CERTIFICATE).parent.mkdir(parents=True)
    shutil.copy(tls.server_certificate, state / SERVER_CERTIFICATE)
    shutil.copy(tls.server_key, state / SERVER_KEY)
    files = {'host': '127.0.0.1', 'tls.cert_path': SERVER_CERTIFICATE, 'tls.key_path': SERVER_KEY}
    (state / 'c4gh_config.yml').write_text(yaml.safe_dump(as_yaml_mapping(files | dict(config))))
    return state


def read_yaml(state: Path) -> dict[str, Any]:
    return yaml.safe_load((state / 'c4gh_config.yml').read_text())


def update_yaml(state: Path, changes: Mapping[str, Any]) -> None:
    """Change settings in the YAML file; the other settings stay."""
    path = state / 'c4gh_config.yml'
    path.write_text(yaml.safe_dump(merge_settings(read_yaml(state), as_yaml_mapping(changes))))


@contextmanager
def loaded_settings(root: Path,
                    mode: ServerMode,
                    monkeypatch: pytest.MonkeyPatch,
                    settings: Mapping[str, Any]) -> Iterator[ServiceSettings]:
    """Load settings from root and only the given variables, as the service would."""
    for name in [name for name in os.environ if is_settings_variable(name)]:
        monkeypatch.delenv(name)
    for name, value in as_environment(mode, settings).items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(root)
    setup_files(mode)
    yield load_settings(mode)
