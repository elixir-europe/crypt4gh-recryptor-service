"""User mode does not create or name a compute_keys directory."""

from pathlib import Path
from typing import Annotated

from crypt4gh_recryptor_service.config import (get_compute_settings,
                                               get_user_settings,
                                               ServerMode,
                                               setup_files,
                                               UserSettings)
import pytest

SHARED_DIRECTORIES = ['user_keys', 'headers', 'certs']


def _working_dir(root: Path, mode: ServerMode) -> Path:
    return root / f'c4gh_recryptor_{mode.value}'


@pytest.fixture(autouse=True)
def fresh_working_directory(tmp_path: Annotated[Path, pytest.fixture],
                            monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    monkeypatch.chdir(tmp_path)
    get_compute_settings.cache_clear()
    get_user_settings.cache_clear()
    yield
    get_compute_settings.cache_clear()
    get_user_settings.cache_clear()


def test_user_setup_does_not_create_a_compute_keys_directory(
        tmp_path: Annotated[Path, pytest.fixture]) -> None:
    setup_files(ServerMode.USER)

    working_dir = _working_dir(tmp_path, ServerMode.USER)
    assert not (working_dir / 'compute_keys').exists()
    for name in SHARED_DIRECTORIES:
        assert (working_dir / name).is_dir()


def test_user_settings_have_no_compute_public_key_path() -> None:
    # User recryption stages the fetched compute public key per request under headers/.
    assert not hasattr(UserSettings, 'compute_public_key_path')
