"""Exercise configuration persistence across fresh settings loads."""

from crypt4gh_recryptor_service.config import (get_compute_settings,
                                               get_settings,
                                               get_user_settings,
                                               ServerMode,
                                               setup_files)
import pytest
import yaml


def _clear_settings():
    get_compute_settings.cache_clear()
    get_user_settings.cache_clear()


@pytest.fixture(autouse=True)
def clear_settings_cache():
    _clear_settings()
    yield
    _clear_settings()


def test_yaml_secret_survives_repeated_startup_and_environment_override(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config_dir = tmp_path / 'c4gh_recryptor_compute'
    config_dir.mkdir()
    config_file = config_dir / 'c4gh_config.yml'
    config_file.write_text(yaml.safe_dump({'keycloak_client_secret': 'yaml-test-secret'}))
    monkeypatch.setenv('C4GH_RECRYPTOR_KEYCLOAK_CLIENT_SECRET', 'environment-test-secret')

    setup_files(ServerMode.COMPUTE)
    assert get_compute_settings().keycloak_client_secret == 'environment-test-secret'
    assert (yaml.safe_load(
        config_file.read_text()).get('keycloak_client_secret') == 'yaml-test-secret')

    monkeypatch.delenv('C4GH_RECRYPTOR_KEYCLOAK_CLIENT_SECRET')
    get_compute_settings.cache_clear()
    setup_files(ServerMode.COMPUTE)
    get_compute_settings.cache_clear()

    assert get_compute_settings().keycloak_client_secret == 'yaml-test-secret'
    assert (yaml.safe_load(
        config_file.read_text()).get('keycloak_client_secret') == 'yaml-test-secret')


@pytest.mark.parametrize('source', ['environment', 'dotenv'])
def test_external_secret_is_not_written_to_generated_yaml(tmp_path, monkeypatch, source):
    monkeypatch.chdir(tmp_path)
    marker = 'external-test-secret'
    if source == 'environment':
        monkeypatch.setenv('C4GH_RECRYPTOR_KEYCLOAK_CLIENT_SECRET', marker)
    else:
        monkeypatch.delenv('C4GH_RECRYPTOR_KEYCLOAK_CLIENT_SECRET', raising=False)
        (tmp_path / '.env').write_text(f'C4GH_RECRYPTOR_KEYCLOAK_CLIENT_SECRET={marker}\n')

    setup_files(ServerMode.COMPUTE)
    config_file = tmp_path / 'c4gh_recryptor_compute' / 'c4gh_config.yml'

    assert get_compute_settings().keycloak_client_secret == marker
    assert 'keycloak_client_secret' not in yaml.safe_load(config_file.read_text())
    assert marker not in config_file.read_text()

    get_compute_settings.cache_clear()
    setup_files(ServerMode.COMPUTE)
    assert 'keycloak_client_secret' not in yaml.safe_load(config_file.read_text())
    assert marker not in config_file.read_text()


PASSPHRASE_MARKER = 'non-secret-persistence-passphrase'


@pytest.mark.parametrize('mode', [ServerMode.USER, ServerMode.COMPUTE])
def test_setup_never_writes_a_passphrase_or_the_known_default(tmp_path, monkeypatch, mode):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE', PASSPHRASE_MARKER)

    setup_files(mode)
    config_file = tmp_path / f'c4gh_recryptor_{mode.value}' / 'c4gh_config.yml'

    written = config_file.read_text()
    assert 'private_key_passphrase:' not in written
    assert PASSPHRASE_MARKER not in written
    assert 'Override me' not in written
    assert not hasattr(get_settings(mode), 'private_key_passphrase')


@pytest.mark.parametrize('mode', [ServerMode.USER, ServerMode.COMPUTE])
def test_passphrase_file_path_from_yaml_is_kept_and_from_environment_is_not_written(
        tmp_path, monkeypatch, mode):
    monkeypatch.chdir(tmp_path)
    config_dir = tmp_path / f'c4gh_recryptor_{mode.value}'
    config_dir.mkdir()
    config_file = config_dir / 'c4gh_config.yml'
    config_file.write_text(yaml.safe_dump({'private_key_passphrase_file': '/from/yaml'}))

    setup_files(mode)
    assert yaml.safe_load(config_file.read_text())['private_key_passphrase_file'] == '/from/yaml'

    _clear_settings()
    monkeypatch.setenv('C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE_FILE', '/from/environment')
    setup_files(mode)
    assert get_settings(mode).private_key_passphrase_file == '/from/environment'
    assert yaml.safe_load(config_file.read_text())['private_key_passphrase_file'] == '/from/yaml'


@pytest.mark.parametrize('mode', [ServerMode.USER, ServerMode.COMPUTE])
def test_setup_creates_no_compute_keys_and_keeps_an_existing_one(tmp_path, monkeypatch, mode):
    # Compute keys and claims are kept in OpenBao; user mode never used compute_keys.
    monkeypatch.chdir(tmp_path)
    fresh = tmp_path / f'c4gh_recryptor_{mode.value}'

    setup_files(mode)
    assert not (fresh / 'compute_keys').exists()
    assert (fresh / 'user_keys').is_dir() == (mode == ServerMode.USER)

    legacy = fresh / 'compute_keys' / 'legacy-file'
    legacy.parent.mkdir()
    legacy.write_text('left as it is')
    setup_files(mode)
    assert legacy.read_text() == 'left as it is'
