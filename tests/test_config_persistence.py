"""Exercise compute configuration persistence across fresh settings loads."""

import pytest
import yaml

from crypt4gh_recryptor_service.config import get_compute_settings, ServerMode, setup_files


@pytest.fixture(autouse=True)
def clear_settings_cache():
    get_compute_settings.cache_clear()
    yield
    get_compute_settings.cache_clear()


def test_yaml_secret_survives_repeated_startup_and_environment_override(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config_dir = tmp_path / 'c4gh_recryptor_compute'
    config_dir.mkdir()
    config_file = config_dir / 'c4gh_config.yml'
    config_file.write_text(yaml.safe_dump({'keycloak_client_secret': 'yaml-test-secret'}))
    monkeypatch.setenv('C4GH_RECRYPTOR_KEYCLOAK_CLIENT_SECRET', 'environment-test-secret')

    setup_files(ServerMode.COMPUTE)
    assert get_compute_settings().keycloak_client_secret == 'environment-test-secret'
    assert (yaml.safe_load(config_file.read_text()).get('keycloak_client_secret')
            == 'yaml-test-secret')

    monkeypatch.delenv('C4GH_RECRYPTOR_KEYCLOAK_CLIENT_SECRET')
    get_compute_settings.cache_clear()
    setup_files(ServerMode.COMPUTE)
    get_compute_settings.cache_clear()

    assert get_compute_settings().keycloak_client_secret == 'yaml-test-secret'
    assert (yaml.safe_load(config_file.read_text()).get('keycloak_client_secret')
            == 'yaml-test-secret')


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
