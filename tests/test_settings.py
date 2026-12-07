"""The settings of both modes: names, sources, the working directory, paths and the YAML file.

Names come from the production models. Only the tests of earlier names spell a name by hand.
"""

import os
from pathlib import Path
from typing import Annotated, Any

from crypt4gh_recryptor_service import config
from crypt4gh_recryptor_service.config import (ComputeSettings,
                                               ENV_FILE,
                                               environment_name,
                                               field_paths,
                                               load_settings,
                                               secret_variables,
                                               section_names,
                                               ServerMode,
                                               setting_variables,
                                               SETTINGS_MODELS,
                                               SettingsError,
                                               setup_files,
                                               UserSettings,
                                               working_dir_variable,
                                               YAML_FILE)
from crypt4gh_recryptor_service.secret_sources import passphrase_variable
from crypt4gh_recryptor_service.settings_types import StrictModel
import pytest
import yaml

from fenced_service import run_service_command
from service_settings import as_environment, as_yaml_mapping, placeholder_settings
from tls_certificates import TlsMaterial

MODES = [ServerMode.USER, ServerMode.COMPUTE]
MARKER = 'non-secret-settings-marker'
PORT = ('port',)
Required = Annotated[dict[ServerMode, dict[str, Any]], pytest.fixture]
MonkeyPatch = Annotated[pytest.MonkeyPatch, pytest.fixture]
TmpPath = Annotated[Path, pytest.fixture]


@pytest.fixture(autouse=True)
def clean_environment(tmp_path: TmpPath, monkeypatch: MonkeyPatch) -> None:
    for name in [name for name in os.environ if name.upper().startswith('C4GH_RECRYPTOR_')]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


def _other(mode: ServerMode) -> ServerMode:
    return next(each for each in MODES if each != mode)


def _set_environment(monkeypatch: pytest.MonkeyPatch, mode: ServerMode,
                     settings: dict[str, Any]) -> None:
    for name, value in as_environment(mode, settings).items():
        monkeypatch.setenv(name, value)


def _yaml_path(root: Path, mode: ServerMode) -> Path:
    return root / mode.default_working_dir / YAML_FILE


def _write_yaml(root: Path, mode: ServerMode, content: dict[str, Any]) -> Path:
    path = _yaml_path(root, mode)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(content))
    return path


def _load_error(mode: ServerMode) -> str:
    with pytest.raises(SettingsError) as error:
        load_settings(mode)
    assert error.value.__cause__ is None
    return str(error.value)


def _unreadable(path: Path) -> None:
    path.write_text(f'NAME={MARKER}\n')
    path.chmod(0)


def _not_utf8(path: Path) -> None:
    path.write_bytes(f'NAME={MARKER}\xff\n'.encode('latin-1'))


@pytest.fixture
def required(tmp_path: TmpPath, tls: Annotated[TlsMaterial,
                                               pytest.fixture]) -> dict[ServerMode, dict[str, Any]]:
    """The required settings of each mode, with placeholder values."""
    return {mode: placeholder_settings(mode, tmp_path, tls) for mode in MODES}


# The naming rules


@pytest.mark.parametrize('mode', MODES)
def test_settings_have_one_nesting_level(mode: ServerMode) -> None:
    for section in section_names(mode):
        model = SETTINGS_MODELS[mode].model_fields[section].annotation
        assert isinstance(model, type) and issubclass(model, StrictModel)
        for name, field in model.model_fields.items():
            assert not (isinstance(field.annotation, type)
                        and issubclass(field.annotation, StrictModel)), f'{section}.{name}'


@pytest.mark.parametrize('mode', MODES)
def test_section_names_have_no_underscore_and_no_field_starts_with_one(mode: ServerMode) -> None:
    sections = section_names(mode)
    top_level = [path[0] for path in field_paths(mode) if len(path) == 1]

    assert all('_' not in section for section in sections)
    assert not [
        name for name in top_level for section in sections if name.startswith(f'{section}_')
    ]


@pytest.mark.parametrize('mode', MODES)
def test_environment_names_are_unique_and_leave_the_reserved_names_free(mode: ServerMode) -> None:
    names = [environment_name(mode, path) for path in field_paths(mode)]
    reserved = secret_variables() | {working_dir_variable(mode)}

    assert len(names) == len(set(names))
    assert not set(names) & reserved
    assert 'secrets' not in section_names(mode)
    assert not [section for section in section_names(mode) if section.startswith('working')]


# Sources

ENVIRONMENT_CASES = [
    (ServerMode.USER, ('keycloak', 'client_id'), 'from-env', 'from-env'),
    (ServerMode.USER, ('compute', 'port'), '7001', 7001),
    (ServerMode.USER, PORT, '7002', 7002),
    (ServerMode.COMPUTE, ('openbao', 'mount'), 'other', 'other'),
    (ServerMode.COMPUTE, ('keys', 'lifetime_secs'), '172800', 172800),
    (ServerMode.COMPUTE, ('pulsar', 'port'), '7003', 7003),
]


@pytest.mark.parametrize(('mode', 'path', 'value', 'expected'), ENVIRONMENT_CASES)
def test_nested_environment_names_reach_their_fields(monkeypatch: MonkeyPatch,
                                                     required: Required,
                                                     mode: ServerMode,
                                                     path: tuple[str, ...],
                                                     value: str,
                                                     expected: Any) -> None:
    _set_environment(monkeypatch, mode, required[mode])
    monkeypatch.setenv(environment_name(mode, path), value)

    settings: Any = load_settings(mode)
    for part in path:
        settings = getattr(settings, part)

    assert settings == expected


@pytest.mark.parametrize('mode', MODES)
def test_environment_comes_before_dotenv_and_dotenv_before_yaml(tmp_path: TmpPath,
                                                                monkeypatch: Annotated[
                                                                    pytest.MonkeyPatch,
                                                                    pytest.fixture],
                                                                required: Annotated[dict[ServerMode,
                                                                                         dict[str,
                                                                                              Any]],
                                                                                    pytest.fixture],
                                                                mode: ServerMode) -> None:
    _write_yaml(tmp_path, mode, as_yaml_mapping(required[mode] | {'host': 'from-yaml'}))
    (tmp_path / ENV_FILE).write_text(f'{environment_name(mode, ("host", ))}=from-dotenv\n')

    assert load_settings(mode).host == 'from-dotenv'
    monkeypatch.setenv(environment_name(mode, ('host',)), 'from-environment')
    assert load_settings(mode).host == 'from-environment'


@pytest.mark.parametrize('mode', MODES)
def test_the_other_modes_names_are_accepted_and_have_no_effect(tmp_path: TmpPath,
                                                               monkeypatch: Annotated[
                                                                   pytest.MonkeyPatch,
                                                                   pytest.fixture],
                                                               required: Annotated[dict[ServerMode,
                                                                                        dict[str,
                                                                                             Any]],
                                                                                   pytest.fixture],
                                                               mode: ServerMode) -> None:
    _set_environment(monkeypatch, mode, required[mode])
    _set_environment(monkeypatch, _other(mode), {'host': 'for-the-other-mode'})
    (tmp_path / ENV_FILE).write_text(f'{environment_name(_other(mode), ("port", ))}=7004\n')

    settings = load_settings(mode)

    assert settings.host == 'localhost'
    assert settings.port != 7004


# Strict names


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('content, name',
                         [
                             ({
                                 'unknown': MARKER
                             }, 'unknown'),
                             ({
                                 'tls': {
                                     'unknown': MARKER
                                 }
                             }, 'tls.unknown'),
                             ({
                                 'working_dir': MARKER
                             }, 'working_dir'),
                         ])
def test_undeclared_yaml_key_stops_the_load_with_its_name(tmp_path: TmpPath,
                                                          mode: ServerMode,
                                                          content: dict[str, Any],
                                                          name: str) -> None:
    _write_yaml(tmp_path, mode, content)

    message = _load_error(mode)

    assert name in message and str(_yaml_path(tmp_path, mode)) in message
    assert MARKER not in message


def _wrong_case(mode: ServerMode) -> str:
    return environment_name(mode, ('host',)).lower()


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize(
    'variable',
    [
        lambda mode: f'{mode.env_prefix}UNKNOWN',
        lambda mode: f'{mode.env_prefix}KEYCLOAK_UNKNOWN',
        _wrong_case,
        lambda mode: 'C4GH_RECRYPTOR_UNKNOWN',
    ],
    ids=['undeclared', 'undeclared-in-section', 'wrong-case', 'no-mode'])
def test_undeclared_environment_variable_stops_the_load_with_its_name(monkeypatch: MonkeyPatch,
                                                                      mode: ServerMode,
                                                                      variable) -> None:
    name = variable(mode)
    monkeypatch.setenv(name, MARKER)

    message = _load_error(mode)

    assert name in message and 'environment' in message
    assert MARKER not in message


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('name', ['C4GH_RECRYPTOR_UNKNOWN', 'UNRELATED_NAME', 'PATH'])
def test_undeclared_dotenv_entry_stops_the_load_with_its_name(tmp_path: TmpPath,
                                                              mode: ServerMode,
                                                              name: str) -> None:
    (tmp_path / ENV_FILE).write_text(f'{name}={MARKER}\n')

    message = _load_error(mode)

    assert name in message and ENV_FILE in message
    assert MARKER not in message


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('secret_mode', MODES)
def test_secret_variable_in_dotenv_stops_the_load(tmp_path: TmpPath,
                                                  mode: ServerMode,
                                                  secret_mode: ServerMode) -> None:
    name = passphrase_variable(secret_mode)
    (tmp_path / ENV_FILE).write_text(f'{name}={MARKER}\n')

    message = _load_error(mode)

    assert name in message and 'Secrets are read only from the environment' in message
    assert MARKER not in message


# Earlier names, spelled by hand on purpose


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('name',
                         [
                             'C4GH_RECRYPTOR_KEYCLOAK_ISSUER',
                             'C4GH_RECRYPTOR_DEV_MODE',
                             'C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE_FILE',
                         ])
def test_earlier_environment_names_stop_the_load(monkeypatch: MonkeyPatch,
                                                 mode: ServerMode,
                                                 name: str) -> None:
    monkeypatch.setenv(name, MARKER)

    message = _load_error(mode)

    assert name in message and MARKER not in message


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('key',
                         ['keycloak_issuer', 'ssl_certfile', 'dev_mode', 'keycloak_client_secret'])
def test_earlier_yaml_keys_stop_the_load(tmp_path: TmpPath, mode: ServerMode, key: str) -> None:
    _write_yaml(tmp_path, mode, {key: MARKER})

    message = _load_error(mode)

    assert key in message and MARKER not in message


@pytest.mark.parametrize('mode', MODES)
def test_earlier_working_directory_entry_in_dotenv_stops_the_load(tmp_path: TmpPath,
                                                                  mode: ServerMode) -> None:
    name = f'DEFAULT_WORKING_DIR_{mode.value.upper()}'
    (tmp_path / ENV_FILE).write_text(f'{name}=elsewhere\n')

    assert name in _load_error(mode)


# Values


@pytest.mark.parametrize('mode', MODES)
def test_every_missing_required_setting_and_invalid_value_is_named_together(
        monkeypatch: MonkeyPatch, mode: ServerMode) -> None:
    monkeypatch.setenv(environment_name(mode, PORT), '0')

    message = _load_error(mode)

    problems = message.splitlines()[1:]
    required = [
        path for path in field_paths(mode)
        if SETTINGS_MODELS[mode].model_fields[path[0]].is_required() and
        (len(path) == 1 or
         SETTINGS_MODELS[mode].model_fields[path[0]].annotation.model_fields[path[1]].is_required())
    ]
    assert required
    for path in [('port',), *required]:
        assert any(line.startswith(f'{".".join(path)} ({environment_name(mode, path)})')
                   for line in problems), path


@pytest.mark.parametrize('mode', MODES)
def test_null_required_setting_fails_with_its_name(tmp_path: TmpPath,
                                                   monkeypatch: MonkeyPatch,
                                                   required: Required,
                                                   mode: ServerMode) -> None:
    [name, *_] = required[mode]
    _write_yaml(tmp_path, mode, as_yaml_mapping(required[mode] | {name: None}))

    message = _load_error(mode)

    assert len(message.splitlines()) == 2 and f'\n{name} (' in message


@pytest.mark.parametrize('mode', MODES)
def test_command_reports_settings_problems_before_tls_setup(tmp_path: TmpPath,
                                                            mode: ServerMode) -> None:
    exit_code, output = run_service_command(
        mode.value, tmp_path, {
            environment_name(mode, PORT): '0', passphrase_variable(mode): MARKER
        })

    assert exit_code == 1
    assert f'Invalid {mode.value} configuration:' in output
    assert 'port (' in output and 'keycloak.' in output
    assert 'mkcert must not run' not in output
    assert MARKER not in output


# The working directory


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('source', ['environment', 'dotenv'])
def test_working_directory_variable_moves_the_working_directory(tmp_path: TmpPath,
                                                                monkeypatch: Annotated[
                                                                    pytest.MonkeyPatch,
                                                                    pytest.fixture],
                                                                required: Annotated[dict[ServerMode,
                                                                                         dict[str,
                                                                                              Any]],
                                                                                    pytest.fixture],
                                                                mode: ServerMode,
                                                                source: str) -> None:
    _set_environment(monkeypatch, mode, required[mode])
    name = working_dir_variable(mode)
    if source == 'environment':
        monkeypatch.setenv(name, 'elsewhere/state')
    else:
        (tmp_path / ENV_FILE).write_text(f'{name}=elsewhere/state\n')

    working_dir = setup_files(mode)
    settings = load_settings(mode)

    assert working_dir == settings.working_dir == tmp_path / 'elsewhere' / 'state'
    assert (working_dir / YAML_FILE).is_file()
    assert not (tmp_path / mode.default_working_dir).exists()


# Paths


def test_relative_paths_are_in_the_working_directory_from_any_current_directory(
        tmp_path: TmpPath, monkeypatch: MonkeyPatch, required: Required) -> None:
    working_dir = tmp_path / 'state'
    (working_dir / 'secrets').mkdir(parents=True)
    (working_dir / 'secrets' / 'token').write_text('token\n')
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.setenv(working_dir_variable(ServerMode.COMPUTE), str(working_dir))
    _set_environment(
        monkeypatch,
        ServerMode.COMPUTE,
        required[ServerMode.COMPUTE] | {
            'openbao.token_path': 'secrets/token', 'keys.passphrase_path': 'secrets/passphrase'
        })

    settings = load_settings(ServerMode.COMPUTE)

    assert settings.openbao.token_path == working_dir / 'secrets' / 'token'
    assert settings.keys.passphrase_path == working_dir / 'secrets' / 'passphrase'
    assert settings.cert_path == working_dir / 'certs' / 'localhost.pem'
    assert settings.pulsar.client_certificate_path == Path(
        required[ServerMode.COMPUTE]['pulsar.client_certificate_path'])


def test_relative_certificate_path_that_is_missing_names_the_setting(monkeypatch: MonkeyPatch,
                                                                     required: Required) -> None:
    _set_environment(monkeypatch,
                     ServerMode.USER,
                     required[ServerMode.USER] | {'keycloak.ca_path': 'ca.pem'})

    assert 'keycloak.ca_path (' in _load_error(ServerMode.USER)


TEMPLATES = {
    'unknown-name': 'certs/{name}.pem',
    'open-brace': 'certs/{host.pem',
    'position': 'certs/{0}.pem',
    'conversion': 'certs/{host!r}.pem',
    'format': 'certs/{host:>9}.pem',
}


@pytest.mark.parametrize('template', TEMPLATES.values(), ids=TEMPLATES.keys())
@pytest.mark.parametrize('setting', ['tls.cert_path', 'tls.key_path'])
def test_tls_path_template_with_another_placeholder_names_the_setting(monkeypatch: MonkeyPatch,
                                                                      required: Required,
                                                                      setting: str,
                                                                      template: str) -> None:
    _set_environment(monkeypatch, ServerMode.USER, required[ServerMode.USER] | {setting: template})

    assert f'\n{setting} (' in _load_error(ServerMode.USER)


INVALID_HOSTS = [
    '-install', 'evil.test/path?', '../../etc', 'a b', 'under_score.test', 'a..b', '-a.test'
]
VALID_HOSTS = ['localhost', 'compute.example.org', 'host-1.test.', '127.0.0.1', '::1', 'fe80::1']
HOST_SETTINGS = [(ServerMode.USER, 'host'), (ServerMode.USER, 'compute.host'),
                 (ServerMode.COMPUTE, 'pulsar.host')]


@pytest.mark.parametrize('host', INVALID_HOSTS)
@pytest.mark.parametrize(('mode', 'setting'), HOST_SETTINGS)
def test_host_that_is_not_a_host_name_or_ip_address_names_the_setting(monkeypatch: MonkeyPatch,
                                                                      required: Required,
                                                                      mode: ServerMode,
                                                                      setting: str,
                                                                      host: str) -> None:
    _set_environment(monkeypatch, mode, required[mode] | {setting: host})

    message = _load_error(mode)

    assert f'\n{setting} (' in message and host not in message


@pytest.mark.parametrize('host', VALID_HOSTS)
def test_host_names_and_ip_addresses_are_accepted(monkeypatch: MonkeyPatch,
                                                  required: Required,
                                                  host: str) -> None:
    _set_environment(monkeypatch,
                     ServerMode.USER,
                     required[ServerMode.USER] | {
                         'host': host, 'compute.host': host
                     })

    settings = load_settings(ServerMode.USER)

    assert settings.host == host and settings.compute.host == host


@pytest.mark.parametrize(
    'setting', ['keycloak.ca_path', 'openbao.token_path', 'pulsar.client_certificate_path'])
def test_unreadable_file_names_the_setting_without_its_content(tmp_path: TmpPath,
                                                               monkeypatch: MonkeyPatch,
                                                               required: Required,
                                                               setting: str) -> None:
    unreadable = tmp_path / 'unreadable'
    _unreadable(unreadable)
    _set_environment(monkeypatch,
                     ServerMode.COMPUTE,
                     required[ServerMode.COMPUTE] | {setting: str(unreadable)})

    message = _load_error(ServerMode.COMPUTE)

    assert f'\n{setting} (' in message and MARKER not in message


@pytest.mark.parametrize('mode', MODES)
def test_section_that_is_not_a_mapping_is_named_without_an_environment_name(
        tmp_path: TmpPath, required: Required, mode: ServerMode) -> None:
    _write_yaml(tmp_path, mode, as_yaml_mapping(required[mode]) | {'keys': 5})

    problems = _load_error(mode).splitlines()[1:]

    [keys_problem] = [line for line in problems if line.startswith('keys')]
    assert keys_problem.startswith('keys: Input should be a valid dictionary')


@pytest.mark.parametrize('remaining', [3600, 7200], ids=['equal', 'longer'])
def test_minimum_remaining_lifetime_must_be_shorter_than_the_lifetime(monkeypatch: MonkeyPatch,
                                                                      required: Required,
                                                                      remaining: int) -> None:
    _set_environment(
        monkeypatch,
        ServerMode.COMPUTE,
        required[ServerMode.COMPUTE] | {
            'keys.lifetime_secs': 3600, 'keys.min_remaining_secs': remaining
        })

    assert '\nkeys.min_remaining_secs (' in _load_error(ServerMode.COMPUTE)


# The YAML file


@pytest.mark.parametrize('mode', MODES)
def test_setup_writes_every_setting_with_null_for_required_settings(tmp_path: TmpPath,
                                                                    mode: ServerMode) -> None:
    setup_files(mode)
    written = yaml.safe_load(_yaml_path(tmp_path, mode).read_text())

    model = SETTINGS_MODELS[mode]
    for path in field_paths(mode):
        value = written
        for part in path:
            assert part in value, path
            value = value[part]
        field = model.model_fields[path[0]]
        if len(path) == 2:
            field = field.annotation.model_fields[path[1]]  # type: ignore[union-attr]
        if field.is_required():
            assert value is None, path


@pytest.mark.parametrize('mode', MODES)
def test_setup_keeps_values_and_never_writes_environment_dotenv_or_secret_values(
        tmp_path: TmpPath, monkeypatch: MonkeyPatch, mode: ServerMode) -> None:
    path = _write_yaml(tmp_path, mode, {'host': 'kept-host', 'keys': {'comment': 'kept'}})
    monkeypatch.setenv(environment_name(mode, ('keys', 'comment')), 'from-environment')
    monkeypatch.setenv(passphrase_variable(mode), MARKER)
    (tmp_path / ENV_FILE).write_text(f'{environment_name(mode, ("port", ))}=7005\n')

    setup_files(mode)
    setup_files(mode)
    written = path.read_text()
    content = yaml.safe_load(written)

    assert content['host'] == 'kept-host' and content['keys']['comment'] == 'kept'
    assert content['port'] != 7005
    assert 'from-environment' not in written and MARKER not in written
    assert 'passphrase:' not in written
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('mode', MODES)
def test_setup_leaves_a_complete_file_and_its_comments_unchanged(tmp_path: TmpPath,
                                                                 mode: ServerMode) -> None:
    setup_files(mode)
    path = _yaml_path(tmp_path, mode)
    commented = '# Operator note: kept.\n' + path.read_text()
    path.write_text(commented)

    setup_files(mode)

    assert path.read_text() == commented


@pytest.mark.parametrize('mode', MODES)
def test_setup_completes_a_file_without_leaving_other_files(tmp_path: TmpPath,
                                                            mode: ServerMode) -> None:
    path = _write_yaml(tmp_path, mode, {'host': 'kept-host'})

    setup_files(mode)

    assert yaml.safe_load(path.read_text())['host'] == 'kept-host'
    assert sorted(child.name for child in path.parent.iterdir()) == ['c4gh_config.yml']


@pytest.mark.parametrize('mode', MODES)
def test_setup_completes_the_target_of_a_symbolic_link_and_keeps_the_link(
        tmp_path: TmpPath, mode: ServerMode) -> None:
    target = tmp_path / 'managed' / 'config.yml'
    target.parent.mkdir()
    target.write_text('host: kept-host\n')
    link = _yaml_path(tmp_path, mode)
    link.parent.mkdir()
    link.symlink_to(target)

    setup_files(mode)

    assert link.is_symlink() and link.resolve() == target
    content = yaml.safe_load(target.read_text())
    assert content['host'] == 'kept-host' and 'port' in content


@pytest.mark.parametrize('mode', MODES)
def test_failed_replace_leaves_the_file_and_no_temporary_file(tmp_path: TmpPath,
                                                              monkeypatch: MonkeyPatch,
                                                              mode: ServerMode) -> None:
    path = _write_yaml(tmp_path, mode, {'host': 'kept-host'})
    before = path.read_bytes()

    def failing_replace(source: str, destination: str) -> None:
        raise OSError('no space left')

    monkeypatch.setattr(config.os, 'replace', failing_replace)
    with pytest.raises(OSError):
        setup_files(mode)

    assert path.read_bytes() == before
    assert sorted(child.name for child in path.parent.iterdir()) == ['c4gh_config.yml']


@pytest.mark.parametrize('mode', MODES)
def test_setup_refuses_an_undeclared_key_and_leaves_the_file(tmp_path: TmpPath,
                                                             mode: ServerMode) -> None:
    path = _write_yaml(tmp_path, mode, {'private_key_passphrase': MARKER})
    before = path.read_bytes()

    with pytest.raises(SettingsError) as error:
        setup_files(mode)

    assert 'private_key_passphrase' in str(error.value) and MARKER not in str(error.value)
    assert path.read_bytes() == before


@pytest.mark.parametrize('mode', MODES)
def test_setup_creates_no_headers_directory_and_keeps_an_existing_one(tmp_path: TmpPath,
                                                                      mode: ServerMode) -> None:
    fresh = setup_files(mode)
    assert not (fresh / 'headers').exists()

    earlier = fresh / 'headers' / 'earlier-file'
    earlier.parent.mkdir()
    earlier.write_text('left as it is')
    setup_files(mode)
    assert earlier.read_text() == 'left as it is'


@pytest.mark.parametrize('mode', MODES)
def test_setup_creates_no_key_directories_and_keeps_an_existing_one(tmp_path: TmpPath,
                                                                    mode: ServerMode) -> None:
    # Compute keys and claims are kept in OpenBao; user mode never used compute_keys. User key
    # generation creates the directories of the configured user key paths.
    fresh = setup_files(mode)
    assert not (fresh / 'compute_keys').exists()
    assert not (fresh / 'user_keys').exists()

    earlier = fresh / 'compute_keys' / 'earlier-file'
    earlier.parent.mkdir()
    earlier.write_text('left as it is')
    setup_files(mode)
    assert earlier.read_text() == 'left as it is'


# Unusable files


@pytest.mark.parametrize('make_dotenv', [_unreadable, _not_utf8], ids=['unreadable', 'not-utf8'])
@pytest.mark.parametrize('mode', MODES)
def test_unusable_dotenv_is_named_without_its_content(tmp_path: TmpPath,
                                                      mode: ServerMode,
                                                      make_dotenv) -> None:
    make_dotenv(tmp_path / ENV_FILE)

    message = _load_error(mode)

    assert str((tmp_path / ENV_FILE).resolve()) in message
    assert MARKER not in message


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize(
    'content', [f'host: [{MARKER}\n', f'- {MARKER}\n'], ids=['malformed', 'not-a-mapping'])
def test_unusable_yaml_is_named_without_its_content(tmp_path: TmpPath,
                                                    mode: ServerMode,
                                                    content: str) -> None:
    path = _yaml_path(tmp_path, mode)
    path.parent.mkdir()
    path.write_text(content)

    message = _load_error(mode)

    assert str(path) in message and MARKER not in message


def test_settings_models_are_the_two_modes() -> None:
    assert SETTINGS_MODELS == {ServerMode.USER: UserSettings, ServerMode.COMPUTE: ComputeSettings}
    assert all(setting_variables(mode) for mode in MODES)
