"""Passphrase sources and the rejection of passphrases stored in YAML or .env, in both modes.

Command-level tests start the real `user` and `compute` commands in a fresh working directory,
with mkcert fenced off. They stop before any network or TLS work, because startup must fail
before it reaches it.
"""

import os
from pathlib import Path
from typing import Annotated

from crypt4gh_recryptor_service.config import ComputeSettings, ServerMode, UserSettings
from crypt4gh_recryptor_service.legacy_secrets import LegacySecretError, reject_legacy_passphrases
from crypt4gh_recryptor_service.passphrase import (configured_passphrase,
                                                   get_private_key_passphrase,
                                                   PassphraseSource,
                                                   PassphraseSourceError,
                                                   require_compute_passphrase)
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
import pytest
import yaml

from fenced_service import run_service_command, TerminalSession

PASSPHRASE_VARIABLE = 'C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE'
PASSPHRASE_FILE_VARIABLE = 'C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE_FILE'
SECRET = 'non-secret-legacy-passphrase-marker'
KNOWN_DEFAULT = ('Override me using C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE as '
                 'environment variable or in .env!')
MODES = [ServerMode.USER, ServerMode.COMPUTE]


@pytest.fixture(autouse=True)
def clean_environment(tmp_path: Annotated[Path, pytest.fixture],
                      monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    for name in [name for name in os.environ if name.startswith('C4GH_RECRYPTOR_')]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


# Source selection


def test_environment_variable_comes_before_the_passphrase_file(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    passphrase_file = tmp_path / 'passphrase'
    passphrase_file.write_text('from-file')
    monkeypatch.setenv(PASSPHRASE_VARIABLE, 'from-environment')

    passphrase = configured_passphrase(str(passphrase_file))

    assert passphrase is not None
    assert passphrase.value == 'from-environment'
    assert passphrase.source is PassphraseSource.ENVIRONMENT


def test_passphrase_file_is_used_without_the_environment_variable(
        tmp_path: Annotated[Path, pytest.fixture]) -> None:
    passphrase_file = tmp_path / 'passphrase'
    passphrase_file.write_text('from-file')

    passphrase = configured_passphrase(str(passphrase_file))

    assert passphrase is not None
    assert passphrase.value == 'from-file'
    assert passphrase.source is PassphraseSource.FILE


def test_empty_environment_variable_is_a_configured_source(
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, '')

    passphrase = configured_passphrase('')

    assert passphrase is not None
    assert passphrase.value == ''
    assert passphrase.source is PassphraseSource.ENVIRONMENT


@pytest.mark.parametrize('value', ['from-environment', ''])
def test_environment_variable_is_removed_after_it_is_read(
        value: str, monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, value)

    passphrase = configured_passphrase('')

    assert passphrase is not None
    assert passphrase.value == value
    assert PASSPHRASE_VARIABLE not in os.environ


def test_compute_entry_point_removes_the_environment_variable(
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, 'from-environment')

    passphrase = require_compute_passphrase('')

    assert passphrase.value == 'from-environment'
    assert PASSPHRASE_VARIABLE not in os.environ


def _empty_environment_variable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, '')
    return ''


def _empty_passphrase_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    passphrase_file = tmp_path / 'passphrase'
    passphrase_file.write_text('\n')
    return str(passphrase_file)


@pytest.mark.parametrize(
    'configure', [_empty_environment_variable, _empty_passphrase_file], ids=['environment', 'file'])
def test_compute_refuses_an_empty_passphrase(tmp_path: Annotated[Path, pytest.fixture],
                                             monkeypatch: Annotated[pytest.MonkeyPatch,
                                                                    pytest.fixture],
                                             configure) -> None:
    passphrase_file = configure(monkeypatch, tmp_path)

    with pytest.raises(PassphraseSourceError) as excinfo:
        require_compute_passphrase(passphrase_file)

    assert 'empty' in str(excinfo.value)


@pytest.mark.parametrize('name',
                         [PASSPHRASE_VARIABLE.lower(), 'C4gh_Recryptor_Private_Key_Passphrase'])
def test_passphrase_variable_with_other_case_fails_with_guidance_and_is_removed(
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture], name: str) -> None:
    # Earlier versions read the variable without regard to case. Ignoring it would be silent.
    monkeypatch.setenv(name, SECRET)

    with pytest.raises(PassphraseSourceError) as excinfo:
        configured_passphrase('')

    message = str(excinfo.value)
    assert name in message and PASSPHRASE_VARIABLE in message
    assert SECRET not in message
    assert name not in os.environ


def test_no_configured_source_gives_no_passphrase() -> None:
    assert configured_passphrase('') is None


def test_compute_requires_a_configured_source_with_guidance() -> None:
    with pytest.raises(PassphraseSourceError) as excinfo:
        require_compute_passphrase('')
    assert PASSPHRASE_VARIABLE in str(excinfo.value)
    assert PASSPHRASE_FILE_VARIABLE in str(excinfo.value)


FILE_CONTENTS = [
    (b'secret\n', 'secret'),
    (b'secret\r\n', 'secret'),
    (b'secret', 'secret'),
    (b'secret\n\n', 'secret\n'),
    (b'secret\r\n\r\n', 'secret\r\n'),
    (b'secret\r', 'secret\r'),
    (b' sec ret\t\n', ' sec ret\t'),
    ('pässwörd\n'.encode(), 'pässwörd'),
    (b'', ''),
]


@pytest.mark.parametrize(('content', 'expected'), FILE_CONTENTS)
def test_passphrase_file_is_utf8_with_at_most_one_final_line_break_removed(
        tmp_path: Annotated[Path, pytest.fixture], content: bytes, expected: str) -> None:
    passphrase_file = tmp_path / 'passphrase'
    passphrase_file.write_bytes(content)

    passphrase = configured_passphrase(str(passphrase_file))

    assert passphrase is not None and passphrase.value == expected


def _invalid_utf8(path: Path) -> None:
    path.write_bytes(b'non-secret-\xff-marker\n')


def _missing(path: Path) -> None:
    pass


def _unreadable(path: Path) -> None:
    path.write_text(SECRET)
    path.chmod(0)


def _directory(path: Path) -> None:
    path.mkdir()


@pytest.mark.parametrize(
    'make_file', [_invalid_utf8, _missing, _unreadable, _directory],
    ids=['invalid-utf8', 'missing', 'unreadable', 'directory'])
def test_unusable_passphrase_file_fails_without_revealing_its_content(
        tmp_path: Annotated[Path, pytest.fixture], make_file) -> None:
    passphrase_file = tmp_path / 'passphrase'
    make_file(passphrase_file)

    with pytest.raises(PassphraseSourceError) as excinfo:
        configured_passphrase(str(passphrase_file))

    assert str(passphrase_file) in str(excinfo.value)
    assert 'non-secret-' not in str(excinfo.value)
    assert SECRET not in str(excinfo.value)


def test_passphrase_is_hidden_in_its_representation_and_report(
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, SECRET)

    passphrase = configured_passphrase('')

    assert passphrase is not None
    assert SECRET not in repr(passphrase) and SECRET not in str(passphrase)
    assert PASSPHRASE_VARIABLE in passphrase.report()
    assert SECRET not in passphrase.report()


def test_an_app_without_a_startup_passphrase_names_the_cause() -> None:
    # For example user:app served directly by uvicorn, without the service command.
    app = FastAPI()

    @app.get('/needs-passphrase')
    async def needs_passphrase(
            passphrase: Annotated[str | None, Depends(get_private_key_passphrase)]) -> None:
        pass

    with pytest.raises(RuntimeError) as excinfo:
        TestClient(app).get('/needs-passphrase')

    assert 'crypt4gh-recryptor-service' in str(excinfo.value)


def test_passphrase_variable_in_dotenv_is_not_a_source(
        tmp_path: Annotated[Path, pytest.fixture]) -> None:
    (tmp_path / '.env').write_text(f'{PASSPHRASE_VARIABLE}={SECRET}\n')
    assert configured_passphrase('') is None


# Legacy passphrases in YAML and .env


def _yaml_path(root: Path, mode: ServerMode) -> Path:
    return root / f'c4gh_recryptor_{mode.value}' / 'c4gh_config.yml'


def _write_yaml(root: Path, mode: ServerMode, config: dict[str, str]) -> Path:
    path = _yaml_path(root, mode)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(config))
    return path


@pytest.mark.parametrize('value', [SECRET, KNOWN_DEFAULT, ''], ids=['chosen', 'default', 'empty'])
@pytest.mark.parametrize('mode', MODES)
def test_yaml_passphrase_is_rejected_without_revealing_or_changing_it(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        mode: ServerMode,
        value: str) -> None:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, 'environment-overrides-are-no-excuse')
    path = _write_yaml(tmp_path, mode, {'private_key_passphrase': value, 'port': '1234'})
    before = path.read_bytes()

    with pytest.raises(LegacySecretError) as excinfo:
        reject_legacy_passphrases(mode)

    message = str(excinfo.value)
    assert 'private_key_passphrase' in message and str(path) in message
    assert SECRET not in message and KNOWN_DEFAULT not in message
    assert path.read_bytes() == before


@pytest.mark.parametrize('name', [PASSPHRASE_VARIABLE, PASSPHRASE_VARIABLE.lower()])
@pytest.mark.parametrize('mode', MODES)
def test_dotenv_passphrase_is_rejected_without_revealing_or_changing_it(
        tmp_path: Annotated[Path, pytest.fixture], mode: ServerMode, name: str) -> None:
    dotenv = tmp_path / '.env'
    dotenv.write_text(f'C4GH_RECRYPTOR_DEV_MODE=true\n{name}={SECRET}\n')
    before = dotenv.read_bytes()

    with pytest.raises(LegacySecretError) as excinfo:
        reject_legacy_passphrases(mode)

    message = str(excinfo.value)
    assert '.env' in message and PASSPHRASE_VARIABLE in message
    assert SECRET not in message
    assert dotenv.read_bytes() == before


def _unreadable_dotenv(path: Path) -> None:
    path.write_text(f'{PASSPHRASE_VARIABLE}={SECRET}\n')
    path.chmod(0)


def _non_utf8_dotenv(path: Path) -> None:
    path.write_bytes(f'{PASSPHRASE_VARIABLE}={SECRET}\xff\n'.encode('latin-1'))


@pytest.mark.parametrize(
    'make_dotenv', [_unreadable_dotenv, _non_utf8_dotenv], ids=['unreadable', 'not-utf8'])
@pytest.mark.parametrize('mode', MODES)
def test_unusable_dotenv_is_rejected_with_guidance_without_revealing_it(
        tmp_path: Annotated[Path, pytest.fixture], mode: ServerMode, make_dotenv) -> None:
    dotenv = tmp_path / '.env'
    make_dotenv(dotenv)

    with pytest.raises(LegacySecretError) as excinfo:
        reject_legacy_passphrases(mode)

    assert str(dotenv.resolve()) in str(excinfo.value)
    assert SECRET not in str(excinfo.value)


@pytest.mark.parametrize('mode', MODES)
def test_malformed_yaml_is_rejected_without_revealing_its_content(
        tmp_path: Annotated[Path, pytest.fixture], mode: ServerMode) -> None:
    path = _yaml_path(tmp_path, mode)
    path.parent.mkdir(parents=True)
    path.write_text(f'private_key_passphrase: [{SECRET}\n')

    with pytest.raises(LegacySecretError) as excinfo:
        reject_legacy_passphrases(mode)

    assert SECRET not in str(excinfo.value)


@pytest.mark.parametrize('mode', MODES)
def test_configuration_without_a_stored_passphrase_is_accepted(tmp_path: Annotated[Path,
                                                                                   pytest.fixture],
                                                               mode: ServerMode) -> None:
    reject_legacy_passphrases(mode)

    _write_yaml(tmp_path, mode, {'private_key_passphrase_file': '/run/secrets/passphrase'})
    (tmp_path / '.env').write_text('C4GH_RECRYPTOR_DEV_MODE=true\n')
    reject_legacy_passphrases(mode)


SETTINGS_CLASSES = {ServerMode.USER: UserSettings, ServerMode.COMPUTE: ComputeSettings}


@pytest.mark.parametrize('stored_in', ['yaml', 'dotenv'])
@pytest.mark.parametrize('mode', MODES)
def test_settings_load_with_a_stored_passphrase_names_the_file_without_revealing_it(
        tmp_path: Annotated[Path, pytest.fixture], mode: ServerMode, stored_in: str) -> None:
    # Code that loads settings directly, such as an import of the user app, must give the same
    # guidance as the commands, not a validation error that does not name the file.
    if stored_in == 'yaml':
        stored = _write_yaml(tmp_path, mode, {'private_key_passphrase': SECRET})
    else:
        stored = tmp_path / '.env'
        stored.write_text(f'{PASSPHRASE_VARIABLE}={SECRET}\n')

    with pytest.raises(LegacySecretError) as excinfo:
        SETTINGS_CLASSES[mode]()

    message = str(excinfo.value)
    assert str(stored.resolve()) in message
    assert 'Remove' in message
    assert SECRET not in message


@pytest.mark.parametrize('mode', MODES)
def test_settings_accept_the_mode_as_its_string_value(mode: ServerMode) -> None:
    settings = SETTINGS_CLASSES[mode](server_mode=mode.value)

    assert settings.server_mode == mode.value


# The real commands


@pytest.mark.parametrize('mode', MODES)
def test_command_with_yaml_passphrase_stops_before_rewriting_or_revealing_it(
        tmp_path: Annotated[Path, pytest.fixture], mode: ServerMode) -> None:
    path = _write_yaml(tmp_path, mode, {'private_key_passphrase': SECRET})
    before = path.read_bytes()

    exit_code, output = run_service_command(mode.value,
                                            tmp_path, {PASSPHRASE_VARIABLE: 'from-environment'})

    assert exit_code != 0
    assert 'private_key_passphrase' in output
    assert SECRET not in output
    assert path.read_bytes() == before


@pytest.mark.parametrize('mode', MODES)
def test_command_with_dotenv_passphrase_stops_without_revealing_it(
        tmp_path: Annotated[Path, pytest.fixture], mode: ServerMode) -> None:
    (tmp_path / '.env').write_text(f'{PASSPHRASE_VARIABLE}={SECRET}\n')

    exit_code, output = run_service_command(mode.value, tmp_path, {})

    assert exit_code != 0
    assert '.env' in output
    assert SECRET not in output
    assert not _yaml_path(tmp_path, mode).exists()


def test_compute_command_with_an_empty_passphrase_stops_before_tls_setup(
        tmp_path: Annotated[Path, pytest.fixture]) -> None:
    exit_code, output = run_service_command(ServerMode.COMPUTE.value,
                                            tmp_path, {PASSPHRASE_VARIABLE: ''})

    assert exit_code != 0
    assert 'empty' in output and PASSPHRASE_VARIABLE in output
    assert 'mkcert must not run' not in output


def test_compute_command_never_prompts_and_needs_an_unattended_source(
        tmp_path: Annotated[Path, pytest.fixture]) -> None:
    session = TerminalSession(ServerMode.COMPUTE.value, tmp_path, {})
    try:
        exit_code = session.finish()
    finally:
        session.close()
    output = session.output

    assert exit_code != 0
    assert PASSPHRASE_VARIABLE in output and PASSPHRASE_FILE_VARIABLE in output
