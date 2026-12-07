"""User key pair startup: validate an existing pair, or generate one only with consent.

Fast tests replace the terminal with a scripted one and use real keys and the real inspection
runner. Command-level tests start the real `user` command with mkcert fenced off.
"""

import asyncio
from pathlib import Path
from typing import Annotated, Callable

import crypt4gh.keys
from crypt4gh_recryptor_service.config import ServerMode, UserSettings
from crypt4gh_recryptor_service.crypt import CryptCommandError
from crypt4gh_recryptor_service.secret_sources import (configured_passphrase,
                                                       passphrase_variable,
                                                       Secret)
from crypt4gh_recryptor_service.user_keys import (CONSENT_PROMPT,
                                                  MAX_PASSPHRASE_ATTEMPTS,
                                                  NEW_PAIR_WARNING,
                                                  NEW_PASSPHRASE_PROMPT,
                                                  PASSPHRASE_ADVICE,
                                                  PASSPHRASE_PROMPT,
                                                  prepare_user_keys,
                                                  REPEAT_PASSPHRASE_PROMPT,
                                                  UserKeys,
                                                  UserKeyStartupError)
import crypt4gh_recryptor_service.user_keys as user_keys_module
from nacl.public import PrivateKey
import pytest

from fenced_service import run_service_command, TerminalSession
from key_material import (new_openssh_key,
                          new_rsa_key,
                          write_crypt4gh_private_key,
                          write_crypt4gh_public_key,
                          write_openssh_private_key,
                          write_openssh_public_key)
from scripted_terminal import ScriptedTerminal
from service_settings import as_environment, PLACEHOLDER_KEYCLOAK, remove_variables, user_settings

PASSPHRASE_VARIABLE = passphrase_variable(ServerMode.USER)
# The user command needs its required settings before it reaches the user keys.
USER_ENVIRONMENT = as_environment(ServerMode.USER, PLACEHOLDER_KEYCLOAK)
SECRET = 'non-secret-user-key-passphrase'
WRONG = 'non-secret-wrong-passphrase'


@pytest.fixture(autouse=True)
def clean_environment(tmp_path: Annotated[Path, pytest.fixture],
                      monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    # Also the Crypt4GH library's own variables, such as C4GH_LOG.
    remove_variables(monkeypatch, lambda name: name.upper().startswith('C4GH_'))
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def settings(tmp_path: Annotated[Path, pytest.fixture]) -> UserSettings:
    settings = user_settings(tmp_path / ServerMode.USER.default_working_dir)
    _keys_dir(settings).mkdir(parents=True)
    return settings


def _keys_dir(settings: UserSettings) -> Path:
    return settings.keys.private_key_path.parent


@pytest.fixture
def from_environment(
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> Callable[[str], Secret]:
    def configure(value: str) -> Secret:
        monkeypatch.setenv(PASSPHRASE_VARIABLE, value)
        passphrase = configured_passphrase(ServerMode.USER, None)
        assert passphrase is not None
        return passphrase

    return configure


def _prepare(settings: UserSettings, configured: Secret | None,
             terminal: ScriptedTerminal) -> UserKeys:
    return asyncio.run(prepare_user_keys(settings, configured, terminal))


def _fail_to_prepare(settings: UserSettings, configured: Secret | None,
                     terminal: ScriptedTerminal) -> str:
    with pytest.raises(UserKeyStartupError) as excinfo:
        _prepare(settings, configured, terminal)
    return str(excinfo.value)


def _write_pair(settings: UserSettings, passphrase: str | None) -> PrivateKey:
    key = PrivateKey.generate()
    write_crypt4gh_private_key(settings.keys.private_key_path, key, passphrase)
    write_crypt4gh_public_key(settings.keys.public_key_path, key)
    return key


def _snapshot(settings: UserSettings) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in _keys_dir(settings).iterdir()}


def _assert_unlocks(settings: UserSettings, passphrase: str) -> None:
    private = crypt4gh.keys.get_private_key(settings.keys.private_key_path, lambda: passphrase)
    public = crypt4gh.keys.get_public_key(settings.keys.public_key_path)
    assert bytes(PrivateKey(private).public_key) == public


def _assert_unencrypted(settings: UserSettings) -> None:
    def no_passphrase() -> str:
        raise AssertionError('the new private key is encrypted')

    private = crypt4gh.keys.get_private_key(settings.keys.private_key_path, no_passphrase)
    public = crypt4gh.keys.get_public_key(settings.keys.public_key_path)
    assert bytes(PrivateKey(private).public_key) == public


def _assert_no_secret(*texts: str) -> None:
    for text in texts:
        assert SECRET not in text and WRONG not in text


# An existing encrypted key


def test_encrypted_pair_unlocks_with_the_configured_source_without_a_prompt(
        settings: UserSettings,
        from_environment: Callable[[str], Secret],
        capsys: pytest.CaptureFixture[str]) -> None:
    _write_pair(settings, SECRET)
    terminal = ScriptedTerminal()

    keys = _prepare(settings, from_environment(SECRET), terminal)

    assert keys.passphrase == SECRET
    assert keys.private_key_path == settings.keys.private_key_path
    assert terminal.prompts == ''
    output = capsys.readouterr().out
    assert PASSPHRASE_VARIABLE in output
    _assert_no_secret(output, repr(keys))


def test_encrypted_pair_unlocks_with_the_prompt_on_a_later_attempt(
        settings: UserSettings, capsys: pytest.CaptureFixture[str]) -> None:
    _write_pair(settings, SECRET)
    terminal = ScriptedTerminal(secrets=[WRONG, SECRET])

    keys = _prepare(settings, None, terminal)

    assert keys.passphrase == SECRET
    assert len(terminal.secret_prompts) == 2
    # The retry message goes to the terminal, between the attempts.
    [first, retry, second] = terminal.transcript
    assert first == second == PASSPHRASE_PROMPT
    assert 'could not unlock' in retry.lower()
    output = capsys.readouterr().out
    assert 'Using the private key passphrase from the terminal.' in output
    _assert_no_secret(output, terminal.shown)


def test_prompt_allows_three_attempts_then_fails_without_a_secret(
        settings: UserSettings, capsys: pytest.CaptureFixture[str]) -> None:
    _write_pair(settings, SECRET)
    before = _snapshot(settings)
    terminal = ScriptedTerminal(secrets=[WRONG] * MAX_PASSPHRASE_ATTEMPTS)

    message = _fail_to_prepare(settings, None, terminal)

    assert MAX_PASSPHRASE_ATTEMPTS == 3
    assert len(terminal.secret_prompts) == 3
    assert 'could not unlock' in message.lower()
    _assert_no_secret(message, capsys.readouterr().out)
    assert _snapshot(settings) == before


def test_wrong_configured_passphrase_fails_at_once_without_a_prompt(
        settings: UserSettings,
        from_environment: Callable[[str], Secret],
        capsys: pytest.CaptureFixture[str]) -> None:
    _write_pair(settings, SECRET)
    terminal = ScriptedTerminal()

    message = _fail_to_prepare(settings, from_environment(WRONG), terminal)

    assert terminal.prompts == ''
    assert 'could not unlock' in message.lower() and PASSPHRASE_VARIABLE in message
    _assert_no_secret(message, capsys.readouterr().out)


def test_empty_configured_passphrase_fails_for_an_encrypted_key(
        settings: UserSettings, from_environment: Callable[[str], Secret]) -> None:
    _write_pair(settings, SECRET)
    terminal = ScriptedTerminal()

    message = _fail_to_prepare(settings, from_environment(''), terminal)

    assert terminal.prompts == ''
    assert PASSPHRASE_VARIABLE in message


def test_encrypted_pair_without_a_source_or_terminal_fails_with_guidance(
        settings: UserSettings) -> None:
    _write_pair(settings, SECRET)

    message = _fail_to_prepare(settings, None, ScriptedTerminal(attached=False))

    assert PASSPHRASE_VARIABLE in message and 'terminal' in message


def test_supported_openssh_pair_unlocks_with_the_configured_source(
        settings: UserSettings, from_environment: Callable[[str], Secret]) -> None:
    key = new_openssh_key()
    write_openssh_private_key(settings.keys.private_key_path, key, SECRET)
    write_openssh_public_key(settings.keys.public_key_path, key)

    keys = _prepare(settings, from_environment(SECRET), ScriptedTerminal())

    assert keys.passphrase == SECRET


# An existing unencrypted key


def test_unencrypted_pair_starts_with_a_warning_and_no_prompt(
        settings: UserSettings, capsys: pytest.CaptureFixture[str]) -> None:
    _write_pair(settings, None)
    terminal = ScriptedTerminal()

    keys = _prepare(settings, None, terminal)

    assert keys.passphrase is None
    assert terminal.prompts == ''
    assert 'unencrypted' in capsys.readouterr().out.lower()


def test_unencrypted_pair_reports_a_configured_source_as_not_needed_not_validated(
        settings: UserSettings,
        from_environment: Callable[[str], Secret],
        capsys: pytest.CaptureFixture[str]) -> None:
    _write_pair(settings, None)

    keys = _prepare(settings, from_environment(SECRET), ScriptedTerminal())

    assert keys.passphrase is None
    output = capsys.readouterr().out.lower()
    assert 'unencrypted' in output and 'not needed' in output
    assert 'validated' not in output and 'unlocked' not in output
    _assert_no_secret(output)


# Pairs that cannot be used


@pytest.mark.parametrize('passphrase', [SECRET, None], ids=['encrypted', 'unencrypted'])
def test_mismatched_pair_fails_with_guidance_and_stays_unchanged(settings: UserSettings,
                                                                 from_environment: Callable[[str],
                                                                                            Secret],
                                                                 passphrase: str | None) -> None:
    write_crypt4gh_private_key(settings.keys.private_key_path, PrivateKey.generate(), passphrase)
    write_crypt4gh_public_key(settings.keys.public_key_path, PrivateKey.generate())
    before = _snapshot(settings)

    message = _fail_to_prepare(settings, from_environment(SECRET), ScriptedTerminal())

    assert 'match' in message
    assert str(settings.keys.private_key_path) in message
    assert _snapshot(settings) == before


@pytest.mark.parametrize('missing', ['private', 'public'])
def test_single_missing_file_fails_without_replacing_the_other(settings: UserSettings,
                                                               missing: str) -> None:
    _write_pair(settings, SECRET)
    missing_path = (
        settings.keys.private_key_path if missing == 'private' else settings.keys.public_key_path)
    missing_path.unlink()
    before = _snapshot(settings)

    message = _fail_to_prepare(settings, None, ScriptedTerminal(lines=['yes']))

    assert str(missing_path) in message
    assert _snapshot(settings) == before


def _malformed(settings: UserSettings) -> None:
    write_crypt4gh_public_key(settings.keys.public_key_path, PrivateKey.generate())
    settings.keys.private_key_path.write_text('-----BEGIN CRYPT4GH PRIVATE KEY-----\nbroken\n')


def _unsupported(settings: UserSettings) -> None:
    key = new_rsa_key()
    write_openssh_private_key(settings.keys.private_key_path, key, None)
    write_openssh_public_key(settings.keys.public_key_path, key)


@pytest.mark.parametrize('make_pair', [_malformed, _unsupported], ids=['malformed', 'unsupported'])
def test_unusable_key_fails_with_guidance_and_stays_unchanged(settings: UserSettings,
                                                              make_pair) -> None:
    make_pair(settings)
    before = _snapshot(settings)

    message = _fail_to_prepare(settings, None, ScriptedTerminal())

    assert str(settings.keys.private_key_path) in message
    assert _snapshot(settings) == before


# Generating a new pair (both files missing)


@pytest.mark.parametrize('configured', [True, False], ids=['configured-source', 'no-source'])
def test_generation_without_a_terminal_fails_and_creates_no_file(settings: UserSettings,
                                                                 from_environment: Callable[[str],
                                                                                            Secret],
                                                                 configured: bool) -> None:
    source = from_environment(SECRET) if configured else None

    message = _fail_to_prepare(settings, source, ScriptedTerminal(attached=False))

    assert 'terminal' in message
    assert list(_keys_dir(settings).iterdir()) == []


def test_refused_consent_creates_no_file_and_warns_about_earlier_data(
        settings: UserSettings, capsys: pytest.CaptureFixture[str]) -> None:
    terminal = ScriptedTerminal(lines=['no'])

    _fail_to_prepare(settings, None, terminal)

    # The warning goes to the terminal before the question, also when output is redirected.
    assert NEW_PAIR_WARNING in terminal.transcript
    assert terminal.transcript.index(NEW_PAIR_WARNING) < terminal.transcript.index(CONSENT_PROMPT)
    assert NEW_PAIR_WARNING not in capsys.readouterr().out
    assert terminal.secret_prompts == []
    assert list(_keys_dir(settings).iterdir()) == []


def test_generation_uses_the_configured_source_without_asking_for_a_passphrase(
        settings: UserSettings,
        from_environment: Callable[[str], Secret],
        capsys: pytest.CaptureFixture[str]) -> None:
    terminal = ScriptedTerminal(lines=['yes'])

    keys = _prepare(settings, from_environment(SECRET), terminal)

    assert keys.passphrase == SECRET
    assert terminal.secret_prompts == []
    output = capsys.readouterr().out
    assert PASSPHRASE_VARIABLE in output
    _assert_no_secret(output)
    _assert_unlocks(settings, SECRET)

    again = _prepare(settings, from_environment(SECRET), ScriptedTerminal())
    assert again.passphrase == SECRET


def test_generation_with_an_empty_configured_passphrase_fails_and_creates_no_file(
        settings: UserSettings, from_environment: Callable[[str], Secret]) -> None:
    message = _fail_to_prepare(settings, from_environment(''), ScriptedTerminal(lines=['yes']))

    assert PASSPHRASE_VARIABLE in message
    assert list(_keys_dir(settings).iterdir()) == []


def test_generation_asks_for_the_passphrase_twice_and_advises_a_password_manager(
        settings: UserSettings, capsys: pytest.CaptureFixture[str]) -> None:
    terminal = ScriptedTerminal(lines=['yes'], secrets=[SECRET, SECRET])

    keys = _prepare(settings, None, terminal)

    assert keys.passphrase == SECRET
    assert len(terminal.secret_prompts) == 2
    assert terminal.transcript.index(PASSPHRASE_ADVICE) < terminal.transcript.index(
        NEW_PASSPHRASE_PROMPT)
    _assert_no_secret(capsys.readouterr().out, terminal.shown)
    _assert_unlocks(settings, SECRET)


def test_different_entries_create_no_file(settings: UserSettings) -> None:
    terminal = ScriptedTerminal(lines=['yes'], secrets=[SECRET, WRONG])

    message = _fail_to_prepare(settings, None, terminal)

    _assert_no_secret(message)
    assert list(_keys_dir(settings).iterdir()) == []


def test_explicit_unencrypted_choice_warns_and_creates_an_unencrypted_key(
        settings: UserSettings, capsys: pytest.CaptureFixture[str]) -> None:
    terminal = ScriptedTerminal(lines=['yes', 'yes'], secrets=[''])

    keys = _prepare(settings, None, terminal)

    assert keys.passphrase is None
    assert 'unencrypted' in terminal.shown.lower()
    capsys.readouterr()
    _assert_unencrypted(settings)


def test_empty_entry_without_the_unencrypted_choice_creates_no_file(settings: UserSettings) -> None:
    terminal = ScriptedTerminal(lines=['yes', 'no'], secrets=[''])

    _fail_to_prepare(settings, None, terminal)

    assert list(_keys_dir(settings).iterdir()) == []


def test_failed_generation_removes_only_the_files_it_created(
        settings: UserSettings,
        from_environment: Callable[[str], Secret],
        monkeypatch: pytest.MonkeyPatch) -> None:
    unrelated = _keys_dir(settings) / 'unrelated'
    unrelated.write_text('kept')

    async def fail_after_the_private_key(private_key_path: Path, *args: object,
                                         **kwargs: object) -> None:
        private_key_path.write_text('partial')
        raise CryptCommandError('generate-keypair', 1)

    monkeypatch.setattr(user_keys_module, 'crypt4gh_generate_keypair', fail_after_the_private_key)

    _fail_to_prepare(settings, from_environment(SECRET), ScriptedTerminal(lines=['yes']))

    assert sorted(path.name for path in _keys_dir(settings).iterdir()) == ['unrelated']
    assert unrelated.read_text() == 'kept'


# The real user command


def _user_key_paths(cwd: Path) -> tuple[Path, Path]:
    keys = cwd / 'c4gh_recryptor_user' / 'user_keys'
    return keys / 'user_key.priv', keys / 'user_key.pub'


def test_command_without_a_terminal_does_not_read_a_pipe_with_text(tmp_path: Path) -> None:
    exit_code, output = run_service_command('user',
                                            tmp_path,
                                            USER_ENVIRONMENT,
                                            stdin_text=f'yes\n{SECRET}\n{SECRET}\n')

    assert exit_code != 0
    assert 'terminal' in output
    assert SECRET not in output
    assert not any(path.exists() for path in _user_key_paths(tmp_path))


def test_command_with_redirected_output_shows_the_warning_at_the_terminal(tmp_path: Path) -> None:
    log = tmp_path / 'service.log'
    session = TerminalSession('user', tmp_path, USER_ENVIRONMENT, output=log)
    try:
        session.expect('cannot decrypt')
        session.expect(CONSENT_PROMPT)
        session.send('no')
        assert session.finish() != 0
    finally:
        session.close()

    assert 'cannot decrypt' not in log.read_text()
    assert not any(path.exists() for path in _user_key_paths(tmp_path))


def test_command_generates_an_encrypted_pair_through_a_real_terminal(tmp_path: Path) -> None:
    session = TerminalSession('user', tmp_path, USER_ENVIRONMENT)
    try:
        session.expect('cannot decrypt')
        session.expect(CONSENT_PROMPT)
        session.send('yes')
        # The service turns off echo before it shows a passphrase prompt.
        session.expect(NEW_PASSPHRASE_PROMPT)
        session.send(SECRET)
        session.expect(REPEAT_PASSPHRASE_PROMPT)
        session.send(SECRET)
        # Key validation comes before TLS setup. Without certificates, the fenced mkcert stops
        # the command there.
        assert session.finish() != 0
    finally:
        session.close()

    assert SECRET not in session.output, 'the terminal echoed the passphrase'
    private_key, public_key = _user_key_paths(tmp_path)
    private = crypt4gh.keys.get_private_key(private_key, lambda: SECRET)
    assert bytes(PrivateKey(private).public_key) == crypt4gh.keys.get_public_key(public_key)
