"""Check the real Crypt4GH subprocess boundary with non-secret markers."""

import asyncio
import os
from pathlib import Path
import sys
import tempfile
import traceback
from typing import Annotated, Any

import crypt4gh.keys
from crypt4gh_recryptor_service.crypt import crypt4gh_generate_keypair, crypt4gh_recrypt_header
from crypt4gh_recryptor_service.secret_sources import passphrase_variables
from nacl.public import PrivateKey
import pytest

from crypt4gh_debug_log import debug_log_config, secrets_in
from crypt4gh_test_data import public_key_pem, readable_session_keys, sealed_header

MARKER = 'non-secret-passphrase-marker'


def _observe_exec(
        monkeypatch: pytest.MonkeyPatch) -> list[tuple[tuple[Any, ...], dict[str, str] | None]]:
    original = asyncio.create_subprocess_exec
    observed: list[tuple[tuple[Any, ...], dict[str, str] | None]] = []

    async def observe(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        observed.append((args, kwargs.get('env')))
        return await original(*args, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', observe)
    for variable in passphrase_variables():
        monkeypatch.setenv(variable, MARKER)
    # A copy of the passphrase under another name must not reach the child either.
    monkeypatch.setenv('TEST_COPY_OF_PASSPHRASE', MARKER)
    monkeypatch.setenv('PATH', f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}")
    return observed


def _assert_private_exec(observed: list[tuple[tuple[Any, ...], dict[str, str] | None]],
                         output: str) -> None:
    assert MARKER not in output
    assert observed, 'the operation must use a real subprocess without a shell'
    for args, environment in observed:
        assert MARKER not in repr(args)
        assert environment is not None
        assert MARKER not in environment.values()
        assert not passphrase_variables() & set(environment)


def test_key_generation_keeps_passphrase_out_of_process_and_diagnostics(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capsys: Annotated[pytest.CaptureFixture[str], pytest.fixture]) -> None:
    observed = _observe_exec(monkeypatch)
    private_path = tmp_path / 'compute.priv'
    public_path = tmp_path / 'compute.pub'

    asyncio.run(crypt4gh_generate_keypair(private_path, public_path, MARKER, 'test', verbose=True))

    captured = capsys.readouterr()
    _assert_private_exec(observed, captured.out + captured.err)
    assert private_path.is_file() and public_path.is_file()
    crypt4gh.keys.get_private_key(private_path, lambda: MARKER)
    assert all(
        MARKER.encode() not in path.read_bytes() for path in tmp_path.rglob('*') if path.is_file())


def test_key_generation_does_not_apply_an_inherited_crypt4gh_logging_configuration(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capfd: Annotated[pytest.CaptureFixture[str], pytest.fixture]) -> None:
    config, log_file = debug_log_config(tmp_path)
    monkeypatch.setenv('C4GH_LOG', str(config))
    private_path = tmp_path / 'compute.priv'
    public_path = tmp_path / 'compute.pub'

    asyncio.run(crypt4gh_generate_keypair(private_path, public_path, MARKER, 'test', verbose=True))

    private_hex = crypt4gh.keys.get_private_key(private_path, lambda: MARKER).hex()
    captured = capfd.readouterr()
    secrets = [MARKER, private_hex, private_hex.upper()]
    assert not secrets_in(captured.out + captured.err, secrets)
    assert not log_file.exists() or not secrets_in(log_file.read_text(), secrets)


def test_recryption_keeps_passphrase_private_and_produces_usable_header(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capsys: Annotated[pytest.CaptureFixture[str], pytest.fixture]) -> None:
    observed = _observe_exec(monkeypatch)
    private_path = tmp_path / 'compute.priv'
    public_path = tmp_path / 'compute.pub'
    asyncio.run(crypt4gh_generate_keypair(private_path, public_path, MARKER, 'test'))
    observed.clear()
    capsys.readouterr()

    recipient = PrivateKey.generate()
    recipient_path = tmp_path / 'recipient.pub'
    recipient_path.write_text(public_key_pem(recipient))
    session_key = os.urandom(32)
    compute_public = crypt4gh.keys.get_public_key(public_path)
    input_header = sealed_header(compute_public, session_key)

    output_header = asyncio.run(
        crypt4gh_recrypt_header(
            input_header, private_path, recipient_path, decryption_passphrase=MARKER, verbose=True))

    captured = capsys.readouterr()
    _assert_private_exec(observed, captured.out + captured.err)
    assert readable_session_keys(output_header, recipient) == [session_key]
    assert all(
        MARKER.encode() not in path.read_bytes() for path in tmp_path.rglob('*') if path.is_file())


def test_recryption_does_not_allocate_an_unreserved_output_path(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    private_path = tmp_path / 'compute.priv'
    public_path = tmp_path / 'compute.pub'
    asyncio.run(crypt4gh_generate_keypair(private_path, public_path, MARKER, 'test'))
    recipient = PrivateKey.generate()
    recipient_path = tmp_path / 'recipient.pub'
    recipient_path.write_text(public_key_pem(recipient))
    session_key = os.urandom(32)
    input_header = sealed_header(crypt4gh.keys.get_public_key(public_path), session_key)

    def reject_unreserved_path(*args: object, **kwargs: object) -> str:
        raise AssertionError('unreserved temporary output path')

    monkeypatch.setattr(tempfile, 'mktemp', reject_unreserved_path)
    output = asyncio.run(
        crypt4gh_recrypt_header(
            input_header, private_path, recipient_path, decryption_passphrase=MARKER))
    assert readable_session_keys(output, recipient) == [session_key]


def test_a_short_passphrase_does_not_remove_unrelated_variables(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    # The passphrase is part of PATH. Only a value that equals the passphrase is withheld.
    observed = _observe_exec(monkeypatch)
    short = os.sep
    assert short in os.environ['PATH']
    private_path = tmp_path / 'key.priv'

    asyncio.run(crypt4gh_generate_keypair(private_path, tmp_path / 'key.pub', short, 'test'))

    [(_args, environment)] = observed
    assert environment is not None and environment['PATH'] == os.environ['PATH']
    crypt4gh.keys.get_private_key(private_path, lambda: short)


def test_runner_failure_reports_status_without_child_output_or_passphrase(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capsys: Annotated[pytest.CaptureFixture[str], pytest.fixture]) -> None:
    original = asyncio.create_subprocess_exec
    for variable in passphrase_variables():
        monkeypatch.setenv(variable, MARKER)

    # A real child is controlled only to force a known failure and hostile output.
    async def failing_child(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        script = ('import json,os,sys; secret=json.load(sys.stdin)["passphrase"]; '
                  'leaked=any(secret in value for value in [*sys.argv,*os.environ.values()]); '
                  'print(secret); print(secret, file=sys.stderr); sys.exit(8 if leaked else 7)')
        return await original(sys.executable, '-c', script, *args[1:], **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', failing_child)
    with pytest.raises(RuntimeError) as excinfo:
        asyncio.run(
            crypt4gh_generate_keypair(
                tmp_path / 'key.priv', tmp_path / 'key.pub', MARKER, 'test', verbose=True))

    captured = capsys.readouterr()
    rendered = ''.join(traceback.format_exception(excinfo.value)) + captured.out + captured.err
    assert MARKER not in rendered
    assert 'generate-keypair' in rendered
    assert 'exit status 7' in str(excinfo.value)
