"""Inspect real user key pairs through the private Crypt4GH runner.

The runner, the Crypt4GH library and the key files are real. Key files are written with the
library's own encoder (Crypt4GH) or with `cryptography` (OpenSSH), not with the service code.
"""

import asyncio
import os
from pathlib import Path
import sys
from typing import Annotated, Any, Callable, NamedTuple

import crypt4gh.keys
from crypt4gh_recryptor_service.crypt import (crypt4gh_inspect_key_material,
                                              crypt4gh_inspect_keypair,
                                              CryptCommandError,
                                              KeypairStatus)
from crypt4gh_recryptor_service.key_text import KeypairMaterial
from nacl.public import PrivateKey
import pytest

from crypt4gh_debug_log import debug_log_config, secrets_in
from key_material import (new_openssh_key,
                          new_rsa_key,
                          openssh_x25519_public_key,
                          write_crypt4gh_private_key,
                          write_crypt4gh_public_key,
                          write_openssh_private_key,
                          write_openssh_public_key,
                          write_raw_crypt4gh_public_key)

PASSPHRASE = 'non-secret-key-inspection-passphrase'
WRONG_PASSPHRASE = 'non-secret-wrong-passphrase'


class KeyFiles(NamedTuple):
    private: Path
    public: Path


# Each writer creates a matching pair: (private format, public format).
PairWriter = Callable[[Path, str | None], KeyFiles]


def _crypt4gh_pair(directory: Path, passphrase: str | None) -> KeyFiles:
    key = PrivateKey.generate()
    files = KeyFiles(directory / 'user.priv', directory / 'user.pub')
    write_crypt4gh_private_key(files.private, key, passphrase)
    write_crypt4gh_public_key(files.public, key)
    return files


def _openssh_pair(directory: Path, passphrase: str | None) -> KeyFiles:
    key = new_openssh_key()
    files = KeyFiles(directory / 'id_ed25519', directory / 'id_ed25519.pub')
    write_openssh_private_key(files.private, key, passphrase)
    write_openssh_public_key(files.public, key)
    return files


def _openssh_private_crypt4gh_public(directory: Path, passphrase: str | None) -> KeyFiles:
    key = new_openssh_key()
    files = KeyFiles(directory / 'id_ed25519', directory / 'user.pub')
    write_openssh_private_key(files.private, key, passphrase)
    write_raw_crypt4gh_public_key(files.public, openssh_x25519_public_key(key))
    return files


# A Crypt4GH (X25519) private key has no OpenSSH (Ed25519) public counterpart,
# so that combination only appears in the mismatch cases.
MATCHING_PAIRS = {
    'crypt4gh-private/crypt4gh-public': _crypt4gh_pair,
    'openssh-private/openssh-public': _openssh_pair,
    'openssh-private/crypt4gh-public': _openssh_private_crypt4gh_public,
}


def _inspect(files: KeyFiles, passphrase: str | None) -> KeypairStatus:
    return asyncio.run(crypt4gh_inspect_keypair(files.private, files.public, passphrase))


@pytest.mark.parametrize('write_pair', MATCHING_PAIRS.values(), ids=MATCHING_PAIRS.keys())
def test_encrypted_matching_pair_unlocks_with_the_correct_passphrase(
        tmp_path: Annotated[Path, pytest.fixture], write_pair: PairWriter) -> None:
    files = write_pair(tmp_path, PASSPHRASE)
    assert _inspect(files, PASSPHRASE) is KeypairStatus.UNLOCKED_MATCHING


@pytest.mark.parametrize('write_pair', MATCHING_PAIRS.values(), ids=MATCHING_PAIRS.keys())
def test_encrypted_key_without_a_passphrase_reports_that_one_is_required(
        tmp_path: Annotated[Path, pytest.fixture], write_pair: PairWriter) -> None:
    files = write_pair(tmp_path, PASSPHRASE)
    assert _inspect(files, None) is KeypairStatus.PASSPHRASE_REQUIRED
    assert _inspect(files, '') is KeypairStatus.PASSPHRASE_REQUIRED


@pytest.mark.parametrize('write_pair', MATCHING_PAIRS.values(), ids=MATCHING_PAIRS.keys())
def test_encrypted_key_with_a_wrong_passphrase_cannot_be_unlocked(
        tmp_path: Annotated[Path, pytest.fixture], write_pair: PairWriter) -> None:
    files = write_pair(tmp_path, PASSPHRASE)
    assert _inspect(files, WRONG_PASSPHRASE) is KeypairStatus.COULD_NOT_UNLOCK


@pytest.mark.parametrize('passphrase', [None, PASSPHRASE])
@pytest.mark.parametrize('write_pair', MATCHING_PAIRS.values(), ids=MATCHING_PAIRS.keys())
def test_unencrypted_key_never_uses_a_passphrase(tmp_path: Annotated[Path, pytest.fixture],
                                                 write_pair: PairWriter,
                                                 passphrase: str | None) -> None:
    files = write_pair(tmp_path, None)
    assert _inspect(files, passphrase) is KeypairStatus.UNENCRYPTED_MATCHING


def _other_crypt4gh_public(directory: Path) -> Path:
    path = directory / 'other.pub'
    write_crypt4gh_public_key(path, PrivateKey.generate())
    return path


def _other_openssh_public(directory: Path) -> Path:
    path = directory / 'other_ed25519.pub'
    write_openssh_public_key(path, new_openssh_key())
    return path


@pytest.mark.parametrize('encrypted', [True, False], ids=['encrypted', 'unencrypted'])
@pytest.mark.parametrize('write_pair', [_crypt4gh_pair, _openssh_pair], ids=['crypt4gh', 'openssh'])
@pytest.mark.parametrize(
    'other_public', [_other_crypt4gh_public, _other_openssh_public],
    ids=['crypt4gh-public', 'openssh-public'])
def test_mismatched_public_key_is_reported_for_every_format_combination(
        tmp_path: Annotated[Path, pytest.fixture],
        write_pair: PairWriter,
        other_public: Callable[[Path], Path],
        encrypted: bool) -> None:
    files = write_pair(tmp_path, PASSPHRASE if encrypted else None)
    mismatched = KeyFiles(files.private, other_public(tmp_path))
    assert _inspect(mismatched, PASSPHRASE) is KeypairStatus.MISMATCHED


def _garbage(path: Path) -> None:
    path.write_text('not a key\n')


def _empty(path: Path) -> None:
    path.write_bytes(b'')


def _truncated_crypt4gh_private(path: Path) -> None:
    write_crypt4gh_private_key(path, PrivateKey.generate(), None)
    lines = path.read_text().splitlines()
    path.write_text(f'{lines[0]}\n{lines[1][:20]}\n{lines[2]}\n')


def _rsa_openssh_private(path: Path) -> None:
    write_openssh_private_key(path, new_rsa_key(), None)


def _unreadable(path: Path) -> None:
    write_crypt4gh_private_key(path, PrivateKey.generate(), None)
    path.chmod(0)


def _missing(path: Path) -> None:
    pass


BROKEN_PRIVATE_KEYS = {
    'garbage': _garbage,
    'empty': _empty,
    'truncated-crypt4gh': _truncated_crypt4gh_private,
    'unsupported-rsa-openssh': _rsa_openssh_private,
    'unreadable': _unreadable,
    'missing': _missing,
}


@pytest.mark.parametrize('passphrase', [None, PASSPHRASE])
@pytest.mark.parametrize('break_key', BROKEN_PRIVATE_KEYS.values(), ids=BROKEN_PRIVATE_KEYS.keys())
def test_broken_private_key_is_unusable_and_never_reported_as_unencrypted(
        tmp_path: Annotated[Path, pytest.fixture],
        break_key: Callable[[Path], None],
        passphrase: str | None) -> None:
    files = _crypt4gh_pair(tmp_path, None)
    files.private.unlink()
    break_key(files.private)
    assert _inspect(files, passphrase) is KeypairStatus.UNUSABLE


def _short_crypt4gh_public(path: Path) -> None:
    write_raw_crypt4gh_public_key(path, os.urandom(16))


def _rsa_openssh_public(path: Path) -> None:
    write_openssh_public_key(path, new_rsa_key())


BROKEN_PUBLIC_KEYS = {
    'garbage': _garbage,
    'empty': _empty,
    'wrong-length-crypt4gh': _short_crypt4gh_public,
    'unsupported-rsa-openssh': _rsa_openssh_public,
    'unreadable': _unreadable,
    'missing': _missing,
}


@pytest.mark.parametrize('break_key', BROKEN_PUBLIC_KEYS.values(), ids=BROKEN_PUBLIC_KEYS.keys())
def test_broken_public_key_is_unusable(tmp_path: Annotated[Path, pytest.fixture],
                                       break_key: Callable[[Path], None]) -> None:
    files = _crypt4gh_pair(tmp_path, PASSPHRASE)
    files.public.unlink()
    break_key(files.public)
    assert _inspect(files, PASSPHRASE) is KeypairStatus.UNUSABLE


def test_unexpected_runner_exit_is_a_command_error(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    original = asyncio.create_subprocess_exec

    # A real child is controlled only to force an exit status the runner never uses.
    async def crashing_child(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        return await original(sys.executable, '-c', 'import sys; sys.exit(1)', **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', crashing_child)
    files = _crypt4gh_pair(tmp_path, PASSPHRASE)
    with pytest.raises(CryptCommandError) as excinfo:
        _inspect(files, PASSPHRASE)
    assert PASSPHRASE not in str(excinfo.value)


def test_unexpected_runner_exit_for_key_material_is_a_command_error(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    original = asyncio.create_subprocess_exec

    # A real child is controlled only to force an exit status the runner never uses.
    async def crashing_child(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        return await original(sys.executable, '-c', 'import sys; sys.exit(1)', **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', crashing_child)
    files = _crypt4gh_pair(tmp_path, PASSPHRASE)
    material = KeypairMaterial(
        public_key=files.public.read_text(), private_key=files.private.read_text())
    with pytest.raises(CryptCommandError) as excinfo:
        asyncio.run(crypt4gh_inspect_key_material(material, PASSPHRASE))
    assert excinfo.value.exit_code == 1 and PASSPHRASE not in str(excinfo.value)


# Secrecy: the locked library logs private key material at debug level, and its key
# generation command applies a logging configuration named by C4GH_LOG.


def _observe_exec(
        monkeypatch: pytest.MonkeyPatch) -> list[tuple[tuple[Any, ...], dict[str, str] | None]]:
    original = asyncio.create_subprocess_exec
    observed: list[tuple[tuple[Any, ...], dict[str, str] | None]] = []

    async def observe(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        observed.append((args, kwargs.get('env')))
        return await original(*args, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', observe)
    return observed


def test_inspection_keeps_passphrase_and_key_material_private(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capfd: Annotated[pytest.CaptureFixture[str], pytest.fixture]) -> None:
    config, log_file = debug_log_config(tmp_path)
    monkeypatch.setenv('C4GH_LOG', str(config))
    files = _crypt4gh_pair(tmp_path, PASSPHRASE)
    private_hex = crypt4gh.keys.get_private_key(files.private, lambda: PASSPHRASE).hex()
    observed = _observe_exec(monkeypatch)

    assert _inspect(files, PASSPHRASE) is KeypairStatus.UNLOCKED_MATCHING

    captured = capfd.readouterr()
    secrets = [PASSPHRASE, private_hex, private_hex.upper()]
    assert not secrets_in(captured.out + captured.err, secrets)
    assert not log_file.exists() or not secrets_in(log_file.read_text(), secrets)
    for args, environment in observed:
        assert not secrets_in(repr(args), secrets)
        assert environment is not None and 'C4GH_LOG' not in environment
