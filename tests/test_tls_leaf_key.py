"""TLS setup leaves the leaf certificate and key readable only by the service's user.

The real `mkcert -install` creates a local CA and adds it to the trust stores of the machine
that runs the tests. A stand-in `mkcert` comes first on PATH instead. It records each call and,
when asked for a leaf certificate, writes both files with a mode that other users can read, as a
real mkcert run can. The test checks that the stand-in is the command that runs before it calls
the service, and that the service makes the same mkcert calls as before.
"""

import os
from pathlib import Path
import shutil
from typing import Annotated

from crypt4gh_recryptor_service.cert import setup_ssl_cert
from crypt4gh_recryptor_service.config import UserSettings
import pytest

from service_settings import user_settings

STAND_IN = """#!/bin/sh
echo "$*" >> "{log}"
if [ "$1" = "-cert-file" ]; then
    printf 'certificate\\n' > "$2"
    printf 'key\\n' > "$4"
    chmod 644 "$2" "$4"
fi
"""


@pytest.fixture
def mkcert_calls(tmp_path: Annotated[Path, pytest.fixture],
                 monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> Path:
    tools = tmp_path / 'stand-in-tools'
    tools.mkdir()
    log = tmp_path / 'mkcert-calls'
    mkcert = tools / 'mkcert'
    mkcert.write_text(STAND_IN.format(log=log))
    mkcert.chmod(0o755)
    monkeypatch.setenv('PATH', os.pathsep.join([str(tools), os.environ['PATH']]))
    monkeypatch.setenv('CAROOT', str(tmp_path / 'stand-in-caroot'))
    assert shutil.which('mkcert') == str(mkcert)
    return log


@pytest.fixture
def settings(tmp_path: Annotated[Path, pytest.fixture],
             monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> UserSettings:
    return user_settings(tmp_path / 'working-dir')


def _mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def test_new_leaf_certificate_and_key_are_private(
        settings: Annotated[UserSettings, pytest.fixture],
        mkcert_calls: Annotated[Path, pytest.fixture]) -> None:
    certfile, keyfile = setup_ssl_cert(settings)

    assert (certfile, keyfile) == (settings.cert_path, settings.key_path)
    assert certfile.is_relative_to(settings.working_dir)
    assert _mode(certfile) == 0o600 and _mode(keyfile) == 0o600
    assert _mode(certfile.parent) == 0o700
    assert mkcert_calls.read_text().splitlines() == [
        '-install',
        f'-cert-file {certfile} -key-file {keyfile} {settings.host}',
    ]


def test_existing_leaf_certificate_and_key_are_kept_and_made_private(
        settings: Annotated[UserSettings, pytest.fixture],
        mkcert_calls: Annotated[Path, pytest.fixture]) -> None:
    for path in (settings.cert_path, settings.key_path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'existing {path.name}\n')
        path.chmod(0o644)

    certfile, keyfile = setup_ssl_cert(settings)

    assert certfile.read_text() == f'existing {certfile.name}\n'
    assert keyfile.read_text() == f'existing {keyfile.name}\n'
    assert _mode(certfile) == 0o600 and _mode(keyfile) == 0o600
    assert mkcert_calls.read_text().splitlines() == ['-install']


def test_paths_with_spaces_reach_mkcert_as_single_arguments(
        tmp_path: Annotated[Path, pytest.fixture], mkcert_calls: Annotated[Path,
                                                                           pytest.fixture]) -> None:
    settings = user_settings(tmp_path / 'working dir', {'tls.cert_path': 'my certs/{host}.pem'})

    certfile, keyfile = setup_ssl_cert(settings)

    assert certfile.read_text() == 'certificate\n' and keyfile.read_text() == 'key\n'
    assert _mode(certfile) == 0o600 and _mode(keyfile) == 0o600
