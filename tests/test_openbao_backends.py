"""Select, control and report the disposable OpenBao server used by the opt-in tests.

Docker is replaced by a recorder here because the ordinary suite must not depend on Docker. The
recorder reports that the container is not running, so start() stops before it reaches the
OpenBao API. The opt-in suites run the real binary and container.
"""

from pathlib import Path
import stat
from typing import Annotated

import pytest

import local_services
from local_services import PrerequisiteError
import openbao_server
from openbao_server import (BINARY_ENVIRONMENT,
                            configured_openbao,
                            DEFAULT_IMAGE,
                            IMAGE_ENVIRONMENT,
                            OpenBaoContainer,
                            OpenBaoProcess,
                            OpenBaoTestError,
                            run_docker,
                            running_openbao)
from tls_certificates import TlsMaterial


class DockerRecorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, *args: str) -> str:
        self.calls.append(args)
        return 'false' if args[0] == 'inspect' else ''

    def commands(self) -> list[str]:
        return [call[0] for call in self.calls if call[0] != 'inspect']


@pytest.fixture
def without_openbao_settings(monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    monkeypatch.delenv(BINARY_ENVIRONMENT, raising=False)
    monkeypatch.delenv(IMAGE_ENVIRONMENT, raising=False)


@pytest.mark.usefixtures('without_openbao_settings')
def test_without_settings_the_pinned_container_image_is_selected(
        tmp_path: Annotated[Path, pytest.fixture], tls: Annotated[TlsMaterial,
                                                                  pytest.fixture]) -> None:
    server = configured_openbao(tmp_path, tls)

    assert isinstance(server, OpenBaoContainer) and server.image == DEFAULT_IMAGE


@pytest.mark.usefixtures('without_openbao_settings')
def test_binary_setting_overrides_the_container_and_image_setting_replaces_the_image(
        tmp_path: Annotated[Path, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    monkeypatch.setenv(BINARY_ENVIRONMENT, '/opt/bao')
    process = configured_openbao(tmp_path / 'a', tls)
    monkeypatch.delenv(BINARY_ENVIRONMENT)
    monkeypatch.setenv(IMAGE_ENVIRONMENT, 'registry.test/openbao:1')
    container = configured_openbao(tmp_path / 'b', tls)

    assert isinstance(process, OpenBaoProcess) and process.binary == Path('/opt/bao')
    assert isinstance(container, OpenBaoContainer) and container.image == 'registry.test/openbao:1'


@pytest.mark.usefixtures('without_openbao_settings')
@pytest.mark.parametrize('setting', [BINARY_ENVIRONMENT, IMAGE_ENVIRONMENT])
def test_empty_setting_is_refused(tmp_path: Annotated[Path, pytest.fixture],
                                  tls: Annotated[TlsMaterial, pytest.fixture],
                                  monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
                                  setting: str) -> None:
    monkeypatch.setenv(setting, '')

    with pytest.raises(PrerequisiteError, match=f'{setting} is set but empty'):
        configured_openbao(tmp_path, tls)


@pytest.mark.usefixtures('without_openbao_settings')
def test_both_settings_are_refused_rather_than_one_chosen(
        tmp_path: Annotated[Path, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    monkeypatch.setenv(BINARY_ENVIRONMENT, '/opt/bao')
    monkeypatch.setenv(IMAGE_ENVIRONMENT, 'registry.test/openbao:1')

    with pytest.raises(OpenBaoTestError, match=f'{BINARY_ENVIRONMENT}.*{IMAGE_ENVIRONMENT}'):
        configured_openbao(tmp_path, tls)


def test_container_publishes_only_on_loopback_and_is_removed_after_failed_start(
        tmp_path: Annotated[Path, pytest.fixture], tls: Annotated[TlsMaterial,
                                                                  pytest.fixture]) -> None:
    docker = DockerRecorder()
    container = OpenBaoContainer('registry.test/openbao:1', tmp_path, tls, docker=docker)

    with pytest.raises(OpenBaoTestError, match='OpenBao exited'):
        container.start()
    container.close()

    assert docker.commands() == ['create', 'cp', 'start', 'rm']
    create = docker.calls[0]
    assert f'127.0.0.1:{container.port}:8200' in create
    assert create[-3:] == ('registry.test/openbao:1', 'server', '-config=/openbao-test/openbao.hcl')
    assert not any(str(tls.server_key) in argument for argument in create)
    name = create[create.index('--name') + 1]
    assert docker.calls[-1] == ('rm', '--force', '--volumes', name)


def test_container_restart_keeps_the_same_container_and_its_storage(
        tmp_path: Annotated[Path, pytest.fixture], tls: Annotated[TlsMaterial,
                                                                  pytest.fixture]) -> None:
    docker = DockerRecorder()
    container = OpenBaoContainer('registry.test/openbao:1', tmp_path, tls, docker=docker)

    for _ in range(2):
        with pytest.raises(OpenBaoTestError):
            container.start()
        container.stop()
    container.close()

    assert docker.commands() == ['create', 'cp', 'start', 'stop', 'start', 'stop', 'rm']
    staged = tmp_path / 'container'
    assert (staged / 'raft').is_dir()
    assert stat.S_IMODE((staged / 'server-key.pem').stat().st_mode) == 0o600


def test_unavailable_docker_names_the_binary_alternative_and_needs_no_removal(
        tmp_path: Annotated[Path, pytest.fixture], tls: Annotated[TlsMaterial,
                                                                  pytest.fixture]) -> None:
    calls: list[str] = []

    def unavailable(*args: str) -> str:
        calls.append(args[0])
        raise OpenBaoTestError(f'docker {args[0]} could not start')

    container = OpenBaoContainer('registry.test/openbao:1', tmp_path, tls, docker=unavailable)

    with pytest.raises(OpenBaoTestError) as error:
        container.start()
    container.close()

    assert 'docker create could not start' in str(error.value)
    assert 'Docker' in str(error.value) and BINARY_ENVIRONMENT in str(error.value)
    assert calls == ['create']


class RecordedServer:
    def __init__(self, fail_start: bool = False, fail_close: bool = False) -> None:
        self.fail_start, self.fail_close = fail_start, fail_close
        self.events: list[str] = []

    def start(self) -> None:
        self.events.append('start')
        if self.fail_start:
            raise OpenBaoTestError('synthetic start failure')

    def describe(self) -> str:
        return 'OpenBao test server: version 0.0.0, recorded'

    def close(self) -> None:
        self.events.append('close')
        if self.fail_close:
            raise OpenBaoTestError('synthetic close failure')


def test_running_server_is_reported_once_and_closed(
        tmp_path: Annotated[Path, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    servers = [RecordedServer(), RecordedServer()]
    reported: list[str] = []
    monkeypatch.setattr(openbao_server, 'configured_openbao', lambda *args: servers.pop(0))
    monkeypatch.setattr(openbao_server, 'report_once', reported.append)

    for _ in range(2):
        with running_openbao(tmp_path, tls) as server:
            assert server.events == ['start']
        assert server.events == ['start', 'close']

    assert reported == ['OpenBao test server: version 0.0.0, recorded'] * 2


@pytest.mark.parametrize('failure', ['start', 'body'])
def test_cleanup_failure_does_not_hide_the_first_failure(tmp_path: Annotated[Path, pytest.fixture],
                                                         tls: Annotated[TlsMaterial,
                                                                        pytest.fixture],
                                                         monkeypatch: Annotated[pytest.MonkeyPatch,
                                                                                pytest.fixture],
                                                         capsys: Annotated[
                                                             pytest.CaptureFixture[str],
                                                             pytest.fixture],
                                                         failure: str) -> None:
    server = RecordedServer(fail_start=failure == 'start', fail_close=True)
    monkeypatch.setattr(openbao_server, 'configured_openbao', lambda *args: server)
    monkeypatch.setattr(openbao_server, 'report_once', lambda line: None)

    with pytest.raises((OpenBaoTestError, ValueError)) as error:
        with running_openbao(tmp_path, tls):
            raise ValueError('synthetic test failure')

    expected = 'synthetic start failure' if failure == 'start' else 'synthetic test failure'
    assert str(error.value) == expected
    assert server.events[-1] == 'close'
    assert 'cleanup failed' in capsys.readouterr().err.lower()


def test_cleanup_failure_alone_is_reported_as_a_failure(
        tmp_path: Annotated[Path, pytest.fixture],
        tls: Annotated[TlsMaterial, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    monkeypatch.setattr(openbao_server,
                        'configured_openbao',
                        lambda *args: RecordedServer(fail_close=True))
    monkeypatch.setattr(openbao_server, 'report_once', lambda line: None)

    with pytest.raises(OpenBaoTestError, match='synthetic close failure'):
        with running_openbao(tmp_path, tls):
            pass


def test_report_once_prints_each_line_once(
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture],
        capsys: Annotated[pytest.CaptureFixture[str], pytest.fixture]) -> None:
    monkeypatch.setattr(local_services, '_pytest_config', None)
    monkeypatch.setattr(local_services, '_reported', set())

    for line in ('first line', 'first line', 'second line'):
        local_services.report_once(line)

    assert capsys.readouterr().err == 'first line\nsecond line\n'


def test_close_without_a_created_container_runs_no_docker_command(
        tmp_path: Annotated[Path, pytest.fixture], tls: Annotated[TlsMaterial,
                                                                  pytest.fixture]) -> None:
    docker = DockerRecorder()

    OpenBaoContainer('registry.test/openbao:1', tmp_path, tls, docker=docker).close()

    assert docker.calls == []


def test_docker_failure_names_the_operation_without_its_output(
        tmp_path: Annotated[Path, pytest.fixture],
        monkeypatch: Annotated[pytest.MonkeyPatch, pytest.fixture]) -> None:
    marker = 'synthetic-sensitive-docker-output'
    fake = tmp_path / 'docker'
    fake.write_text(f'#!/bin/sh\necho {marker}\necho {marker} >&2\nexit 3\n')
    fake.chmod(0o700)
    monkeypatch.setenv('PATH', str(tmp_path))

    with pytest.raises(OpenBaoTestError) as error:
        run_docker('create', '--name', 'n', 'image')

    assert str(error.value) == 'docker create failed (exit status 3)'
    assert error.value.__cause__ is None and error.value.__suppress_context__
