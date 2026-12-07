"""Map OpenBao KV v2 responses and transport failures to the client's outcomes.

The responses come from an httpx mock transport, because these tests check the client's
mapping, not OpenBao itself. tests/integration/test_openbao_compute.py checks the real server.
A refused write (OpenBaoUnavailable) was not committed. An uncertain write
(OpenBaoUncertainWrite) may have been committed, so the store must read again.
"""

import asyncio
from collections.abc import Callable
import json
from pathlib import Path
from typing import Annotated, Any

from crypt4gh_recryptor_service.config import OpenBaoSettings
from crypt4gh_recryptor_service.openbao import (OpenBaoConflict,
                                                OpenBaoKv,
                                                OpenBaoUnavailable,
                                                OpenBaoUncertainWrite,
                                                VersionedData)
import httpx
import pytest

TOKEN = 'synthetic-openbao-client-token'
MARKER = 'synthetic-openbao-response-marker'
DATA_URL = '/v1/recryptor/data/deployment/claims/a'
METADATA_URL = '/v1/recryptor/metadata/deployment/claims/a'

Handler = Callable[[httpx.Request], httpx.Response]


class RecordedOpenBao:
    """Answer each request with the next prepared response or transport error."""
    def __init__(self, *answers: httpx.Response | Exception) -> None:
        self.answers = list(answers)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def paths(self) -> list[tuple[str, str]]:
        return [(request.method, request.url.path) for request in self.requests]


def _data(version: Any, data: Any) -> httpx.Response:
    return httpx.Response(200, json={'data': {'metadata': {'version': version}, 'data': data}})


def _written(version: Any) -> httpx.Response:
    return httpx.Response(200, json={'data': {'version': version}})


@pytest.fixture
def token_file(tmp_path: Annotated[Path, pytest.fixture]) -> Path:
    path = tmp_path / 'openbao-token'
    path.write_text(f'{TOKEN}\n')
    return path


@pytest.fixture
def config(token_file: Annotated[Path, pytest.fixture]) -> OpenBaoSettings:
    return OpenBaoSettings(
        address='https://openbao.test',
        token_path=token_file,
        mount='recryptor',
        path_prefix='deployment')


def _run(config: OpenBaoSettings,
         openbao: RecordedOpenBao,
         *calls: tuple[str, tuple[Any, ...]],
         between: Callable[[], None] = lambda: None) -> Any:
    """Make the calls on one client; run between() after each call."""
    async def call() -> Any:
        async with httpx.AsyncClient(
                base_url='https://openbao.test', transport=httpx.MockTransport(openbao)) as client:
            kv = OpenBaoKv(config, client)
            for operation, args in calls:
                result = await getattr(kv, operation)(*args)
                between()
            return result

    return asyncio.run(call())


def _assert_no_disclosure(error: BaseException) -> None:
    # A transport error stays attached as the cause; it holds no response or token.
    assert MARKER not in str(error) and TOKEN not in str(error)


def test_read_returns_the_latest_version_and_sends_the_token(
        config: Annotated[OpenBaoSettings, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(_data(3, {'field': 'value'}))

    record = _run(config, openbao, ('read', ('claims/a',)))

    assert record == VersionedData(3, {'field': 'value'})
    assert openbao.paths() == [('GET', DATA_URL)]
    assert openbao.requests[0].headers['X-Vault-Token'] == TOKEN


def test_read_is_absent_only_when_openbao_confirms_no_metadata(
        config: Annotated[OpenBaoSettings, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(httpx.Response(404), httpx.Response(404))

    assert _run(config, openbao, ('read', ('claims/a',))) is None
    assert openbao.paths() == [('GET', DATA_URL), ('GET', METADATA_URL)]


def test_record_created_between_the_reads_is_read_again(
        config: Annotated[OpenBaoSettings, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(httpx.Response(404), httpx.Response(200), _data(1, {}))

    assert _run(config, openbao, ('read', ('claims/a',))) == VersionedData(1, {})


@pytest.mark.parametrize(
    'answers',
    [
        [httpx.Response(404), httpx.Response(200), httpx.Response(404)],
        [httpx.Response(404), httpx.Response(503)],
        [httpx.Response(403, text=MARKER)],
        [httpx.Response(503, text=MARKER)],
        [httpx.ConnectError(MARKER)],
        [httpx.ReadTimeout(MARKER)],
    ],
    ids=[
        'deleted latest version',
        'metadata unavailable',
        'denied',
        'sealed',
        'unreachable',
        'timeout'
    ])
def test_read_that_does_not_confirm_a_record_or_its_absence_is_unavailable(
        config: Annotated[OpenBaoSettings, pytest.fixture], answers: list[Any]) -> None:
    with pytest.raises(OpenBaoUnavailable) as error:
        _run(config, RecordedOpenBao(*answers), ('read', ('claims/a',)))

    assert not isinstance(error.value, OpenBaoUncertainWrite)
    _assert_no_disclosure(error.value)


@pytest.mark.parametrize(
    'response',
    [
        httpx.Response(200, text=MARKER),
        httpx.Response(200, json={'data': {
            'data': {}
        }}),
        httpx.Response(200, json={'data': [MARKER]}),
        _data('1', {}),
        _data(1, [MARKER]),
    ],
    ids=['not JSON', 'no metadata', 'data is a list', 'version is a string', 'record is a list'])
def test_malformed_read_response_is_unavailable(config: Annotated[OpenBaoSettings, pytest.fixture],
                                                response: httpx.Response) -> None:
    with pytest.raises(OpenBaoUnavailable) as error:
        _run(config, RecordedOpenBao(response), ('read', ('claims/a',)))

    _assert_no_disclosure(error.value)


def test_write_sends_check_and_set_and_returns_the_new_version(
        config: Annotated[OpenBaoSettings, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(_written(4))

    assert _run(config, openbao, ('write', ('claims/a', {'field': 'value'}, 3))) == 4
    assert openbao.paths() == [('POST', DATA_URL)]
    assert json.loads(openbao.requests[0].content) == {
        'options': {
            'cas': 3
        }, 'data': {
            'field': 'value'
        }
    }


@pytest.mark.parametrize(
    'answer, outcome',
    [
        (httpx.Response(400, json={'errors': ['check-and-set parameter did not match']}),
         OpenBaoConflict),
        (httpx.Response(400, text=MARKER), OpenBaoUnavailable),
        (httpx.Response(403, text=MARKER), OpenBaoUnavailable),
        (httpx.ConnectError(MARKER), OpenBaoUnavailable),
        (httpx.Response(500, text=MARKER), OpenBaoUncertainWrite),
        (httpx.Response(503, text=MARKER), OpenBaoUncertainWrite),
        (httpx.ReadTimeout(MARKER), OpenBaoUncertainWrite),
        (httpx.RemoteProtocolError(MARKER), OpenBaoUncertainWrite),
        (httpx.Response(200, text=MARKER), OpenBaoUncertainWrite),
        (_written('4'), OpenBaoUncertainWrite),
    ],
    ids=[
        'version changed',
        'invalid request',
        'denied',
        'not connected',
        'server error',
        'sealed',
        'response timeout',
        'response lost',
        'response not JSON',
        'version is a string'
    ])
def test_write_outcome_says_whether_the_write_may_have_been_committed(
        config: Annotated[OpenBaoSettings,
                          pytest.fixture], answer: Any, outcome: type[Exception]) -> None:
    with pytest.raises((OpenBaoConflict, OpenBaoUnavailable)) as error:
        _run(config, RecordedOpenBao(answer), ('write', ('claims/a', {}, 0)))

    assert type(error.value) is outcome
    _assert_no_disclosure(error.value)


@pytest.mark.parametrize('damage', ['missing', 'empty', 'blank', 'not text'])
@pytest.mark.parametrize(
    'operation, args', [('read', ('claims/a',)), ('write', ('claims/a', {}, 0))],
    ids=['read', 'write'])
def test_unusable_token_file_sends_nothing_and_commits_nothing(config: Annotated[OpenBaoSettings,
                                                                                 pytest.fixture],
                                                               token_file: Annotated[
                                                                   Path, pytest.fixture],
                                                               damage: str,
                                                               operation: str,
                                                               args: tuple[Any, ...]) -> None:
    if damage == 'missing':
        token_file.unlink()
    else:
        token_file.write_bytes({'empty': b'', 'blank': b' \n', 'not text': b'\xff\xfe'}[damage])
    openbao = RecordedOpenBao()

    with pytest.raises(OpenBaoUnavailable) as error:
        _run(config, openbao, (operation, args))

    assert type(error.value) is OpenBaoUnavailable
    assert openbao.requests == []


def test_token_file_is_read_again_for_each_request(
        config: Annotated[OpenBaoSettings,
                          pytest.fixture], token_file: Annotated[Path, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(_data(1, {}), _data(1, {}))
    read = ('read', ('claims/a',))

    _run(config, openbao, read, read, between=lambda: token_file.write_text('renewed-token\n'))

    assert [request.headers['X-Vault-Token'] for request in openbao.requests
            ] == [TOKEN, 'renewed-token']


@pytest.mark.parametrize('path', ['', '../keycloak', 'claims/', '/claims/a', 'claims/a?x=1'])
def test_record_path_outside_the_namespace_is_refused_before_any_request(
        config: Annotated[OpenBaoSettings, pytest.fixture], path: str) -> None:
    openbao = RecordedOpenBao()

    with pytest.raises(ValueError):
        _run(config, openbao, ('read', (path,)))

    assert openbao.requests == []


@pytest.mark.parametrize('stored', [{}, {'client_secret': ''}, {'client_secret': 7}])
def test_missing_or_unusable_secret_is_unavailable(config: Annotated[OpenBaoSettings,
                                                                     pytest.fixture],
                                                   stored: dict[str, Any]) -> None:
    with pytest.raises(OpenBaoUnavailable):
        _run(config,
             RecordedOpenBao(_data(1, stored)), ('read_secret', ('keycloak', 'client_secret')))
