"""Map OpenBao KV v2 responses and transport failures to the client's outcomes.

The responses come from an httpx mock transport, because these tests check the client's
mapping, not OpenBao itself. tests/integration/test_openbao_compute.py checks the real server.
A refused write (OpenBaoUnavailable) was not committed. An uncertain write
(OpenBaoUncertainWrite) may have been committed, so the store must read again.
"""

from collections.abc import Awaitable, Callable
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


Call = Callable[[OpenBaoKv], Awaitable[Any]]


def _read(kv: OpenBaoKv) -> Awaitable[Any]:
    return kv.read('claims/a')


def _write(kv: OpenBaoKv) -> Awaitable[Any]:
    return kv.write('claims/a', {}, 0)


async def _run(config: OpenBaoSettings,
               openbao: RecordedOpenBao,
               *calls: Call,
               between: Callable[[], object] = lambda: None) -> Any:
    """Make the calls on one client; run between() after each call."""
    async def call() -> Any:
        async with httpx.AsyncClient(
                base_url='https://openbao.test', transport=httpx.MockTransport(openbao)) as client:
            kv = OpenBaoKv(config, client)
            for make_call in calls:
                result = await make_call(kv)
                between()
            return result

    return await call()


def _assert_no_disclosure(error: BaseException) -> None:
    # A transport error stays attached as the cause; it holds no response or token.
    assert MARKER not in str(error) and TOKEN not in str(error)


@pytest.mark.anyio
async def test_read_returns_the_latest_version_and_sends_the_token(
        config: Annotated[OpenBaoSettings, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(_data(3, {'field': 'value'}))

    record = await _run(config, openbao, _read)

    assert record == VersionedData(3, {'field': 'value'})
    assert openbao.paths() == [('GET', DATA_URL)]
    assert openbao.requests[0].headers['X-Vault-Token'] == TOKEN


@pytest.mark.anyio
async def test_read_is_absent_only_when_openbao_confirms_no_metadata(
        config: Annotated[OpenBaoSettings, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(httpx.Response(404), httpx.Response(404))

    assert await _run(config, openbao, _read) is None
    assert openbao.paths() == [('GET', DATA_URL), ('GET', METADATA_URL)]


@pytest.mark.anyio
async def test_record_created_between_the_reads_is_read_again(
        config: Annotated[OpenBaoSettings, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(httpx.Response(404), httpx.Response(200), _data(1, {}))

    assert await _run(config, openbao, _read) == VersionedData(1, {})


@pytest.mark.anyio
@pytest.mark.parametrize(
    'answers',
    [
        pytest.param([httpx.Response(404), httpx.Response(200), httpx.Response(404)],
                     id='deleted latest version'),
        pytest.param([httpx.Response(404), httpx.Response(503)], id='metadata unavailable'),
        pytest.param([httpx.Response(403, text=MARKER)], id='denied'),
        pytest.param([httpx.Response(503, text=MARKER)], id='sealed'),
        pytest.param([httpx.ConnectError(MARKER)], id='unreachable'),
        pytest.param([httpx.ReadTimeout(MARKER)], id='timeout'),
    ])
async def test_read_that_does_not_confirm_a_record_or_its_absence_is_unavailable(
        config: Annotated[OpenBaoSettings, pytest.fixture], answers: list[Any]) -> None:
    with pytest.raises(OpenBaoUnavailable) as error:
        await _run(config, RecordedOpenBao(*answers), _read)

    assert not isinstance(error.value, OpenBaoUncertainWrite)
    _assert_no_disclosure(error.value)


@pytest.mark.anyio
@pytest.mark.parametrize(
    'response',
    [
        pytest.param(httpx.Response(200, text=MARKER), id='not JSON'),
        pytest.param(httpx.Response(200, json={'data': {
            'data': {}
        }}), id='no metadata'),
        pytest.param(httpx.Response(200, json={'data': [MARKER]}), id='data is a list'),
        pytest.param(_data('1', {}), id='version is a string'),
        pytest.param(_data(1, [MARKER]), id='record is a list'),
    ])
async def test_malformed_read_response_is_unavailable(config: Annotated[OpenBaoSettings,
                                                                        pytest.fixture],
                                                      response: httpx.Response) -> None:
    with pytest.raises(OpenBaoUnavailable) as error:
        await _run(config, RecordedOpenBao(response), _read)

    _assert_no_disclosure(error.value)


@pytest.mark.anyio
async def test_write_sends_check_and_set_and_returns_the_new_version(
        config: Annotated[OpenBaoSettings, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(_written(4))

    assert await _run(config, openbao, lambda kv: kv.write('claims/a', {'field': 'value'}, 3)) == 4
    assert openbao.paths() == [('POST', DATA_URL)]
    assert json.loads(openbao.requests[0].content) == {
        'options': {
            'cas': 3
        }, 'data': {
            'field': 'value'
        }
    }


@pytest.mark.anyio
@pytest.mark.parametrize(
    'answer, outcome',
    [
        # The literal OpenBao error text, independent of the production constant.
        pytest.param(
            httpx.Response(400, json={'errors': ['check-and-set parameter did not match']}),
            OpenBaoConflict,
            id='version changed'),
        pytest.param(httpx.Response(400, text=MARKER), OpenBaoUnavailable, id='invalid request'),
        pytest.param(httpx.Response(403, text=MARKER), OpenBaoUnavailable, id='denied'),
        pytest.param(httpx.ConnectError(MARKER), OpenBaoUnavailable, id='not connected'),
        pytest.param(httpx.Response(500, text=MARKER), OpenBaoUncertainWrite, id='server error'),
        pytest.param(httpx.Response(503, text=MARKER), OpenBaoUncertainWrite, id='sealed'),
        pytest.param(httpx.ReadTimeout(MARKER), OpenBaoUncertainWrite, id='response timeout'),
        pytest.param(httpx.RemoteProtocolError(MARKER), OpenBaoUncertainWrite, id='response lost'),
        pytest.param(
            httpx.Response(200, text=MARKER), OpenBaoUncertainWrite, id='response not JSON'),
        pytest.param(_written('4'), OpenBaoUncertainWrite, id='version is a string'),
    ])
async def test_write_outcome_says_whether_the_write_may_have_been_committed(
        config: Annotated[OpenBaoSettings, pytest.fixture], answer: Any,
        outcome: type[Exception]) -> None:
    with pytest.raises((OpenBaoConflict, OpenBaoUnavailable)) as error:
        await _run(config, RecordedOpenBao(answer), _write)

    assert type(error.value) is outcome
    _assert_no_disclosure(error.value)


@pytest.mark.anyio
@pytest.mark.parametrize(
    'damage',
    [
        pytest.param(lambda token_file: token_file.unlink(), id='missing'),
        pytest.param(lambda token_file: token_file.write_bytes(b''), id='empty'),
        pytest.param(lambda token_file: token_file.write_bytes(b' \n'), id='blank'),
        pytest.param(lambda token_file: token_file.write_bytes(b'\xff\xfe'), id='not text'),
    ])
@pytest.mark.parametrize('call', [pytest.param(_read, id='read'), pytest.param(_write, id='write')])
async def test_unusable_token_file_sends_nothing_and_commits_nothing(
        config: Annotated[OpenBaoSettings, pytest.fixture],
        token_file: Annotated[Path, pytest.fixture],
        damage: Callable[[Path], object],
        call: Call) -> None:
    damage(token_file)
    openbao = RecordedOpenBao()

    with pytest.raises(OpenBaoUnavailable) as error:
        await _run(config, openbao, call)

    assert type(error.value) is OpenBaoUnavailable
    assert openbao.requests == []


@pytest.mark.anyio
async def test_token_file_is_read_again_for_each_request(
        config: Annotated[OpenBaoSettings,
                          pytest.fixture], token_file: Annotated[Path, pytest.fixture]) -> None:
    openbao = RecordedOpenBao(_data(1, {}), _data(1, {}))
    await _run(
        config, openbao, _read, _read, between=lambda: token_file.write_text('renewed-token\n'))

    assert [request.headers['X-Vault-Token'] for request in openbao.requests
            ] == [TOKEN, 'renewed-token']


@pytest.mark.anyio
@pytest.mark.parametrize('path', ['', '../keycloak', 'claims/', '/claims/a', 'claims/a?x=1'])
async def test_record_path_outside_the_namespace_is_refused_before_any_request(
        config: Annotated[OpenBaoSettings, pytest.fixture], path: str) -> None:
    openbao = RecordedOpenBao()

    with pytest.raises(ValueError):
        await _run(config, openbao, lambda kv: kv.read(path))

    assert openbao.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize('stored', [{}, {'client_secret': ''}, {'client_secret': 7}])
async def test_missing_or_unusable_secret_is_unavailable(config: Annotated[OpenBaoSettings,
                                                                           pytest.fixture],
                                                         stored: dict[str, Any]) -> None:
    with pytest.raises(OpenBaoUnavailable):
        await _run(config,
                   RecordedOpenBao(_data(1, stored)),
                   lambda kv: kv.read_secret('keycloak', 'client_secret'))
