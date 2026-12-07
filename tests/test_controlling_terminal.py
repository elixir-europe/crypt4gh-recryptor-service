"""The controlling terminal reads typed answers as the user typed them.

A pseudo-terminal stands in for /dev/tty. Its input translation of carriage returns is turned
off, as on some serial or remote terminals, so that an answer ends with CR LF.

The answer is typed only after the prompt appears, as a user types it. read_secret turns off echo
with TCSAFLUSH, which discards input typed before the prompt; that is intended. If no answer is
read in time, the terminal is hung up, so that the test fails instead of waiting forever.
"""

import os
import pty
import select
import termios
import threading
from typing import Annotated, Callable, Iterator

from crypt4gh_recryptor_service import terminal
from crypt4gh_recryptor_service.terminal import ControllingTerminal
import pytest

ANSWER_TIMEOUT_SECS = 10


@pytest.fixture
def typed(
    monkeypatch: Annotated[pytest.MonkeyPatch,
                           pytest.fixture]) -> Iterator[Callable[[bytes], None]]:
    primary, secondary = pty.openpty()
    settings = termios.tcgetattr(secondary)
    settings[0] &= ~termios.ICRNL
    termios.tcsetattr(secondary, termios.TCSANOW, settings)
    monkeypatch.setattr(terminal, '_open_terminal', lambda: os.dup(secondary))
    typists: list[threading.Thread] = []
    hung_up = threading.Event()

    def hang_up() -> None:
        # Closing the last primary descriptor makes a waiting read on the terminal end.
        hung_up.set()
        os.close(primary)

    watchdog = threading.Timer(ANSWER_TIMEOUT_SECS, hang_up)

    def type_after_prompt(keys: bytes) -> None:
        shown = b''
        while not shown.endswith(b'Prompt: '):
            if not select.select([primary], [], [], ANSWER_TIMEOUT_SECS)[0]:
                return
            shown += os.read(primary, 1024)
        os.write(primary, keys)

    def type_keys(keys: bytes) -> None:
        typist = threading.Thread(target=type_after_prompt, args=(keys,), daemon=True)
        typist.start()
        typists.append(typist)

    watchdog.start()
    try:
        yield type_keys
    finally:
        watchdog.cancel()
        for typist in typists:
            typist.join(ANSWER_TIMEOUT_SECS)
        if not hung_up.is_set():
            os.close(primary)
        os.close(secondary)
    assert not hung_up.is_set(), 'no answer was read in time'


@pytest.mark.parametrize('read', ['read_line', 'read_secret'])
def test_a_final_carriage_return_is_not_part_of_the_answer(typed: Annotated[Callable[[bytes], None],
                                                                            pytest.fixture],
                                                           read: str) -> None:
    typed(b'secret\r\n')

    assert getattr(ControllingTerminal(), read)('Prompt: ') == 'secret'


def test_only_one_final_carriage_return_is_removed(
        typed: Annotated[Callable[[bytes], None], pytest.fixture]) -> None:
    typed(b'secret\r\r\n')

    assert ControllingTerminal().read_secret('Prompt: ') == 'secret\r'
