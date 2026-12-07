"""The controlling terminal reads typed answers as the user typed them.

A pseudo-terminal stands in for /dev/tty. Its input translation of carriage returns is turned
off, as on some serial or remote terminals, so that an answer ends with CR LF.
"""

import os
import pty
import termios
from typing import Annotated, Callable, Iterator

from crypt4gh_recryptor_service import terminal
from crypt4gh_recryptor_service.terminal import ControllingTerminal
import pytest


@pytest.fixture
def typed(
    monkeypatch: Annotated[pytest.MonkeyPatch,
                           pytest.fixture]) -> Iterator[Callable[[bytes], None]]:
    primary, secondary = pty.openpty()
    settings = termios.tcgetattr(secondary)
    settings[0] &= ~termios.ICRNL
    termios.tcsetattr(secondary, termios.TCSANOW, settings)
    monkeypatch.setattr(terminal, '_open_terminal', lambda: os.dup(secondary))
    try:
        yield lambda keys: os.write(primary, keys)
    finally:
        os.close(primary)
        os.close(secondary)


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
