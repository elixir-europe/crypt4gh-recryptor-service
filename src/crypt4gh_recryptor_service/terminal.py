"""Ask the user questions at the controlling terminal, and never through standard input.

`getpass` reads standard input with a warning when it cannot use the terminal. Standard input
can be a pipe that holds text that the user did not type for this prompt, so this module reads
only from /dev/tty and turns off echo itself.
"""

import os
import termios
from typing import Protocol

_TERMINAL = '/dev/tty'


class Terminal(Protocol):
    def available(self) -> bool:
        ...

    def write(self, message: str) -> None:
        """Show a line that belongs to the questions, also when output is redirected."""
        ...

    def read_line(self, prompt: str) -> str:
        ...

    def read_secret(self, prompt: str) -> str:
        ...


class TerminalInputError(RuntimeError):
    """The terminal could not supply an answer, for example at end of input."""


def _open_terminal() -> int:
    return os.open(_TERMINAL, os.O_RDWR | os.O_NOCTTY)


def _read_answer(fd: int) -> str:
    data = b''
    while not data.endswith(b'\n'):
        chunk = os.read(fd, 4096)
        if not chunk:
            raise TerminalInputError('The terminal input ended before an answer was given.')
        data += chunk
    # Some terminals end a line with CR LF. Remove one CR, as for the passphrase file.
    answer = data[:-2] if data.endswith(b'\r\n') else data[:-1]
    try:
        return answer.decode('utf-8')
    except UnicodeDecodeError:
        raise TerminalInputError('The answer is not UTF-8 text.') from None


class ControllingTerminal:
    """The process's controlling terminal. It is available only if /dev/tty can be opened."""
    def available(self) -> bool:
        try:
            os.close(_open_terminal())
        except OSError:
            return False
        return True

    def write(self, message: str) -> None:
        fd = _open_terminal()
        try:
            os.write(fd, message.encode() + b'\n')
        finally:
            os.close(fd)

    def read_line(self, prompt: str) -> str:
        fd = _open_terminal()
        try:
            os.write(fd, prompt.encode())
            return _read_answer(fd)
        finally:
            os.close(fd)

    def read_secret(self, prompt: str) -> str:
        fd = _open_terminal()
        try:
            settings = termios.tcgetattr(fd)
            hidden = list(settings)
            hidden[3] &= ~termios.ECHO
            # Turn off echo before the prompt appears, so no typed character is shown.
            termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
            try:
                os.write(fd, prompt.encode())
                return _read_answer(fd)
            finally:
                termios.tcsetattr(fd, termios.TCSAFLUSH, settings)
                os.write(fd, b'\n')
        finally:
            os.close(fd)
