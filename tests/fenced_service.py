"""Start the real service commands with their settings removed and mkcert fenced off.

A command that reaches TLS setup runs `mkcert -install`, which could create a CA and change the
trust stores of the machine running the tests. A stand-in `mkcert` comes first on PATH instead,
and CAROOT points into the test directory. The stand-in records each call. It accepts
`-install` and does nothing, so a service with prepared certificates runs its full TLS setup. Any
other call fails, so a command without certificates stops at TLS setup.
"""

import contextlib
import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import termios
import time

SERVICE_COMMAND = [sys.executable, '-m', 'crypt4gh_recryptor_service.main']

_STAND_IN_DIRECTORY = 'fenced-tools'
_STAND_IN = """#!/bin/sh
echo "$*" >> '{log}'
if [ "$*" = "-install" ]; then exit 0; fi
echo "mkcert must not run in this test" >&2
exit 97
"""


def _calls_log(cwd: Path) -> Path:
    return cwd / _STAND_IN_DIRECTORY / 'mkcert-calls'


def fenced_environment(cwd: Path, environment: dict[str, str]) -> dict[str, str]:
    """The environment with the mkcert stand-in first on PATH."""
    stand_in = cwd / _STAND_IN_DIRECTORY
    stand_in.mkdir(exist_ok=True)
    mkcert = stand_in / 'mkcert'
    mkcert.write_text(_STAND_IN.format(log=_calls_log(cwd)))
    mkcert.chmod(0o755)
    return environment | {
        'PATH': f"{stand_in}{os.pathsep}{environment.get('PATH', os.environ['PATH'])}",
        'CAROOT': str(cwd / 'fenced-caroot'),
    }


def mkcert_calls(cwd: Path) -> list[str]:
    """The arguments of each mkcert call of a command that ran in cwd."""
    log = _calls_log(cwd)
    return log.read_text().splitlines() if log.exists() else []


def service_environment(cwd: Path, extra: dict[str, str]) -> dict[str, str]:
    """The service's environment without its settings, and with mkcert fenced off."""
    environment = {
        name: value for name, value in os.environ.items() if not name.startswith('C4GH_')
    }
    return fenced_environment(cwd, environment | extra)


def run_service_command(mode: str,
                        cwd: Path,
                        extra: dict[str, str],
                        stdin_text: str | None = None) -> tuple[int, str]:
    """Run the command in a new session, so it has no controlling terminal."""
    result = subprocess.run(
        SERVICE_COMMAND + [mode],
        cwd=cwd,
        env=service_environment(cwd, extra),
        input=stdin_text,
        stdin=subprocess.DEVNULL if stdin_text is None else None,
        capture_output=True,
        text=True,
        timeout=60,
        start_new_session=True)
    return result.returncode, result.stdout + result.stderr


def _take_controlling_terminal() -> None:
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


class TerminalSession:
    """The command with a pseudo-terminal as its controlling terminal and standard streams.

    With `output`, standard output and standard error go to that file instead, as when a user
    redirects them; the pseudo-terminal stays the controlling terminal and standard input.
    """
    def __init__(self,
                 mode: str,
                 cwd: Path,
                 extra: dict[str, str],
                 command: list[str] = SERVICE_COMMAND,
                 output: Path | None = None) -> None:
        self._primary, secondary = pty.openpty()
        self.output = ''
        with contextlib.ExitStack() as files:
            streams = secondary if output is None else files.enter_context(output.open('wb'))
            self.process = subprocess.Popen(
                command + [mode],
                cwd=cwd,
                env=service_environment(cwd, extra),
                stdin=secondary,
                stdout=streams,
                stderr=streams,
                start_new_session=True,
                preexec_fn=_take_controlling_terminal)
        os.close(secondary)

    def _read(self, timeout: float) -> bool:
        """Read what is available; return False at end of output."""
        ready, _, _ = select.select([self._primary], [], [], timeout)
        if not ready:
            return True
        try:
            chunk = os.read(self._primary, 4096)
        except OSError:
            return False
        self.output += chunk.decode(errors='replace')
        return bool(chunk)

    def expect(self, text: str, timeout: float = 30) -> None:
        deadline = time.monotonic() + timeout
        while text not in self.output:
            if time.monotonic() > deadline or not self._read(0.2):
                raise AssertionError(f'{text!r} did not appear in:\n{self.output}')

    def send(self, line: str) -> None:
        os.write(self._primary, line.encode() + b'\n')

    def finish(self, timeout: float = 60) -> int:
        """Read to the end of output and return the exit status.

        A command that waits for terminal input does not end, so this fails on the timeout.
        """
        deadline = time.monotonic() + timeout
        while self._read(0.2):
            if self.process.poll() is not None and not select.select([self._primary], [], [], 0)[0]:
                break
            if time.monotonic() > deadline:
                raise AssertionError(f'the command waited for input:\n{self.output}')
        return self.process.wait(timeout=10)

    def stop(self, timeout: float = 10) -> int:
        """Send SIGTERM to the command's process group and return the exit status.

        Output is read while the command stops. A command that writes to a full terminal buffer
        blocks and cannot stop, and macOS terminal buffers are small. If the command does not
        stop in time, it is killed and the test fails with its output.
        """
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + timeout
        while self.process.poll() is None:
            if time.monotonic() > deadline:
                self.process.kill()
                self.process.wait()
                raise AssertionError(f'the command did not stop after SIGTERM:\n{self.output}')
            if not self._read(0.2):
                time.sleep(0.05)
        return self.process.returncode

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        os.close(self._primary)
