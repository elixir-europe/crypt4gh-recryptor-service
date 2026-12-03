import asyncio
from contextlib import contextmanager
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Iterator


def run_in_subprocess(cmd: str,
                      verbose: bool = False,
                      capture_output: bool = False) -> subprocess.CompletedProcess[Any]:
    if verbose:
        print('-' * 26)
        print(f'Running `{cmd}`:')
        print('-' * 26)
        print()
    return subprocess.run(
        cmd,
        shell=True,
        check=True,
        capture_output=True if capture_output else False,
        text=True if capture_output else False)


async def async_run_in_subprocess(cmd: str,
                                  verbose: bool = False,
                                  capture_output: bool = False) -> str | None:
    if verbose:
        print('-' * 26)
        print(f'Running `{cmd}`:')
        print('-' * 26)
        print()

    proc = await asyncio.create_subprocess_shell(
        cmd, stdout=asyncio.subprocess.PIPE if capture_output else None, stderr=None)

    stdout, stderr = await proc.communicate()

    if proc.returncode:
        raise RuntimeError(f'[{cmd!r} exited with {proc.returncode}]')

    if capture_output:
        return stdout.decode()


def str_as_list(value: object) -> object:
    """Wrap a single string in a list; return other values unchanged."""
    return [value] if isinstance(value, str) else value


def ensure_dirs(dir_path: Path) -> None:
    if not dir_path.exists():
        dir_path.mkdir(mode=0o700, parents=True)


@contextmanager
def request_staging_dir(root: Path) -> Iterator[Path]:
    directory = tempfile.TemporaryDirectory(dir=root)
    try:
        yield Path(directory.name)
    finally:
        try:
            directory.cleanup()
        except OSError:
            raise RuntimeError('Crypt4GH request file cleanup failed') from None
