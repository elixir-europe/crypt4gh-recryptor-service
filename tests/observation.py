"""Observe what the service exposes: the child processes it starts and the files it leaves."""

import asyncio
from pathlib import Path
from typing import Any

import pytest

# The arguments and the env keyword argument (None if not given) of each child process.
ObservedProcesses = list[tuple[tuple[Any, ...], dict[str, str] | None]]


def observe_exec(monkeypatch: pytest.MonkeyPatch) -> ObservedProcesses:
    """Record each child process that the service starts, and start it as usual."""
    original = asyncio.create_subprocess_exec
    observed: ObservedProcesses = []

    async def observe(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        observed.append((args, kwargs.get('env')))
        return await original(*args, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', observe)
    return observed


def file_contents(directory: Path) -> dict[Path, bytes]:
    """The content of each file below the directory, by its path relative to the directory."""
    return {
        path.relative_to(directory): path.read_bytes()
        for path in directory.rglob('*')
        if path.is_file()
    }
