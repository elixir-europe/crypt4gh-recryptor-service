from contextlib import contextmanager
from pathlib import Path
import tempfile
from typing import Iterator


def str_as_list(value: object) -> object:
    """Wrap a single string in a list; return other values unchanged."""
    return [value] if isinstance(value, str) else value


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
