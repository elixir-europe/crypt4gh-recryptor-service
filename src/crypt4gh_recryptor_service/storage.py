from abc import abstractmethod
from hashlib import sha256
import os
from pathlib import Path
import tempfile
from typing import Generic, Optional, TypeVar

T = TypeVar('T')


class HashedFile(Generic[T]):
    def __init__(self,
                 dir: Path,
                 content: Optional[T] = None,
                 filename: Optional[str] = None,
                 write_to_storage: bool = False):
        self.dir: Path = dir
        self._content: Optional[bytes] = self._to_bytes(content) if content else None

        self._rename_to_hash = False if filename else True

        if not filename:
            if self._content:
                filename = self._content_sha256()
            else:
                descriptor, filename = tempfile.mkstemp(dir=self.dir)
                os.close(descriptor)
        self._filename = filename

        if write_to_storage:
            self.write_to_storage()

    @classmethod
    def _to_bytes(cls, content: T) -> bytes:
        assert isinstance(content, bytes)
        return content

    @property
    @abstractmethod
    def content(self) -> T:
        ...

    def _content_sha256(self) -> str:
        assert self._content is not None
        return sha256(self._content).hexdigest()

    @property
    def path(self) -> Path:
        return self.dir.joinpath(self._filename)

    def write_to_storage(self) -> None:
        assert self._content is not None
        with open(self.path, 'wb') as hashed_file:
            hashed_file.write(self._content)
        self.path.chmod(mode=0o600)

    def read_from_storage(self) -> None:
        with open(self.path, 'rb') as hashed_file:
            self._content = hashed_file.read()
            if self._rename_to_hash and self._filename != self._content_sha256():
                self.path.rename(self.dir.joinpath(self._content_sha256()))


class HashedBytesFile(HashedFile[bytes]):
    @property
    def content(self) -> bytes:
        assert self._content is not None
        return self._content


class HashedStrFile(HashedFile[str]):
    @classmethod
    def _to_bytes(cls, content: str) -> bytes:
        return content.encode('utf8')

    @property
    def content(self) -> str:
        assert self._content is not None
        return self._content.decode('utf8')
