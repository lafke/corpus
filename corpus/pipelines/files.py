"""Writing files safely: atomically, only below a root, never over a half-written file."""

from __future__ import annotations

import contextlib
import hashlib
import os
import tempfile
from collections.abc import Iterator
from pathlib import Path


class UnsafePath(ValueError):
    """A name would leave the output directory."""


def child(root: Path, *parts: str) -> Path:
    """``root`` joined with ``parts``, refusing separators, ``..``, absolute names and symlinks."""
    path = root
    for part in parts:
        if part in ("", ".", "..") or "/" in part or "\\" in part or "\0" in part:
            raise UnsafePath(f"{part!r} is not a plain file name")
        path = path / part
        if path.is_symlink():
            raise UnsafePath(f"{path} is a symbolic link")
    resolved_root = root.resolve()
    if resolved_root != path.resolve().parent and resolved_root not in path.resolve().parents:
        raise UnsafePath(f"{path} is outside {root}")
    return path


def atomic_write(path: Path, data: bytes) -> None:
    """Write ``data`` so that ``path`` holds either its old content or all of the new."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


class AtomicWriter:
    """Stream bytes into a temporary file and publish it under its name only on ``commit``.

    It also measures what it wrote, so a manifest needs no second pass over the file.
    """

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        handle, self.temporary = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
        )
        self._stream = os.fdopen(handle, "wb")
        self._digest = hashlib.sha256()
        self.bytes = 0
        self.lines = 0
        self.done = False

    def write(self, data: bytes) -> None:
        self._stream.write(data)
        self._digest.update(data)
        self.bytes += len(data)
        self.lines += data.count(b"\n")

    @property
    def sha256(self) -> str:
        return self._digest.hexdigest()

    def commit(self) -> None:
        self._stream.flush()
        os.fsync(self._stream.fileno())
        self._stream.close()
        os.replace(self.temporary, self.path)
        self.done = True

    def abort(self) -> None:
        if not self.done:
            self._stream.close()
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.temporary)
            self.done = True


class LockHeld(RuntimeError):
    """Another run is writing to the same directory."""


@contextlib.contextmanager
def directory_lock(root: Path) -> Iterator[None]:
    """Hold ``root/.lock`` for the duration of a run. A stale lock of a dead process is taken."""
    root.mkdir(parents=True, exist_ok=True)
    lock = root / ".lock"
    for _ in range(2):
        try:
            descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            if _holder_alive(lock):
                raise LockHeld(f"{root} is being written by another run") from None
            lock.unlink(missing_ok=True)
            continue
        with os.fdopen(descriptor, "w") as stream:
            stream.write(str(os.getpid()))
        break
    else:  # pragma: no cover - lost a race twice
        raise LockHeld(f"could not lock {root}")
    try:
        yield
    finally:
        lock.unlink(missing_ok=True)


def _holder_alive(lock: Path) -> bool:
    try:
        pid = int(lock.read_text().strip())
    except (OSError, ValueError):
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
