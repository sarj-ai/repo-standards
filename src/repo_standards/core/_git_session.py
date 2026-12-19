from __future__ import annotations

from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from itertools import batched
import os
import select
import shutil
import subprocess  # ruff: ignore[suspicious-subprocess-import] - fixed read-only Git batch queries
import sys
import time
from typing import TYPE_CHECKING, Literal, NamedTuple

from repo_standards._git_environment import GIT_ENVIRONMENT

from .errors import ConfigurationError
from .models import GitObjectId


if TYPE_CHECKING:
    from collections.abc import Generator
    from pathlib import Path

    from pydantic import NonNegativeInt

    from .inspection import GitIdentity, TrackedBlob


_BATCH_TIMEOUT_SECONDS = 30.0
_BATCH_CHUNK_SIZE = 128
_READ_CHUNK_BYTES = 65_536
_HEADER_FIELD_COUNT = 3
_MISSING_FIELD_MIN_COUNT = 2
_MAX_COMMIT_OBJECT_BYTES = 33_554_432
_MAX_HEADER_BYTES = 1_048_576
_MAX_LINE_BYTES = 4_096

type _GitObjectType = Literal["blob", "commit", "tree"]
type GitInspectionMode = Literal["git-tree", "git-index"]


class CachedIndex(NamedTuple):
    blobs: tuple[TrackedBlob, ...]
    digest: str
    by_path: dict[str, TrackedBlob]


@dataclass(frozen=True, slots=True)
class IdentityKey:
    mode: GitInspectionMode
    tree_digest: str


@dataclass(frozen=True, slots=True)
class CommitRecord:
    object_id: GitObjectId
    headers: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class TreeBatch:
    trees: tuple[bytes, ...]
    used_bytes: NonNegativeInt


@dataclass(frozen=True, slots=True)
class _BatchHeader:
    object_id: GitObjectId
    object_type: _GitObjectType
    size: NonNegativeInt


@dataclass(frozen=True, slots=True)
class _BatchChannel:
    process: subprocess.Popen[bytes]
    reader: _BufferedPipeReader


def _parse_header(line: bytes, *, failure: str) -> _BatchHeader | None:
    try:
        fields = line.decode("ascii").split()
    except UnicodeDecodeError:
        ConfigurationError.fail(failure)
    if len(fields) == _HEADER_FIELD_COUNT:
        object_type = _parse_object_type(fields[1], failure=failure)
        try:
            size = int(fields[2])
        except ValueError:
            ConfigurationError.fail(failure)
        if size < 0:
            ConfigurationError.fail(failure)
        return _BatchHeader(GitObjectId(fields[0]), object_type, size)
    if len(fields) >= _MISSING_FIELD_MIN_COUNT and fields[-1] in {"missing", "ambiguous"}:
        return None
    return ConfigurationError.fail(failure)


def _parse_object_type(raw: str, *, failure: str) -> _GitObjectType:
    match raw:
        case "blob":
            return "blob"
        case "commit":
            return "commit"
        case "tree":
            return "tree"
        case _:
            return ConfigurationError.fail(failure)


class _BufferedPipeReader:
    __slots__ = ("_buffer", "_fd", "_offset", "_stream")

    def __init__(self, stream: object, fd: int) -> None:
        self._stream = stream
        self._fd = fd
        self._buffer = bytearray()
        self._offset = 0

    def readline(self, *, deadline: float, failure: str) -> bytes:
        while True:
            newline = self._buffer.find(b"\n", self._offset)
            if newline != -1:
                return self._consume(newline + 1 - self._offset)
            if len(self._buffer) - self._offset > _MAX_LINE_BYTES:
                ConfigurationError.fail(failure)
            self._fill(deadline=deadline, failure=failure)

    def read_exact(self, count: int, *, deadline: float, failure: str) -> bytes:
        while len(self._buffer) - self._offset < count:
            self._fill(deadline=deadline, failure=failure)
        return self._consume(count)

    def _consume(self, count: int) -> bytes:
        end = self._offset + count
        data = bytes(self._buffer[self._offset : end])
        if end == len(self._buffer):
            self._buffer = bytearray()
            self._offset = 0
        elif end >= _READ_CHUNK_BYTES:
            self._buffer = bytearray(self._buffer[end:])
            self._offset = 0
        else:
            self._offset = end
        return data

    def _fill(self, *, deadline: float, failure: str) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            ConfigurationError.fail(failure)
        if sys.platform != "win32":
            ready, _, _ = select.select([self._fd], [], [], remaining)
            if not ready:
                ConfigurationError.fail(failure)
        try:
            chunk = os.read(self._fd, _READ_CHUNK_BYTES)
        except OSError:
            ConfigurationError.fail(failure)
        if not chunk:
            ConfigurationError.fail(failure)
        self._buffer.extend(chunk)


class GitBatchReader:
    __slots__ = ("_process", "_reader", "_root")

    def __init__(self, root: Path) -> None:
        self._root = root
        self._process: subprocess.Popen[bytes] | None = None
        self._reader: _BufferedPipeReader | None = None

    def close(self) -> None:
        process = self._process
        self._process = None
        self._reader = None
        if process is None:
            return
        try:
            if process.stdin is not None:
                with suppress(OSError):
                    process.stdin.close()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                with suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=1)
        finally:
            if process.stdout is not None:
                with suppress(OSError):
                    process.stdout.close()

    def _send(self, payload: bytes, *, failure: str) -> _BufferedPipeReader:
        channel = self._ensure_started(failure=failure)
        stdin = channel.process.stdin
        if stdin is None:
            self.close()
            ConfigurationError.fail(failure)
        try:
            stdin.write(payload)
            stdin.flush()
        except OSError:
            self.close()
            ConfigurationError.fail(failure)
        return channel.reader

    def _ensure_started(self, *, failure: str) -> _BatchChannel:
        if self._process is not None and self._reader is not None:
            if self._process.poll() is None:
                return _BatchChannel(self._process, self._reader)
            self.close()
        executable = shutil.which("git")
        if executable is None:
            ConfigurationError.fail("Git executable is unavailable")
        try:
            process: subprocess.Popen[bytes] = subprocess.Popen(  # ruff: ignore[subprocess-without-shell-equals-true] - fixed read-only Git batch reader
                [
                    executable,
                    "--no-replace-objects",
                    "--no-lazy-fetch",
                    "--no-optional-locks",
                    "-C",
                    str(self._root),
                    "cat-file",
                    "--batch-command",
                    "--buffer",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                env=GIT_ENVIRONMENT,
            )
        except OSError:
            ConfigurationError.fail(failure)
        if process.stdin is None or process.stdout is None:
            self._process = process
            self.close()
            ConfigurationError.fail(failure)
        self._process = process
        self._reader = _BufferedPipeReader(process.stdout, process.stdout.fileno())
        return _BatchChannel(process, self._reader)

    def read_commit(self, revision: str) -> CommitRecord | None:
        try:
            return self._read_commit_unchecked(revision)
        except ConfigurationError:
            self.close()
            raise

    def _read_commit_unchecked(self, revision: str) -> CommitRecord | None:
        failure = "cannot inspect the comparison Git object"
        deadline = time.monotonic() + _BATCH_TIMEOUT_SECONDS
        reader = self._send(f"info {revision}^{{commit}}\nflush\n".encode(), failure=failure)
        header = _parse_header(
            reader.readline(deadline=deadline, failure=failure),
            failure=failure,
        )
        if header is None or header.object_type != "commit":
            return None
        if header.size > _MAX_COMMIT_OBJECT_BYTES:
            ConfigurationError.fail(
                "inspected commit parents output exceeds the 32 MiB safety limit"
            )
        reader = self._send(f"contents {header.object_id}\nflush\n".encode(), failure=failure)
        body_header = _parse_header(
            reader.readline(deadline=deadline, failure=failure),
            failure=failure,
        )
        if (
            body_header is None
            or body_header.object_id != header.object_id
            or body_header.object_type != "commit"
            or body_header.size != header.size
        ):
            ConfigurationError.fail(failure)
        payload = reader.read_exact(header.size + 1, deadline=deadline, failure=failure)
        if payload[-1:] != b"\n":
            ConfigurationError.fail(failure)
        headers = payload[:-1].partition(b"\n\n")[0]
        if len(headers) > _MAX_HEADER_BYTES:
            ConfigurationError.fail("commit headers exceed the 1 MiB safety limit")
        return CommitRecord(header.object_id, tuple(headers.splitlines()))

    def query_blob_sizes(self, object_ids: tuple[str, ...], *, failure: str) -> dict[str, int]:
        try:
            return self._query_blob_sizes_unchecked(object_ids, failure=failure)
        except ConfigurationError:
            self.close()
            raise

    def _query_blob_sizes_unchecked(
        self, object_ids: tuple[str, ...], *, failure: str
    ) -> dict[str, int]:
        sizes: dict[str, int] = {}
        for chunk in batched(object_ids, _BATCH_CHUNK_SIZE, strict=False):
            deadline = time.monotonic() + _BATCH_TIMEOUT_SECONDS
            payload = b"".join(f"info {oid}\n".encode("ascii") for oid in chunk) + b"flush\n"
            reader = self._send(payload, failure=failure)
            for oid in chunk:
                header = _parse_header(
                    reader.readline(deadline=deadline, failure=failure),
                    failure="Git metadata-size output is malformed",
                )
                if header is None or header.object_id != oid or header.object_type != "blob":
                    ConfigurationError.fail("Git metadata-size output is malformed")
                sizes[oid] = header.size
        return sizes

    def read_blob_contents(
        self,
        object_ids: tuple[str, ...],
        sizes: dict[str, int],
        *,
        failure: str,
    ) -> dict[str, bytes]:
        try:
            return self._read_blob_contents_unchecked(object_ids, sizes, failure=failure)
        except ConfigurationError:
            self.close()
            raise

    def _read_blob_contents_unchecked(
        self,
        object_ids: tuple[str, ...],
        sizes: dict[str, int],
        *,
        failure: str,
    ) -> dict[str, bytes]:
        contents: dict[str, bytes] = {}
        for chunk in batched(object_ids, _BATCH_CHUNK_SIZE, strict=False):
            deadline = time.monotonic() + _BATCH_TIMEOUT_SECONDS
            payload = b"".join(f"contents {oid}\n".encode("ascii") for oid in chunk) + b"flush\n"
            reader = self._send(payload, failure=failure)
            for oid in chunk:
                header = _parse_header(
                    reader.readline(deadline=deadline, failure=failure),
                    failure="Git metadata header is malformed",
                )
                expected_size = sizes[oid]
                if (
                    header is None
                    or header.object_id != oid
                    or header.object_type != "blob"
                    or header.size != expected_size
                ):
                    ConfigurationError.fail("Git metadata header is malformed")
                data = reader.read_exact(
                    expected_size + 1,
                    deadline=deadline,
                    failure="Git metadata batch is truncated",
                )
                if data[-1:] != b"\n":
                    ConfigurationError.fail("Git metadata batch is truncated")
                contents[oid] = data[:-1]
        return contents

    def read_tree_objects(
        self,
        object_ids: tuple[str, ...],
        *,
        remaining_bytes: int,
    ) -> TreeBatch:
        try:
            return self._read_tree_objects_unchecked(object_ids, remaining_bytes=remaining_bytes)
        except ConfigurationError:
            self.close()
            raise

    def _read_tree_objects_unchecked(
        self,
        object_ids: tuple[str, ...],
        *,
        remaining_bytes: int,
    ) -> TreeBatch:
        failure = "cannot enumerate Git tree"
        trees: list[bytes] = []
        used_bytes = 0
        for chunk in batched(object_ids, _BATCH_CHUNK_SIZE, strict=False):
            deadline = time.monotonic() + _BATCH_TIMEOUT_SECONDS
            payload = b"".join(f"contents {oid}\n".encode("ascii") for oid in chunk) + b"flush\n"
            reader = self._send(payload, failure=failure)
            for oid in chunk:
                header = _parse_header(
                    reader.readline(deadline=deadline, failure=failure),
                    failure=failure,
                )
                if header is None or header.object_id != oid or header.object_type != "tree":
                    ConfigurationError.fail(failure)
                used_bytes += header.size
                if used_bytes > remaining_bytes:
                    ConfigurationError.fail("Git tree output exceeds the 32 MiB safety limit")
                data = reader.read_exact(header.size + 1, deadline=deadline, failure=failure)
                if data[-1:] != b"\n":
                    ConfigurationError.fail(failure)
                trees.append(data[:-1])
        return TreeBatch(tuple(trees), used_bytes)


class InspectionSession:
    __slots__ = (
        "blob_contents",
        "blob_sizes",
        "by_path",
        "commit_headers",
        "indexed_by_env",
        "reader",
        "revisions",
        "root",
        "tree_blobs",
        "walk_trees",
    )

    def __init__(self, root: Path, *, walk_trees: bool) -> None:
        self.root = root
        self.walk_trees = walk_trees
        self.reader = GitBatchReader(root)
        self.indexed_by_env: dict[str | None, CachedIndex] = {}
        self.tree_blobs: dict[str, tuple[TrackedBlob, ...]] = {}
        self.by_path: dict[IdentityKey, dict[str, TrackedBlob]] = {}
        self.revisions: dict[str, GitIdentity] = {}
        self.commit_headers: dict[str, tuple[bytes, ...]] = {}
        self.blob_sizes: dict[str, int] = {}
        self.blob_contents: dict[str, bytes] = {}

    def close(self) -> None:
        self.reader.close()


_ACTIVE_SESSION: ContextVar[InspectionSession | None] = ContextVar(
    "repo_standards_inspection_session", default=None
)


def active_inspection_session(root: Path) -> InspectionSession | None:
    if (session := _ACTIVE_SESSION.get()) is None:
        return None
    return session if session.root == root else None


@contextmanager
def inspection_session(root: Path, *, walk_trees: bool = False) -> Generator[InspectionSession]:
    existing = _ACTIVE_SESSION.get()
    if existing is not None and existing.root == root:
        yield existing
        return
    session = InspectionSession(root, walk_trees=walk_trees)
    token = _ACTIVE_SESSION.set(session)
    try:
        yield session
    finally:
        _ACTIVE_SESSION.reset(token)
        session.close()
