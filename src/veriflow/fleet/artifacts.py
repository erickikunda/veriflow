"""Attempt-scoped immutable object storage, bounded streaming transfer and SHA-256 checks."""

import hashlib
import os
import re
import stat as stat_module
import uuid
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from veriflow.domain import VeriFlowError
from veriflow.fleet.contracts import MAX_MANIFEST_FILE_BYTES
from veriflow.fleet.interfaces import Authority, StagedObject
from veriflow.fleet.schemas import ContractRejected

CHUNK = 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
PATH = re.compile(r"^[A-Za-z0-9._/-]+$")
KEY = re.compile(r"^[A-Za-z0-9._/-]{1,512}$")
VERSION = re.compile(r"^[0-9-]{1,64}$")
DOWNLOAD_NAME = re.compile(r"[^A-Za-z0-9._-]+")
# Report HTML never runs in the UI origin: every download is an attachment in a sandbox.
DOWNLOAD_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "sandbox; default-src 'none'",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "private, no-store",
    "Referrer-Policy": "no-referrer",
}


def rejected(code, message, status=422):
    return ContractRejected(code, status, message)


@dataclass(frozen=True)
class ObjectInfo:
    key: str
    version: str
    length: int
    created_at: datetime


class ObjectExists(Exception):
    """The key already holds an object; immutable stores never replace it."""


class ObjectMissing(Exception):
    """No object at this key and version (deleted, replaced or never written)."""


class ObjectStore(Protocol):
    """Create-if-absent writes and version-pinned reads; no overwrite, no rename."""

    def create(self, key: str, chunks: Iterable[bytes]) -> ObjectInfo: ...

    def stat(self, key: str) -> ObjectInfo | None: ...

    def read(self, key: str, version: str) -> Iterator[bytes]: ...

    def list(self, prefix: str, after: str | None, limit: int) -> list[ObjectInfo]: ...

    def delete(self, key: str, version: str) -> None: ...


@dataclass(frozen=True)
class AttemptScope:
    """Where one attempt may write: the claim's tenant, scan and authority."""

    tenant_id: str
    scan_id: str
    authority: Authority

    @classmethod
    def from_claim(cls, claim):
        return cls(
            tenant_id=claim.job.tenant_id,
            scan_id=claim.job.scan_id,
            authority=Authority(
                job_id=claim.job.job_id,
                attempt_id=claim.attempt.attempt_id,
                owner=claim.attempt.owner,
                generation=claim.attempt.generation,
                execution_epoch=claim.attempt.execution_epoch,
            ),
        )


def plain_path(path):
    """A manifest-safe relative path; the same rule the manifest enforces."""
    if (
        not isinstance(path, str)
        or not 1 <= len(path) <= 255
        or not PATH.fullmatch(path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        raise rejected("artifact_path_invalid", "Artifact path must be a plain relative name")
    return path


def attempt_prefix(root, tenant_id, scan_id, job_id, attempt_id, generation):
    """The only prefix an attempt may write; the IDs are opaque and pattern-checked."""
    parts = [root.strip("/")] if root.strip("/") else []
    parts += [
        "tenants",
        tenant_id,
        "scans",
        scan_id,
        "jobs",
        job_id,
        "attempts",
        attempt_id,
        f"g{int(generation)}",
    ]
    return "/".join(parts) + "/"


def attempt_key(root, tenant_id, scan_id, job_id, attempt_id, generation, path):
    key = attempt_prefix(root, tenant_id, scan_id, job_id, attempt_id, generation) + plain_path(
        path
    )
    if not KEY.fullmatch(key):
        raise rejected("artifact_path_invalid", "Artifact key exceeds the key limit")
    return key


def scope_key(root, scope, path):
    a = scope.authority
    return attempt_key(
        root, scope.tenant_id, scope.scan_id, a.job_id, a.attempt_id, a.generation, path
    )


def parse_key(root, key):
    """IDs from an attempt key, or None when the key is not one."""
    head = root.strip("/") + "/" if root.strip("/") else ""
    if not key.startswith(head):
        return None
    parts = key[len(head) :].split("/")
    if (
        len(parts) < 10
        or parts[0::2][:4] != ["tenants", "scans", "jobs", "attempts"]
        or not re.fullmatch(r"g[1-9][0-9]{0,9}", parts[8])
    ):
        return None
    return {
        "tenant_id": parts[1],
        "scan_id": parts[3],
        "job_id": parts[5],
        "attempt_id": parts[7],
        "generation": int(parts[8][1:]),
        "path": "/".join(parts[9:]),
    }


def artifact_id(result_id, path):
    """The stable artifact ID of one accepted file of one result."""
    return "art-" + hashlib.sha256(f"{result_id}:{path}".encode()).hexdigest()[:40]


def bounded(data, max_bytes, state):
    """Chunks of at most CHUNK bytes from a binary stream; stops above max_bytes."""
    while True:
        chunk = data.read(CHUNK)
        if not chunk:
            return
        if not isinstance(chunk, bytes):
            raise rejected("artifact_invalid", "Artifact stream must yield bytes")
        state["length"] += len(chunk)
        if state["length"] > max_bytes:
            raise rejected("artifact_too_large", "Artifact exceeds its byte limit", 413)
        state["hash"].update(chunk)
        yield chunk


def measure(chunks, max_bytes):
    """Length and SHA-256 of a chunk stream, refused above max_bytes."""
    hasher, total = hashlib.sha256(), 0
    for chunk in chunks:
        total += len(chunk)
        if total > max_bytes:
            raise rejected("artifact_invalid", "Stored object is longer than declared")
        hasher.update(chunk)
    return total, hasher.hexdigest()


def stage(store, key, data, max_bytes):
    """Write once under key while hashing; an identical retry returns the stored object."""
    if not 0 <= max_bytes <= MAX_MANIFEST_FILE_BYTES:
        raise rejected("artifact_too_large", "Artifact byte limit is out of range", 413)
    state = {"length": 0, "hash": hashlib.sha256()}
    try:
        info = store.create(key, bounded(data, max_bytes, state))
    except ObjectExists:
        info = None
    if info is None:
        # A retry after a lost response: accept only the same bytes, never replace them.
        for chunk in bounded(data, max_bytes, state):
            del chunk
        existing = store.stat(key)
        if existing is None:
            raise rejected("artifact_exists", "Artifact key is busy; retry the upload", 409)
        length, sha256 = measure(store.read(key, existing.version), max_bytes)
        if (length, sha256) != (state["length"], state["hash"].hexdigest()):
            raise rejected("artifact_exists", "Artifact key already holds other bytes", 409)
        return StagedObject(key=key, sha256=sha256, length=length, version=existing.version)
    return StagedObject(
        key=key, sha256=state["hash"].hexdigest(), length=state["length"], version=info.version
    )


def verify(store, key, sha256, length):
    """The stored version at key, after its bytes match the declared length and SHA-256."""
    info = store.stat(key)
    if info is None:
        raise rejected("artifact_missing", "A manifest file was not uploaded")
    if info.length != length:
        raise rejected("artifact_invalid", "A manifest file has a different length")
    try:
        found = measure(store.read(key, info.version), length)
    except ObjectMissing:
        raise rejected("artifact_missing", "A manifest file changed during verification") from None
    if found != (length, sha256):
        raise rejected("artifact_invalid", "A manifest file has different bytes")
    return info


def verified_chunks(store, key, version, sha256, length):
    """Stream a pinned version; the last chunk is held back until the bytes match."""
    hasher, total, pending = hashlib.sha256(), 0, None
    try:
        for chunk in store.read(key, version):
            total += len(chunk)
            if total > length:
                raise rejected("artifact_invalid", "Stored object is longer than recorded")
            hasher.update(chunk)
            if pending is not None:
                yield pending
            pending = chunk
    except ObjectMissing:
        raise rejected(
            "artifact_missing", "The accepted object is missing or was replaced"
        ) from None
    if total != length or hasher.hexdigest() != sha256:
        raise rejected("artifact_invalid", "The accepted object no longer matches its digest")
    if pending is not None:
        yield pending


def decode_manifest(raw):
    """A result manifest from bounded JSON bytes; the model enforces its own limits."""
    from veriflow.fleet.contracts import ResultManifest

    if not isinstance(raw, bytes) or len(raw) > MAX_MANIFEST_BYTES:
        raise rejected("manifest_too_large", "Result manifest exceeds 1 MiB", 413)
    try:
        return ResultManifest.model_validate_json(raw)
    except ValueError:
        raise rejected("manifest_invalid", "Result manifest is invalid") from None


def can_read(capabilities, access):
    """Reports and logs need fleet.read; source archives also need artifact.source.read."""
    held = {str(item) for item in capabilities}
    if access == "source":
        return {"fleet.read", "artifact.source.read"} <= held
    return access in {"report", "log"} and "fleet.read" in held


def download_name(scan_id, path):
    base = DOWNLOAD_NAME.sub("_", path.rsplit("/", 1)[-1]).strip("._") or "artifact"
    return f"{scan_id}-{base}"[:128]


def serving_headers(scan_id, path, media_type, length):
    """Headers for one download: always an attachment, never sniffed, sandboxed."""
    return DOWNLOAD_HEADERS | {
        "Content-Type": media_type,
        "Content-Length": str(length),
        "Content-Disposition": f'attachment; filename="{download_name(scan_id, path)}"',
    }


# Filesystem store: development and tests only.


class FilesystemStore:
    """Objects as read-only files; a hard link publishes a complete file exactly once."""

    def __init__(self, directory):
        self.root = Path(directory).absolute()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)

    def _path(self, key):
        if not KEY.fullmatch(key) or any(part in {"", ".", ".."} for part in key.split("/")):
            raise rejected("artifact_path_invalid", "Artifact key is not a plain relative key")
        path = self.root / key
        current = self.root
        for part in key.split("/")[:-1]:
            current = current / part
            if current.is_symlink():
                raise rejected("artifact_path_invalid", "Artifact key crosses a link")
        return path

    @staticmethod
    def _info(key, status):
        return ObjectInfo(
            key=key,
            version=f"{status.st_ino}-{status.st_mtime_ns}",
            length=status.st_size,
            created_at=datetime.fromtimestamp(status.st_mtime, UTC),
        )

    def create(self, key, chunks):
        path = self._path(key)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.parent.is_symlink() or path.is_symlink():
            raise rejected("artifact_path_invalid", "Artifact key crosses a link")
        temporary = path.parent / f".tmp-{uuid.uuid4().hex}"
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                for chunk in chunks:
                    handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o400)
            try:
                os.link(temporary, path, follow_symlinks=False)
            except FileExistsError:
                raise ObjectExists(key) from None
            return self._info(key, os.lstat(path))
        finally:
            temporary.unlink(missing_ok=True)

    def stat(self, key):
        try:
            status = os.lstat(self._path(key))
        except FileNotFoundError:
            return None
        if not stat_module.S_ISREG(status.st_mode):
            return None
        return self._info(key, status)

    def read(self, key, version):
        path = self._path(key)
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except (FileNotFoundError, OSError):
            raise ObjectMissing(key) from None
        with os.fdopen(descriptor, "rb") as handle:
            if self._info(key, os.fstat(handle.fileno())).version != version:
                raise ObjectMissing(key)
            while chunk := handle.read(CHUNK):
                yield chunk

    def list(self, prefix, after, limit):
        found = []
        base = self.root / prefix.strip("/") if prefix.strip("/") else self.root
        if not base.is_dir():
            return found
        for directory, names, files in os.walk(base, followlinks=False):
            names.sort()
            for name in sorted(files):
                if name.startswith(".tmp-"):
                    continue
                key = (Path(directory) / name).relative_to(self.root).as_posix()
                if after is not None and key <= after:
                    continue
                status = os.lstat(Path(directory) / name)
                if stat_module.S_ISREG(status.st_mode):
                    found.append(self._info(key, status))
        found.sort(key=lambda item: item.key)
        return found[:limit]

    def delete(self, key, version):
        path = self._path(key)
        info = self.stat(key)
        if info is None or info.version != version:
            raise ObjectMissing(key)
        path.unlink()


# Google Cloud Storage store.


class GcsStore:
    """Generation-pinned objects; if_generation_match=0 makes every write create-only.

    The service account needs object create, get, list and (for cleanup) delete on the bucket.
    An object ETag or CRC32C is not a SHA-256; every check here re-reads the bytes.
    """

    def __init__(self, bucket, *, client_factory=None, timeout=60):
        self.bucket_name = bucket
        self.timeout = timeout
        self.factory = client_factory
        self._client = None

    def _bucket(self):
        if self._client is None:
            if self.factory is None:
                try:
                    from google.cloud import storage
                except ImportError:
                    raise VeriFlowError("Install the fleet extra: uv sync --extra fleet") from None
                self.factory = storage.Client
            self._client = self.factory()
        return self._client.bucket(self.bucket_name)

    @staticmethod
    def _errors():
        try:
            from google.api_core import exceptions
        except ImportError:  # pragma: no cover - the fleet extra ships it
            return (), ()
        return (exceptions.PreconditionFailed,), (exceptions.NotFound,)

    @staticmethod
    def _info(blob):
        return ObjectInfo(
            key=blob.name,
            version=str(blob.generation),
            length=int(blob.size),
            created_at=blob.time_created,
        )

    def create(self, key, chunks):
        if not KEY.fullmatch(key):
            raise rejected("artifact_path_invalid", "Artifact key is not a plain relative key")
        precondition, _ = self._errors()
        blob = self._bucket().blob(key)
        try:
            with blob.open(
                "wb", if_generation_match=0, chunk_size=8 * CHUNK, timeout=self.timeout
            ) as writer:
                for chunk in chunks:
                    writer.write(chunk)
        except precondition:
            raise ObjectExists(key) from None
        blob.reload(timeout=self.timeout)
        return self._info(blob)

    def stat(self, key):
        blob = self._bucket().get_blob(key, timeout=self.timeout)
        return None if blob is None else self._info(blob)

    def read(self, key, version):
        _, missing = self._errors()
        if not VERSION.fullmatch(version):
            raise ObjectMissing(key)
        blob = self._bucket().blob(key, generation=int(version))
        try:
            blob.reload(timeout=self.timeout)
            size = int(blob.size)
            for start in range(0, size, CHUNK):
                end = min(start + CHUNK, size) - 1
                data = blob.download_as_bytes(
                    start=start,
                    end=end,
                    raw_download=True,
                    if_generation_match=int(version),
                    timeout=self.timeout,
                    checksum=None,
                )
                if len(data) != end - start + 1:
                    raise rejected("artifact_invalid", "Object range response length differs")
                yield data
        except missing:
            raise ObjectMissing(key) from None

    def list(self, prefix, after, limit):
        blobs = self._client_list(prefix, after, limit)
        return [self._info(blob) for blob in blobs if after is None or blob.name > after][:limit]

    def _client_list(self, prefix, after, limit):
        self._bucket()
        options = {"prefix": prefix, "max_results": limit + 1, "timeout": self.timeout}
        if after is not None:
            options["start_offset"] = after
        return list(self._client.list_blobs(self.bucket_name, **options))

    def delete(self, key, version):
        precondition, missing = self._errors()
        try:
            self._bucket().blob(key).delete(if_generation_match=int(version), timeout=self.timeout)
        except precondition + missing:
            raise ObjectMissing(key) from None


def open_store(backend, *, client_factory=None):
    """The configured store; the filesystem backend is for development and tests only."""
    if backend.kind == "gcs":
        return GcsStore(backend.bucket, client_factory=client_factory)
    if backend.directory is None:
        raise VeriFlowError("The filesystem artifact backend needs a directory")
    return FilesystemStore(backend.directory)


class AttemptTransfer:
    """The worker side: writes only under its own attempt prefix, never over another object."""

    def __init__(self, store, root=""):
        self.store = store
        self.root = root

    def put(self, scope, path, data, max_bytes):
        return stage(self.store, scope_key(self.root, scope, path), data, max_bytes)

    def verify(self, staged):
        try:
            verify(self.store, staged.key, staged.sha256, staged.length)
        except ContractRejected:
            return False
        return True

    def open(self, key, version, sha256, length):
        return verified_chunks(self.store, key, version, sha256, length)
