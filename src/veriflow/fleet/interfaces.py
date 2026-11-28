"""Backend boundaries for job storage, artifact transfer and isolated execution; no adapters."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO, Protocol

from veriflow.fleet.contracts import (
    FailureCategory,
    ProgressUpdate,
    ResultManifest,
)
from veriflow.fleet.schemas import (
    ClaimResponse,
    CompleteResponse,
    HeartbeatResponse,
    ProgressResult,
)


@dataclass(frozen=True)
class Authority:
    """What every worker write carries; the store checks it against the live lease."""

    job_id: str
    attempt_id: str
    owner: str
    generation: int
    execution_epoch: int


class JobStore(Protocol):
    """Lease-based job state. Database time decides expiry; zero matched rows is lost authority.

    Implementations hold no transaction during execution, object I/O or model calls.
    """

    def claim(
        self, owner: str, capabilities: frozenset[str], resource_classes: frozenset[str]
    ) -> ClaimResponse | None:
        """The claimed job, or None when no work is eligible (HTTP 204, not an error)."""
        ...

    def heartbeat(self, authority: Authority) -> HeartbeatResponse: ...

    def progress(self, authority: Authority, updates: list[ProgressUpdate]) -> ProgressResult: ...

    def complete(self, authority: Authority, manifest: ResultManifest) -> CompleteResponse: ...

    def fail(self, authority: Authority, category: FailureCategory, reason_code: str) -> None: ...


@dataclass(frozen=True)
class StagedObject:
    key: str
    sha256: str
    length: int
    version: str


class ArtifactTransfer(Protocol):
    """Attempt-scoped staging; verification by SHA-256 before the service accepts a manifest.

    Workers write only under their attempt prefix and never overwrite an accepted object.
    An object-store ETag is not a SHA-256. The scope is an artifacts.AttemptScope.
    """

    def put(self, scope, path: str, data: BinaryIO, max_bytes: int) -> StagedObject: ...

    def verify(self, staged: StagedObject) -> bool: ...

    def open(self, key: str, version: str, sha256: str, length: int) -> Iterator[bytes]: ...


@dataclass(frozen=True)
class ExecutionHandle:
    backend: str
    resource_id: str


class ExecutionBackend(Protocol):
    """Starts one approved runner per attempt; callers cannot choose images or commands."""

    name: str
    qualified_for_untrusted_source: bool

    def start(self, claim: ClaimResponse, workspace: str) -> ExecutionHandle: ...

    def poll(self, handle: ExecutionHandle) -> int | None: ...

    def stop(self, handle: ExecutionHandle, grace_seconds: int) -> None: ...
