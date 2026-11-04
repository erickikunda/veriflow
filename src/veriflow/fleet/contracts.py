"""Versioned fleet records shared by the service, workers and clients; no runtime behaviour."""

import hashlib
import re
from datetime import datetime
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from veriflow.bundles import canonical

SCHEMA_VERSION = "1"
UI_PREFIX = "/fleet"
API_PREFIX = "/api/fleet/v1"
STATIC_PREFIX = "/fleet/static"
# Same-origin pages with packaged scripts and styles only; no inline script, no third party.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
SHA256 = r"^[0-9a-f]{64}$"
OPAQUE_ID = r"^[A-Za-z0-9_-]{8,64}$"
SAFE_TEXT = r"^[^\x00-\x1f\x7f]*$"
MAX_MANIFEST_FILES = 512
MAX_MANIFEST_FILE_BYTES = 256 * 1024 * 1024
MAX_MANIFEST_TOTAL_BYTES = 1024 * 1024 * 1024
MEDIA_TYPES = {
    "application/json",
    "application/sarif+json",
    "application/x-ndjson",
    "text/csv",
    "text/html",
    "text/markdown",
    "text/plain",
    "application/zip",
    "application/x-tar",
    "application/gzip",
}

OpaqueId = Annotated[str, Field(pattern=OPAQUE_ID)]
Sha256 = Annotated[str, Field(pattern=SHA256)]
SafeText = Annotated[str, Field(max_length=1024, pattern=SAFE_TEXT)]
ProfileId = Annotated[str, Field(pattern=r"^[a-z0-9_+-]{1,32}/[a-z0-9][a-z0-9-]{0,78}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


def digest(value):
    """SHA-256 of canonical JSON: key order and spacing never change it."""
    return hashlib.sha256(canonical(value)).hexdigest()


class Capability(StrEnum):
    """Stable capability names; renaming one breaks deployment bindings."""

    FLEET_READ = "fleet.read"
    SCAN_SUBMIT = "scan.submit"
    SCAN_CONTROL = "scan.control"
    POLICY_WRITE = "policy.write"
    POLICY_PUBLISH = "policy.publish"
    SCHEDULE_WRITE = "schedule.write"
    BUDGET_READ = "budget.read"
    BUDGET_WRITE = "budget.write"
    FLEET_ADMIN = "fleet.admin"
    FLEET_HEALTH_READ = "fleet.health.read"
    ARTIFACT_SOURCE_READ = "artifact.source.read"
    AUDIT_READ = "audit.read"
    WORKER_CLAIM = "worker.claim"


WORKER_CAPABILITIES = frozenset({Capability.WORKER_CLAIM})


class JobState(StrEnum):
    BLOCKED = "blocked"
    QUEUED = "queued"
    RUNNING = "running"
    RETRY_WAIT = "retry_wait"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DEAD = "dead"
    CANCELLED = "cancelled"


TERMINAL_JOB_STATES = frozenset(
    {JobState.SUCCEEDED, JobState.FAILED, JobState.DEAD, JobState.CANCELLED}
)


class BlockedReason(StrEnum):
    DEPENDENCY = "dependency"
    CAPABILITY = "capability"
    BUDGET = "budget"
    PAUSED = "paused"
    DISPATCH_SUSPENDED = "dispatch_suspended"


class DesiredState(StrEnum):
    ACTIVE = "active"
    PAUSED = "paused"
    CANCELLED = "cancelled"


class FailureCategory(StrEnum):
    """Why an attempt ended without an accepted result; decides retry eligibility."""

    LEASE_EXPIRED = "lease_expired"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    RESOURCE_EXHAUSTED = "resource_exhausted"
    INPUT_REJECTED = "input_rejected"
    TOOL_FAILED = "tool_failed"
    ARTIFACT_INVALID = "artifact_invalid"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    CANCELLED = "cancelled"
    INTERNAL = "internal"


RETRYABLE_FAILURES = frozenset(
    {
        FailureCategory.LEASE_EXPIRED,
        FailureCategory.DEADLINE_EXCEEDED,
        FailureCategory.RESOURCE_EXHAUSTED,
        FailureCategory.TOOL_FAILED,
        FailureCategory.DEPENDENCY_UNAVAILABLE,
        FailureCategory.INTERNAL,
    }
)


class Stage(StrEnum):
    ACQUIRE = "acquire"
    REPOSITORY_SCAN = "repository_scan"


class Phase(StrEnum):
    """Display phases of repository-scan-v1; a timeline, not a distributed job graph."""

    ACQUIRE_VERIFY = "acquire_verify"
    SELECT = "select"
    SCAN = "scan"
    MODEL = "model"
    PUBLISH = "publish"


class ProfileOutcome(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    UNSUPPORTED = "unsupported"


class JobRecord(Strict):
    schema_version: Literal["1"] = SCHEMA_VERSION
    job_id: OpaqueId
    tenant_id: OpaqueId
    scan_id: OpaqueId
    stage: Stage
    logical_key: Annotated[str, Field(min_length=1, max_length=200, pattern=SAFE_TEXT)]
    state: JobState
    blocked_reason: BlockedReason | None = None
    priority: int = Field(ge=0, le=100)
    eligible_at: datetime
    resource_class: Annotated[str, Field(pattern=r"^[a-z0-9-]{1,40}$")]
    required_capabilities: tuple[Annotated[str, Field(pattern=r"^[a-z0-9.-]{1,64}$")], ...]
    retry_limit: int = Field(ge=0, le=10)
    attempts_used: int = Field(ge=0, le=1000)
    execution_epoch: int = Field(ge=1)

    @model_validator(mode="after")
    def blocked_has_reason(self):
        if (self.state == JobState.BLOCKED) != (self.blocked_reason is not None):
            raise ValueError("blocked_reason is set exactly when state is blocked")
        return self


class AttemptRecord(Strict):
    schema_version: Literal["1"] = SCHEMA_VERSION
    attempt_id: OpaqueId
    job_id: OpaqueId
    attempt_number: int = Field(ge=1)
    owner: Annotated[str, Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")]
    generation: int = Field(ge=1)
    execution_epoch: int = Field(ge=1)
    lease_expires_at: datetime
    started_at: datetime
    finished_at: datetime | None = None
    failure_category: FailureCategory | None = None


class EventRecord(Strict):
    """A durable transition; never carries source text or credentials."""

    schema_version: Literal["1"] = SCHEMA_VERSION
    event_id: OpaqueId
    tenant_id: OpaqueId
    aggregate: Literal["submission", "scan", "job", "policy", "schedule", "budget", "dispatch"]
    aggregate_id: OpaqueId
    sequence: int = Field(ge=1)
    actor: Annotated[str, Field(pattern=r"^[A-Za-z0-9._:@-]{1,128}$")]
    transition: Annotated[str, Field(pattern=r"^[a-z_]{1,64}$")]
    reason_code: Annotated[str, Field(pattern=r"^[a-z_]{1,64}$")] | None = None
    occurred_at: datetime


class ProgressUpdate(Strict):
    """Worker progress for the current attempt; server receipt time decides freshness."""

    schema_version: Literal["1"] = SCHEMA_VERSION
    scan_id: OpaqueId
    job_id: OpaqueId
    attempt_id: OpaqueId
    generation: int = Field(ge=1)
    execution_epoch: int = Field(ge=1)
    sequence: int = Field(ge=1)
    phase: Phase
    language: Annotated[str, Field(pattern=r"^[a-z0-9_+-]{1,32}$")] | None = None
    profile: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,78}$")] | None = None
    state: Literal["pending", "running", "completed", "failed", "skipped"]
    observed_at: datetime
    completed_units: int | None = Field(default=None, ge=0)
    total_units: int | None = Field(default=None, ge=0)
    unit: Literal["profiles", "bytes", "candidates", "calls"] | None = None
    reason_code: Annotated[str, Field(pattern=r"^[a-z_]{1,64}$")] | None = None

    @model_validator(mode="after")
    def units_are_consistent(self):
        counted = self.completed_units is not None or self.total_units is not None
        if counted and self.unit is None:
            raise ValueError("unit is required with unit counts")
        if (
            self.total_units is not None
            and self.completed_units is not None
            and self.completed_units > self.total_units
        ):
            raise ValueError("completed_units exceeds total_units")
        if (self.language is None) != (self.profile is None):
            raise ValueError("language and profile go together")
        return self


class ManifestFile(Strict):
    path: Annotated[str, Field(min_length=1, max_length=255)]
    sha256: Sha256
    length: int = Field(ge=0, le=MAX_MANIFEST_FILE_BYTES)
    media_type: str
    access: Literal["report", "source", "log"]

    @field_validator("path")
    @classmethod
    def safe_path(cls, value):
        path = PurePosixPath(value)
        if (
            path.is_absolute()
            or "\\" in value
            or any(part in {"", ".", ".."} for part in value.split("/"))
            or not re.fullmatch(r"[A-Za-z0-9._/-]+", value)
        ):
            raise ValueError("path must be a plain relative name")
        return value

    @field_validator("media_type")
    @classmethod
    def known_media_type(cls, value):
        if value not in MEDIA_TYPES:
            raise ValueError("unsupported media type")
        return value


class CoverageRecord(Strict):
    profile_id: ProfileId
    outcome: ProfileOutcome
    reason_code: Annotated[str, Field(pattern=r"^[a-z_]{1,64}$")] | None = None


class InputIdentity(Strict):
    kind: Literal["archive", "git", "gcs"]
    sha256: Sha256
    revision: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$|^[0-9]{1,20}$")] | None = None


class ResultManifest(Strict):
    """The immutable result of one attempt; every expected profile has an outcome."""

    schema_version: Literal["1"] = SCHEMA_VERSION
    manifest_kind: Literal["fleet_result"] = "fleet_result"
    tenant_id: OpaqueId
    scan_id: OpaqueId
    job_id: OpaqueId
    attempt_id: OpaqueId
    generation: int = Field(ge=1)
    execution_epoch: int = Field(ge=1)
    input: InputIdentity
    policy_digest: Sha256
    tool_identity: Sha256
    local_ids: dict[
        Annotated[str, Field(pattern=r"^[a-z_]{1,32}:[A-Za-z0-9-]{1,64}$")], OpaqueId
    ] = Field(max_length=4096)
    files: tuple[ManifestFile, ...] = Field(max_length=MAX_MANIFEST_FILES)
    expected_profiles: tuple[ProfileId, ...] = Field(max_length=256)
    coverage: tuple[CoverageRecord, ...] = Field(max_length=256)
    security_verdict: Literal["not_adjudicated"] = "not_adjudicated"

    @model_validator(mode="after")
    def complete_and_bounded(self):
        paths = [item.path for item in self.files]
        if len(paths) != len(set(paths)):
            raise ValueError("duplicate file path")
        if sum(item.length for item in self.files) > MAX_MANIFEST_TOTAL_BYTES:
            raise ValueError("manifest files exceed the total byte limit")
        outcomes = [item.profile_id for item in self.coverage]
        if len(outcomes) != len(set(outcomes)):
            raise ValueError("duplicate coverage outcome")
        if set(outcomes) != set(self.expected_profiles):
            # A missing outcome would shrink the completion denominator.
            raise ValueError("coverage must name exactly the expected profiles")
        return self

    @property
    def manifest_digest(self):
        return digest(self.model_dump(mode="json"))
