"""The v1 fleet API contract: request/response models, route table and OpenAPI; no handlers."""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field, create_model, field_validator, model_validator
from pydantic.json_schema import models_json_schema

from veriflow.bundles import canonical
from veriflow.domain import VeriFlowError
from veriflow.fleet.config import Reference
from veriflow.fleet.contracts import (
    API_PREFIX,
    MEDIA_TYPES,
    SAFE_TEXT,
    AttemptRecord,
    BlockedReason,
    Capability,
    DesiredState,
    EventRecord,
    FailureCategory,
    InputIdentity,
    JobRecord,
    OpaqueId,
    Phase,
    ProfileId,
    ProgressUpdate,
    ResultManifest,
    Sha256,
    Stage,
    Strict,
)
from veriflow.fleet.policies import PolicySettings

DEFAULT_PAGE = 50
MAX_PAGE = 200
MAX_LOG_ENTRIES = 200
MAX_LOG_BYTES = 256 * 1024
MAX_LOG_MESSAGE = 8 * 1024
MAX_INPUT_ARCHIVE_BYTES = 64 * 1024 * 1024 * 1024
# A larger model request goes as an attempt-staged artifact, never as an unbounded body.
MAX_INLINE_MODEL_REQUEST = 256 * 1024
MAX_ARTIFACT_MODEL_REQUEST = 8 * 1024 * 1024
ARCHIVE_TYPES = {"application/zip", "application/x-tar", "application/gzip"}
NO_WORK_RETRY_AFTER = "Seconds before an idle worker claims again"
Reason = Annotated[str, Field(min_length=1, max_length=500, pattern=SAFE_TEXT)]
Code = Annotated[str, Field(pattern=r"^[a-z_]{1,64}$")]
Principal = Annotated[str, Field(pattern=r"^[A-Za-z0-9._:@-]{1,128}$")]
RepositoryId = Annotated[str, Field(pattern=r"^[A-Za-z0-9._/-]{1,200}$")]


def page(model):
    """A cursor page of model; ordering is (created_at, id), and the cursor is opaque."""
    return create_model(
        f"{model.__name__}Page",
        __base__=Strict,
        items=(tuple[model, ...], Field(max_length=MAX_PAGE)),
        next_cursor=(Annotated[str, Field(max_length=512)] | None, None),
        as_of=(datetime, ...),
    )


# Errors


class FieldErrorBody(Strict):
    field: Annotated[str, Field(max_length=200)]
    code: Code
    message: Reason


class ErrorBody(Strict):
    code: Code
    message: Reason
    field_errors: tuple[FieldErrorBody, ...] = ()
    retryable: bool
    request_id: OpaqueId
    current_state: str | None = None
    allowed_actions: tuple[str, ...] | None = None


# Identity and catalogs


class MeResponse(Strict):
    principal: Principal
    tenant_id: OpaqueId
    capabilities: tuple[Capability, ...]
    repository_scope: tuple[RepositoryId, ...] | None


class FeatureState(Strict):
    available: bool
    reason: Reason | None = None


class CapabilitiesResponse(Strict):
    """Hints for which controls to show; the server checks every request again."""

    capabilities: tuple[Capability, ...]
    features: dict[Code, FeatureState]


class ProfileView(Strict):
    profile_id: ProfileId
    rule_id: str
    query_sha256: Sha256
    selection: Literal["auto", "explicit"]


class ResourceClassView(Strict):
    id: Reference
    max_overall_deadline_seconds: int


class ModelReferenceView(Strict):
    id: Reference
    version: int
    provider: Literal["openai", "anthropic", "ollama"]
    allowed_classifications: tuple[str, ...]


class TemplateView(Strict):
    id: Literal["repository-scan-v1"]
    version: Literal[1]
    phases: tuple[Phase, ...]


class CatalogResponse(Strict):
    templates: tuple[TemplateView, ...]
    profiles: tuple[ProfileView, ...]
    classifications: tuple[str, ...]
    resource_classes: tuple[ResourceClassView, ...]
    model_references: tuple[ModelReferenceView, ...]
    profile_catalog_sha256: Sha256


# Submission


class SubmissionOverrides(Strict):
    """The only per-submission changes; everything else comes from the published version."""

    priority: int | None = Field(default=None, ge=0, le=100)
    overall_deadline_seconds: int | None = Field(default=None, ge=60, le=86_400)


class SubmissionRow(Strict):
    repository_id: RepositoryId
    input_reference: OpaqueId
    classification: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")]


class PreviewRequest(Strict):
    """JSON rows, or the same columns as a multipart CSV upload of at most 1 MiB."""

    policy_id: OpaqueId
    policy_version: int = Field(ge=1)
    overrides: SubmissionOverrides = SubmissionOverrides()
    rows: tuple[SubmissionRow, ...] = Field(min_length=1, max_length=1000)


class RowDiagnostic(Strict):
    row_number: int = Field(ge=1)
    repository_id: RepositoryId | None
    outcome: Literal["admitted", "rejected"]
    code: Code | None = None


class PreviewResponse(Strict):
    preview_id: OpaqueId
    expires_at: datetime
    policy_digest: Sha256
    admitted: int
    rejected: int
    rows: tuple[RowDiagnostic, ...]
    profiles: Literal["auto"] | tuple[ProfileId, ...]
    profiles_pinned: Literal[False] = False
    model_mode: Literal["off", "advisory", "discovery", "both"]
    source_transmission: Literal["none", "approved_gateway"]
    resource_class: Reference
    overall_deadline_seconds: int
    max_requests: int
    max_micro_usd: int
    estimated_cost: Literal["unknown"] = "unknown"


class SubmissionRequest(Strict):
    preview_id: OpaqueId


class SubmissionView(Strict):
    submission_id: OpaqueId
    created_at: datetime
    principal: Principal
    policy_id: OpaqueId
    policy_version: int
    policy_digest: Sha256
    admitted: int
    rejected: int
    status: Literal["accepted", "rejected"]


class SubmissionItemView(Strict):
    row_number: int
    repository_id: RepositoryId | None
    outcome: Literal["admitted", "rejected"]
    code: Code | None
    scan_id: OpaqueId | None


# Scans and monitoring


class CoverageCounts(Strict):
    """Explicit numerator and denominator; the denominator is unknown until selection."""

    expected: int | None
    completed: int
    failed: int
    skipped: int
    unsupported: int


class AllowedAction(Strict):
    action: Literal["pause", "resume", "cancel", "retry"]
    allowed: bool
    reason: Reason | None = None


class ScanSummary(Strict):
    scan_id: OpaqueId
    submission_id: OpaqueId
    repository_id: RepositoryId
    input: InputIdentity | None
    policy_digest: Sha256
    desired_state: DesiredState
    operational_status: Literal["waiting", "running", "succeeded", "partial", "failed", "cancelled"]
    coverage: CoverageCounts
    created_at: datetime
    resource_version: int


class ScanDetail(ScanSummary):
    effective_policy: PolicySettings
    allowed_actions: tuple[AllowedAction, ...]
    report_ids: tuple[OpaqueId, ...]
    security_verdict: Literal["not_adjudicated"] = "not_adjudicated"
    as_of: datetime


class JobView(Strict):
    job: JobRecord
    attempts: tuple[AttemptRecord, ...]


class PhaseView(Strict):
    phase: Phase
    state: Literal["pending", "running", "completed", "failed", "skipped"]
    started_at: datetime | None
    finished_at: datetime | None
    reason_code: Code | None


class ProfileProgress(Strict):
    expected: int | None
    running: tuple[ProfileId, ...]
    completed: int
    failed: int
    skipped: int


class AttemptPanel(Strict):
    job_id: OpaqueId
    attempt_id: OpaqueId
    generation: int
    resource_class: Reference
    retries_used: int
    retry_limit: int
    last_failure: FailureCategory | None
    retry_eligible_at: datetime | None


class Activity(Strict):
    last_heartbeat_at: datetime | None
    last_progress_at: datetime | None
    last_telemetry_at: datetime | None


class Waiting(Strict):
    reason: Literal["dependency", "capacity", "budget", "rate_limit", "paused", "retry", "recovery"]
    next_action_at: datetime | None


class ModelUse(Strict):
    mode: Literal["off", "advisory", "discovery", "both"]
    requests_queued: int
    requests_in_flight: int
    requests_completed: int
    requests_unknown: int
    settled_micro_usd: int
    reserved_micro_usd: int
    unknown_micro_usd: int


class ResultsSoFar(Strict):
    report_ids: tuple[OpaqueId, ...]
    provisional_candidates: int
    partial: bool


class MonitoringSnapshot(Strict):
    """One scope-checked snapshot built from durable state; never a client-side guess."""

    scan_id: OpaqueId
    as_of: datetime
    revision: int
    monitoring_complete: bool
    stopping: bool
    operational_status: Literal["waiting", "running", "succeeded", "partial", "failed", "cancelled"]
    started_at: datetime | None
    deadline_at: datetime | None
    phases: tuple[PhaseView, ...]
    profiles: ProfileProgress
    attempt: AttemptPanel | None
    activity: Activity
    waiting: Waiting | None
    model_use: ModelUse
    results: ResultsSoFar
    event_cursor: Annotated[str, Field(max_length=512)]
    eta_seconds: None = None


class LogEntry(Strict):
    at: datetime
    attempt_id: OpaqueId
    phase: Phase
    profile_id: ProfileId | None
    severity: Literal["debug", "info", "warning", "error"]
    message: Annotated[str, Field(max_length=MAX_LOG_MESSAGE)]
    truncated: bool


class LogPage(Strict):
    entries: tuple[LogEntry, ...] = Field(max_length=MAX_LOG_ENTRIES)
    next_cursor: Annotated[str, Field(max_length=512)]
    gap: bool
    as_of: datetime


class ActionRequest(Strict):
    action: Literal["pause", "resume", "cancel", "retry"]
    reason: Reason
    target_job_ids: tuple[OpaqueId, ...] = Field(default=(), max_length=64)
    retry_allowance: int | None = Field(default=None, ge=1, le=10)


class ActionReceipt(Strict):
    action_id: OpaqueId
    action: Literal["pause", "resume", "cancel", "retry"]
    control_version: int
    execution_epoch: int
    affected_job_ids: tuple[OpaqueId, ...]
    stopping: bool
    desired_state: DesiredState


# Policies


class PolicyView(Strict):
    policy_id: OpaqueId
    name: Reason
    latest_version: int | None
    open_drafts: int


class PolicyVersionView(Strict):
    policy_id: OpaqueId
    version: int
    policy_digest: Sha256
    settings: PolicySettings
    status: Literal["published", "retired"]
    published_at: datetime
    published_by: Principal
    retired_at: datetime | None = None


class PolicyCreate(Strict):
    name: Reason
    settings: dict


class DraftClone(Strict):
    from_version: int = Field(ge=1)


class DraftPatch(Strict):
    settings: dict


class SettingChange(Strict):
    field: Annotated[str, Field(max_length=200)]
    before: object
    after: object


class DraftView(Strict):
    draft_id: OpaqueId
    policy_id: OpaqueId
    revision: int
    based_on_version: int | None
    settings: dict
    changes: tuple[SettingChange, ...] = ()


class ValidationResult(Strict):
    valid: bool
    field_errors: tuple[FieldErrorBody, ...]
    policy_digest: Sha256 | None


class RetireRequest(Strict):
    reason: Reason


# Schedules and integrations (F07)


class ScheduleWrite(Strict):
    repository_scope: tuple[RepositoryId, ...] = Field(min_length=1, max_length=1000)
    policy_id: OpaqueId
    policy_version: int = Field(ge=1)
    timezone: Annotated[str, Field(pattern=r"^[A-Za-z_]+(/[A-Za-z0-9_+-]+){0,2}$|^UTC$")]
    rule: Annotated[str, Field(pattern=r"^[0-9*/,\- ]{9,100}$")]
    enabled: bool


class Occurrence(Strict):
    at: datetime
    utc_offset: Annotated[str, Field(pattern=r"^[+-][0-9]{2}:[0-9]{2}$")]


class ScheduleView(ScheduleWrite):
    schedule_id: OpaqueId
    revision: int
    execution_principal: Principal
    next_occurrences: tuple[Occurrence, ...] = Field(max_length=5)


class OccurrenceView(Strict):
    occurrence_key: Annotated[str, Field(max_length=200)]
    schedule_revision: int
    scheduled_at: datetime
    state: Literal["materialized", "blocked", "skipped"]
    reason_code: Code | None
    submission_id: OpaqueId | None


class IntegrationView(Strict):
    integration_id: OpaqueId
    kind: Literal["git", "gcs", "webhook"]
    credential_reference: Reference | None
    health: Literal["ok", "failing", "unknown"]
    last_delivery_at: datetime | None
    last_error_code: Code | None


# Budgets (F08)


class BudgetView(Strict):
    budget_id: OpaqueId
    scope: Literal["fleet", "tenant"]
    period: Literal["utc_day"]
    limit_micro_usd: int
    settled_micro_usd: int
    reserved_micro_usd: int
    unknown_micro_usd: int
    available_micro_usd: int
    over_limit: bool
    resource_version: int


class LedgerEntry(Strict):
    entry_id: OpaqueId
    at: datetime
    scan_id: OpaqueId | None
    kind: Literal["reservation", "settlement", "release", "unknown", "limit_change"]
    micro_usd: int


class BudgetPatch(Strict):
    limit_micro_usd: int = Field(ge=0, le=1_000_000_000_000)
    reason: Reason
    effective_at: datetime | None = None


# Portfolio, health and exports (F10)


class RepositoryView(Strict):
    repository_id: RepositoryId
    latest_scan_id: OpaqueId | None
    latest_status: str | None
    coverage: CoverageCounts | None
    coverage_gaps: int
    last_scanned_at: datetime | None


class PortfolioView(Strict):
    as_of: datetime
    repositories: int
    by_status: dict[Code, int]
    coverage_gaps: int
    security_verdict: Literal["not_adjudicated"] = "not_adjudicated"


class PoolHealth(Strict):
    resource_class: Reference
    eligible_jobs: int
    oldest_eligible_age_seconds: int | None
    workers: int
    oldest_heartbeat_age_seconds: int | None


class HealthView(Strict):
    as_of: datetime
    dispatch: Literal["normal", "suspended", "draining"]
    pools: tuple[PoolHealth, ...]
    dead_jobs: int
    alerts: tuple[Code, ...]


class ExportRequest(Strict):
    format: Literal["csv", "json"]
    status: tuple[str, ...] = ()
    repository_ids: tuple[RepositoryId, ...] = Field(default=(), max_length=1000)


class ExportView(Strict):
    export_id: OpaqueId
    state: Literal["queued", "running", "ready", "failed", "expired"]
    expires_at: datetime | None
    artifact_id: OpaqueId | None


class AuditEntry(Strict):
    audit_id: OpaqueId
    at: datetime
    actor: Principal
    operation: Code
    target: Annotated[str, Field(max_length=200)]
    reason: Reason | None
    before_digest: Sha256 | None
    after_digest: Sha256 | None
    resource_version: int | None


class DispatchControl(Strict):
    scope: Literal["fleet", "tenant"]
    tenant_id: OpaqueId | None = None
    mode: Literal["normal", "suspended", "draining"]
    reason: Reason


class DispatchControlView(DispatchControl):
    version: int
    changed_at: datetime
    changed_by: Principal


# Internal worker routes


class WorkerAuthority(Strict):
    attempt_id: OpaqueId
    owner: Principal
    generation: int = Field(ge=1)
    execution_epoch: int = Field(ge=1)


class ClaimRequest(Strict):
    owner: Principal
    capabilities: tuple[Annotated[str, Field(pattern=r"^[a-z0-9.-]{1,64}$")], ...] = Field(
        max_length=64
    )
    resource_classes: tuple[Reference, ...] = Field(min_length=1, max_length=16)
    worker_schema_version: Literal["1"]


class ArtifactReference(Strict):
    """A verified immutable object the service accepted; workers re-check its SHA-256."""

    artifact_id: OpaqueId
    sha256: Sha256
    length: int = Field(ge=0, le=MAX_INPUT_ARCHIVE_BYTES)
    media_type: str

    @field_validator("media_type")
    @classmethod
    def known_media_type(cls, value):
        if value not in MEDIA_TYPES:
            raise ValueError("unsupported media type")
        return value


def plain_relative(value):
    parts = value.split("/")
    if value.startswith("/") or any(part in {"", ".", ".."} for part in parts):
        raise ValueError("must be a plain relative name")
    return value


class ApprovedSource(Strict):
    """Where acquisition fetches from: an approved integration plus a locator inside it.

    The integration owns the host and the credential reference; the locator cannot name
    another host, carry credentials or traverse. Its hash is unknown until capture.
    """

    integration_id: OpaqueId
    kind: Literal["git", "gcs", "retained"]
    locator: Annotated[str, Field(min_length=1, max_length=1024, pattern=r"^[A-Za-z0-9._/-]+$")]
    requested_revision: (
        Annotated[str, Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9._/-]+$")] | None
    ) = None

    @field_validator("locator", "requested_revision")
    @classmethod
    def plain(cls, value):
        return value if value is None else plain_relative(value)


class AcquisitionInput(Strict):
    kind: Literal["acquisition"]
    source: ApprovedSource
    max_archive_bytes: int = Field(ge=1, le=MAX_INPUT_ARCHIVE_BYTES)


class ScanInput(Strict):
    """A captured, verified archive and the receipt that records how it was captured."""

    kind: Literal["scan"]
    identity: InputIdentity
    archive: ArtifactReference
    receipt: ArtifactReference

    @model_validator(mode="after")
    def archive_is_the_identity(self):
        if self.archive.sha256 != self.identity.sha256:
            raise ValueError("archive sha256 must equal the input identity")
        if self.archive.media_type not in ARCHIVE_TYPES:
            raise ValueError("archive must be a ZIP or TAR object")
        if self.receipt.media_type != "application/json":
            raise ValueError("receipt must be JSON")
        return self


ClaimInput = Annotated[AcquisitionInput | ScanInput, Field(discriminator="kind")]
STAGE_INPUT = {Stage.ACQUIRE: "acquisition", Stage.REPOSITORY_SCAN: "scan"}


class ClaimResponse(Strict):
    """A claimed job. No eligible work is HTTP 204 with Retry-After and no body."""

    job: JobRecord
    attempt: AttemptRecord
    policy_settings: PolicySettings
    policy_digest: Sha256
    input: ClaimInput

    @model_validator(mode="after")
    def input_matches_stage(self):
        if self.input.kind != STAGE_INPUT[self.job.stage]:
            raise ValueError("input kind does not match the job stage")
        if self.attempt.job_id != self.job.job_id:
            raise ValueError("attempt belongs to another job")
        return self


class InputGrantRequest(Strict):
    """Ask to read one input artifact named by the live claim; nothing else is granted."""

    authority: WorkerAuthority
    artifact_id: OpaqueId


class InputGrant(Strict):
    """Short-lived read access. The worker reads at most length bytes and verifies sha256
    before use; a mismatch is the attempt failure artifact_invalid.
    """

    grant_id: OpaqueId
    artifact: ArtifactReference
    transport: Literal["service_stream", "signed_url"]
    url: Annotated[str, Field(max_length=4096)]
    expires_at: datetime

    @model_validator(mode="after")
    def url_matches_transport(self):
        stream = f"{API_PREFIX}/internal/input-grants/{self.grant_id}/content"
        if self.transport == "service_stream" and self.url != stream:
            raise ValueError("a service stream uses the grant content route")
        if self.transport == "signed_url" and not self.url.startswith("https://"):
            raise ValueError("a signed URL must use HTTPS")
        return self


class HeartbeatResponse(Strict):
    lease_expires_at: datetime
    cancel_requested: bool


class ProgressBatch(Strict):
    authority: WorkerAuthority
    updates: tuple[ProgressUpdate, ...] = Field(min_length=1, max_length=100)


class ProgressResult(Strict):
    accepted: int
    duplicates: int
    rejected: int


class CompleteRequest(Strict):
    authority: WorkerAuthority
    manifest: ResultManifest


class CompleteResponse(Strict):
    result_id: OpaqueId
    manifest_digest: Sha256
    already_accepted: bool


class FailRequest(Strict):
    authority: WorkerAuthority
    category: FailureCategory
    reason_code: Code


class InlineModelRequest(Strict):
    """The provider request body as JSON; at most 256 KiB in canonical form."""

    encoding: Literal["json"]
    body: dict

    @model_validator(mode="after")
    def bounded(self):
        if len(canonical(self.body)) > MAX_INLINE_MODEL_REQUEST:
            raise ValueError("inline model request exceeds 256 KiB; stage it as an artifact")
        return self


class ArtifactModelRequest(Strict):
    """A request body staged under the attempt prefix as its exact canonical JSON bytes."""

    encoding: Literal["artifact"]
    artifact: ArtifactReference

    @model_validator(mode="after")
    def bounded(self):
        if self.artifact.media_type != "application/json":
            raise ValueError("a model request artifact is JSON")
        if self.artifact.length > MAX_ARTIFACT_MODEL_REQUEST:
            raise ValueError("model request artifact exceeds 8 MiB")
        return self


class ModelOperationRequest(Strict):
    """One logical model call. request_digest is SHA-256 of the canonical JSON body.

    The gateway recomputes it from the body it holds (inline, or fetched artifact bytes) and
    refuses a mismatch before any admission. The operation key is scoped to tenant and scan.
    """

    authority: WorkerAuthority
    operation_key: Annotated[str, Field(pattern=r"^[A-Za-z0-9:._-]{1,200}$")]
    request_digest: Sha256
    model_reference: Reference
    kind: Literal["advisory", "discovery"]
    request: Annotated[InlineModelRequest | ArtifactModelRequest, Field(discriminator="encoding")]

    @model_validator(mode="after")
    def artifact_is_the_digest(self):
        if (
            self.request.encoding == "artifact"
            and self.request.artifact.sha256 != self.request_digest
        ):
            raise ValueError("request artifact sha256 must equal request_digest")
        return self


class ModelOperationResponse(Strict):
    operation_key: str
    state: Literal["reserved", "dispatching", "succeeded", "known_failed", "unknown", "blocked"]
    blocked_reason: BlockedReason | None = None
    response_artifact_id: OpaqueId | None = None


class Empty(Strict):
    pass


class ContractRejected(VeriFlowError):
    """A request that breaks a contract rule; code and status go into the error body."""

    def __init__(self, code, status, message):
        super().__init__(message)
        self.code, self.status = code, status


def request_digest(body):
    return hashlib.sha256(canonical(body)).hexdigest()


def model_request_body(request, fetched=None):
    """The verified request body; fetched holds the artifact bytes for an artifact request.

    Inline: the canonical body must hash to request_digest. Artifact: the bytes must have the
    declared length and hash, and be the canonical form of one JSON object, so the digest
    identifies the exact payload that is sent.
    """
    if request.request.encoding == "json":
        body = request.request.body
        if request_digest(body) != request.request_digest:
            raise ContractRejected(
                "request_digest_mismatch", 422, "Request digest does not match the body"
            )
        return body
    artifact = request.request.artifact
    if fetched is None or len(fetched) != artifact.length:
        raise ContractRejected("request_artifact_invalid", 422, "Request artifact length differs")
    if hashlib.sha256(fetched).hexdigest() != request.request_digest:
        raise ContractRejected(
            "request_digest_mismatch", 422, "Request digest does not match the artifact"
        )
    try:
        body = json.loads(fetched)
    except ValueError:
        body = None
    if not isinstance(body, dict) or canonical(body) != fetched:
        raise ContractRejected(
            "request_not_canonical", 422, "Request artifact is not one canonical JSON object"
        )
    return body


@dataclass(frozen=True)
class StoredOperation:
    """The durable record of an admitted operation key."""

    operation_key: str
    kind: str
    model_reference: str
    request_digest: str
    state: str


def operation_outcome(stored, request):
    """new: admit it. replay: return the stored state; nothing is dispatched again.

    The same key with another body, kind or model is a conflict: 409, never dispatched, so a
    retried worker cannot change what an accepted key means.
    """
    if stored is None:
        return "new"
    if (stored.request_digest, stored.kind, stored.model_reference) != (
        request.request_digest,
        request.kind,
        request.model_reference,
    ):
        raise ContractRejected(
            "operation_key_conflict", 409, "Operation key is already bound to another request"
        )
    return "replay"


@dataclass(frozen=True)
class Route:
    method: Literal["GET", "POST", "PATCH"]
    path: str
    summary: str
    capability: Capability
    response: type[BaseModel] | None
    owner: str
    request: type[BaseModel] | None = None
    idempotency_key: bool = False
    if_match: bool = False
    internal: bool = False
    query: tuple[str, ...] = field(default=())
    media_type: str = "application/json"
    no_work: bool = False


PAGED = ("cursor", "limit")
R = Capability
ROUTES = (
    Route("GET", "/me", "Principal and scope", R.FLEET_READ, MeResponse, "F06"),
    Route(
        "GET",
        "/capabilities",
        "Capabilities and features",
        R.FLEET_READ,
        CapabilitiesResponse,
        "F06",
    ),
    Route("GET", "/catalogs", "Approved bounded choices", R.FLEET_READ, CatalogResponse, "F06"),
    Route(
        "POST",
        "/submission-previews",
        "Preview a submission; no network or model use",
        R.SCAN_SUBMIT,
        PreviewResponse,
        "F06",
        PreviewRequest,
    ),
    Route(
        "POST",
        "/submissions",
        "Submit a preview",
        R.SCAN_SUBMIT,
        SubmissionView,
        "F06",
        SubmissionRequest,
        idempotency_key=True,
    ),
    Route(
        "GET",
        "/submissions",
        "List submissions",
        R.FLEET_READ,
        page(SubmissionView),
        "F06",
        query=PAGED,
    ),
    Route(
        "GET", "/submissions/{submission_id}", "One submission", R.FLEET_READ, SubmissionView, "F06"
    ),
    Route(
        "GET",
        "/submissions/{submission_id}/items",
        "Every row outcome",
        R.FLEET_READ,
        page(SubmissionItemView),
        "F06",
        query=PAGED,
    ),
    Route(
        "GET",
        "/submissions/by-key/{idempotency_key}",
        "Recover a lost response",
        R.SCAN_SUBMIT,
        SubmissionView,
        "F06",
    ),
    Route(
        "GET",
        "/scans",
        "List scans",
        R.FLEET_READ,
        page(ScanSummary),
        "F06",
        query=(*PAGED, "submission_id", "repository_id", "status", "policy_id", "since"),
    ),
    Route("GET", "/scans/{scan_id}", "One scan", R.FLEET_READ, ScanDetail, "F06"),
    Route(
        "GET",
        "/scans/{scan_id}/jobs",
        "Jobs and attempts",
        R.FLEET_READ,
        page(JobView),
        "F06",
        query=PAGED,
    ),
    Route(
        "GET",
        "/scans/{scan_id}/events",
        "Durable transitions",
        R.FLEET_READ,
        page(EventRecord),
        "F06",
        query=PAGED,
    ),
    Route(
        "GET",
        "/scans/{scan_id}/monitoring",
        "Live monitoring snapshot",
        R.FLEET_READ,
        MonitoringSnapshot,
        "F06",
    ),
    Route(
        "GET",
        "/scans/{scan_id}/logs",
        "Bounded log feed",
        R.FLEET_READ,
        LogPage,
        "F06",
        query=("cursor", "limit", "attempt_id"),
    ),
    Route(
        "POST",
        "/scans/{scan_id}/actions",
        "Pause, resume, cancel or retry",
        R.SCAN_CONTROL,
        ActionReceipt,
        "F06",
        ActionRequest,
        idempotency_key=True,
        if_match=True,
    ),
    Route(
        "GET",
        "/artifacts/{artifact_id}",
        "Verified download; source needs source access",
        R.FLEET_READ,
        None,
        "F06",
        media_type="application/octet-stream",
    ),
    Route("GET", "/policies", "List policies", R.FLEET_READ, page(PolicyView), "F06", query=PAGED),
    Route(
        "GET",
        "/policies/{policy_id}/versions",
        "Published and retired versions",
        R.FLEET_READ,
        page(PolicyVersionView),
        "F06",
        query=PAGED,
    ),
    Route(
        "POST",
        "/policies",
        "Create a policy and its first draft",
        R.POLICY_WRITE,
        DraftView,
        "F06",
        PolicyCreate,
        idempotency_key=True,
    ),
    Route(
        "POST",
        "/policies/{policy_id}/drafts",
        "Clone a version into a draft",
        R.POLICY_WRITE,
        DraftView,
        "F06",
        DraftClone,
        idempotency_key=True,
    ),
    Route(
        "PATCH",
        "/policy-drafts/{draft_id}",
        "Edit a draft",
        R.POLICY_WRITE,
        DraftView,
        "F06",
        DraftPatch,
        idempotency_key=True,
        if_match=True,
    ),
    Route(
        "POST",
        "/policy-drafts/{draft_id}/validate",
        "Field validation",
        R.POLICY_WRITE,
        ValidationResult,
        "F06",
        Empty,
    ),
    Route(
        "POST",
        "/policy-drafts/{draft_id}/publish",
        "Freeze an immutable version",
        R.POLICY_PUBLISH,
        PolicyVersionView,
        "F06",
        Empty,
        idempotency_key=True,
        if_match=True,
    ),
    Route(
        "POST",
        "/policies/{policy_id}/versions/{version}/retire",
        "Stop new submissions",
        R.POLICY_PUBLISH,
        PolicyVersionView,
        "F06",
        RetireRequest,
        idempotency_key=True,
        if_match=True,
    ),
    Route(
        "GET", "/schedules", "List schedules", R.FLEET_READ, page(ScheduleView), "F07", query=PAGED
    ),
    Route(
        "POST",
        "/schedules",
        "Create a schedule",
        R.SCHEDULE_WRITE,
        ScheduleView,
        "F07",
        ScheduleWrite,
        idempotency_key=True,
    ),
    Route(
        "PATCH",
        "/schedules/{schedule_id}",
        "New revision for future occurrences",
        R.SCHEDULE_WRITE,
        ScheduleView,
        "F07",
        ScheduleWrite,
        idempotency_key=True,
        if_match=True,
    ),
    Route(
        "GET",
        "/schedules/{schedule_id}/occurrences",
        "Occurrence history",
        R.FLEET_READ,
        page(OccurrenceView),
        "F07",
        query=PAGED,
    ),
    Route(
        "GET",
        "/integrations",
        "Reference names and health; no secret values",
        R.FLEET_READ,
        page(IntegrationView),
        "F07",
        query=PAGED,
    ),
    Route("GET", "/budgets", "Scoped budgets", R.BUDGET_READ, page(BudgetView), "F08", query=PAGED),
    Route(
        "GET",
        "/budgets/{budget_id}/ledger",
        "Ledger entries",
        R.BUDGET_READ,
        page(LedgerEntry),
        "F08",
        query=PAGED,
    ),
    Route(
        "PATCH",
        "/budgets/{budget_id}",
        "Audited limit revision",
        R.BUDGET_WRITE,
        BudgetView,
        "F08",
        BudgetPatch,
        idempotency_key=True,
        if_match=True,
    ),
    Route(
        "GET",
        "/repositories",
        "Repository summaries",
        R.FLEET_READ,
        page(RepositoryView),
        "F10",
        query=(*PAGED, "status"),
    ),
    Route(
        "GET",
        "/repositories/{repository_id}/history",
        "Comparable results",
        R.FLEET_READ,
        page(ScanSummary),
        "F10",
        query=PAGED,
    ),
    Route("GET", "/portfolio", "Scoped portfolio counts", R.FLEET_READ, PortfolioView, "F10"),
    Route("GET", "/health", "Pools, queues and alerts", R.FLEET_HEALTH_READ, HealthView, "F10"),
    Route(
        "POST",
        "/exports",
        "Durable export job",
        R.FLEET_READ,
        ExportView,
        "F10",
        ExportRequest,
        idempotency_key=True,
    ),
    Route("GET", "/exports/{export_id}", "Export state", R.FLEET_READ, ExportView, "F10"),
    Route(
        "GET",
        "/audit",
        "Configuration and control history",
        R.AUDIT_READ,
        page(AuditEntry),
        "F06",
        query=PAGED,
    ),
    Route(
        "POST",
        "/admin/dispatch-controls",
        "Suspend or drain dispatch",
        R.FLEET_ADMIN,
        DispatchControlView,
        "F13",
        DispatchControl,
        idempotency_key=True,
        if_match=True,
    ),
    Route(
        "POST",
        "/internal/jobs/claim",
        "Claim eligible work",
        R.WORKER_CLAIM,
        ClaimResponse,
        "F06",
        ClaimRequest,
        internal=True,
        no_work=True,
    ),
    Route(
        "POST",
        "/internal/jobs/{job_id}/input-grants",
        "Grant read access to an input of the live claim",
        R.WORKER_CLAIM,
        InputGrant,
        "F06",
        InputGrantRequest,
        internal=True,
    ),
    Route(
        "GET",
        "/internal/input-grants/{grant_id}/content",
        "Stream a granted input; bounded by its length",
        R.WORKER_CLAIM,
        None,
        "F06",
        internal=True,
        media_type="application/octet-stream",
    ),
    Route(
        "POST",
        "/internal/jobs/{job_id}/heartbeat",
        "Renew a live lease",
        R.WORKER_CLAIM,
        HeartbeatResponse,
        "F06",
        WorkerAuthority,
        internal=True,
    ),
    Route(
        "POST",
        "/internal/jobs/{job_id}/progress",
        "Report progress",
        R.WORKER_CLAIM,
        ProgressResult,
        "F06",
        ProgressBatch,
        internal=True,
    ),
    Route(
        "POST",
        "/internal/jobs/{job_id}/complete",
        "Request publication",
        R.WORKER_CLAIM,
        CompleteResponse,
        "F06",
        CompleteRequest,
        internal=True,
    ),
    Route(
        "POST",
        "/internal/jobs/{job_id}/fail",
        "Report a failure",
        R.WORKER_CLAIM,
        Empty,
        "F06",
        FailRequest,
        internal=True,
    ),
    Route(
        "POST",
        "/internal/model-operations",
        "Admit one model call",
        R.WORKER_CLAIM,
        ModelOperationResponse,
        "F09",
        ModelOperationRequest,
        internal=True,
    ),
)
ERRORS = {
    "401": "Missing or expired authentication",
    "403": "Operation denied",
    "404": "Absent or concealed resource",
    "409": "Idempotency or state conflict",
    "412": "Stale version",
    "422": "Field validation",
    "429": "Throttled; honour Retry-After",
    "503": "Dependency unavailable",
}


def operation_id(route):
    words = [
        f"by_{part.strip('{}')}" if part.startswith("{") else part.replace("-", "_")
        for part in route.path.split("/")
        if part
    ]
    return "_".join([route.method.lower(), *words])


def openapi():
    """The v1 contract as OpenAPI 3.1; every route lists its owning slice and capability."""
    models = {ErrorBody}
    for route in ROUTES:
        models.update(m for m in (route.request, route.response) if m is not None)
    ordered = sorted(models, key=lambda m: m.__name__)
    _, defs = models_json_schema(
        [(m, "validation") for m in ordered], ref_template="#/components/schemas/{model}"
    )

    def ref(model):
        return {"$ref": f"#/components/schemas/{model.__name__}"}

    error = {"content": {"application/json": {"schema": ref(ErrorBody)}}}
    paths = {}
    for route in ROUTES:
        parameters = [
            {"name": name.strip("{}"), "in": "path", "required": True, "schema": {"type": "string"}}
            for name in route.path.split("/")
            if name.startswith("{")
        ]
        parameters += [
            {"name": name, "in": "query", "required": False, "schema": {"type": "string"}}
            for name in route.query
        ]
        if route.idempotency_key:
            parameters.append(
                {
                    "name": "Idempotency-Key",
                    "in": "header",
                    "required": True,
                    "schema": {"type": "string", "maxLength": 128},
                }
            )
        if route.if_match:
            parameters.append(
                {"name": "If-Match", "in": "header", "required": True, "schema": {"type": "string"}}
            )
        success = {"description": "OK"}
        if route.response is not None:
            success["content"] = {route.media_type: {"schema": ref(route.response)}}
        else:
            success["content"] = {
                route.media_type: {"schema": {"type": "string", "format": "binary"}}
            }
        operation = {
            "operationId": operation_id(route),
            "summary": route.summary,
            "parameters": parameters,
            "responses": {"200": success}
            | (
                {
                    "204": {
                        "description": "No eligible work; not an error",
                        "headers": {
                            "Retry-After": {
                                "description": NO_WORK_RETRY_AFTER,
                                "schema": {"type": "integer", "minimum": 1},
                            }
                        },
                    }
                }
                if route.no_work
                else {}
            )
            | {code: {"description": text, **error} for code, text in ERRORS.items()},
            "x-veriflow-capability": route.capability.value,
            "x-veriflow-slice": route.owner,
            "x-veriflow-internal": route.internal,
            "security": [{"workerCredential": []}]
            if route.internal
            else [{"browserSession": []}, {"bearerToken": []}],
        }
        if route.request is not None:
            operation["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": ref(route.request)}},
            }
        paths.setdefault(API_PREFIX + route.path, {})[route.method.lower()] = operation
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "VeriFlow fleet API",
            "version": "1",
            "description": "Contract only: no route is served until its owning slice ships. "
            "Results are discovery candidates and advisory outcomes, never safety verdicts.",
        },
        "paths": paths,
        "components": {
            "schemas": defs["$defs"],
            "securitySchemes": {
                "browserSession": {"type": "apiKey", "in": "cookie", "name": "veriflow_session"},
                "bearerToken": {"type": "http", "scheme": "bearer"},
                "workerCredential": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Service credential; never a user session",
                },
            },
        },
    }
