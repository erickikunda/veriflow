"""Operator-authored fleet configuration: approved catalogs, limits and role bindings."""

import json
import re
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, ValidationError, model_validator

from veriflow import joern_profiles
from veriflow.domain import VeriFlowError
from veriflow.fleet.contracts import Capability, OpaqueId, Sha256, Strict, digest

MAX_CONFIG_BYTES = 256 * 1024
SAFE_PATH = r"^[A-Za-z0-9._/-]+$"
# Configuration names references to secrets; it never holds a secret value.
SECRET_KEY = re.compile(
    r"(^|_)(api_?key|secret|password|passwd|private_?key|access_?token|refresh_?token|"
    r"client_?secret|bearer|credential_?value)($|_)",
    re.IGNORECASE,
)
Reference = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")]
Classification = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")]


class ResourceClass(Strict):
    id: Reference
    cpu_millicores: int = Field(ge=250, le=64_000)
    memory_mb: int = Field(ge=1024, le=262_144)
    scratch_mb: int = Field(ge=1024, le=1_048_576)
    joern_heap_mb: int = Field(ge=1024, le=262_144)
    max_overall_deadline_seconds: int = Field(ge=60, le=86_400)

    @model_validator(mode="after")
    def heap_fits(self):
        if self.joern_heap_mb >= self.memory_mb:
            raise ValueError("joern_heap_mb must leave memory for the pipeline process")
        return self


class ModelReference(Strict):
    """An approved model; the credential is a reference name resolved outside the config."""

    id: Reference
    version: int = Field(ge=1)
    provider: Literal["openai", "anthropic", "ollama"]
    model: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._:/-]+$")
    credential_reference: Reference | None
    allowed_classifications: tuple[Classification, ...] = Field(min_length=1, max_length=32)
    max_output_tokens: int = Field(ge=128, le=8192)
    input_micro_usd_per_1k: int = Field(ge=0, le=1_000_000_000)
    output_micro_usd_per_1k: int = Field(ge=0, le=1_000_000_000)

    @model_validator(mode="after")
    def hosted_needs_credential(self):
        if self.provider != "ollama" and self.credential_reference is None:
            raise ValueError("a hosted provider needs a credential_reference")
        return self


class Limits(Strict):
    """Server-enforced ceilings; a policy can only choose values inside them."""

    max_retry_ceiling: int = Field(ge=0, le=10)
    max_requests_per_run: int = Field(ge=0, le=100_000)
    max_micro_usd_per_run: int = Field(ge=0, le=1_000_000_000_000)
    max_triage_concurrency: int = Field(ge=1, le=32)
    max_rows_per_submission: int = Field(ge=1, le=1000)
    max_extraction_timeout_seconds: int = Field(ge=1, le=3600)
    max_query_timeout_seconds: int = Field(ge=1, le=3600)


class Tools(Strict):
    joern_version: str = Field(pattern=r"^[0-9]+(\.[0-9]+){1,3}$")
    image_digest: Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")] | None = None


class Catalog(Strict):
    profile_catalog_sha256: Sha256
    tools: Tools
    classifications: tuple[Classification, ...] = Field(min_length=1, max_length=32)
    resource_classes: tuple[ResourceClass, ...] = Field(min_length=1, max_length=16)
    model_references: tuple[ModelReference, ...] = Field(default=(), max_length=32)
    limits: Limits

    @model_validator(mode="after")
    def references_are_consistent(self):
        for name, items in (
            ("resource class", self.resource_classes),
            ("model reference", self.model_references),
        ):
            ids = [item.id for item in items]
            if len(ids) != len(set(ids)):
                raise ValueError(f"duplicate {name} id")
        allowed = set(self.classifications)
        for model in self.model_references:
            if not set(model.allowed_classifications) <= allowed:
                raise ValueError("a model allows a classification the catalog does not define")
        return self

    def resource_class(self, ref):
        return next((item for item in self.resource_classes if item.id == ref), None)

    def model(self, ref):
        return next((item for item in self.model_references if item.id == ref), None)


class Binding(Strict):
    """A principal's capabilities in one tenant scope; presets, not an inheritance chain."""

    principal: Annotated[str, Field(pattern=r"^[A-Za-z0-9._:@-]{1,128}$")]
    tenant_id: OpaqueId | None
    service: bool = False
    capabilities: tuple[Capability, ...] = Field(min_length=1, max_length=len(Capability))
    repositories: tuple[Annotated[str, Field(pattern=r"^[A-Za-z0-9._/-]{1,200}$")], ...] | None

    @model_validator(mode="after")
    def separated(self):
        worker = Capability.WORKER_CLAIM in self.capabilities
        if self.service != worker or (worker and len(self.capabilities) != 1):
            raise ValueError("only a service binding holds worker.claim, and nothing else")
        if not self.service and self.tenant_id is None:
            raise ValueError("a user binding needs a tenant")
        return self


class ArtifactBackend(Strict):
    kind: Literal["gcs", "filesystem"]
    bucket: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$")] | None = None
    # Filesystem only (development and tests): the directory that holds the objects.
    directory: Annotated[str, Field(min_length=1, max_length=1024, pattern=SAFE_PATH)] | None = None
    prefix: Annotated[str, Field(pattern=r"^[A-Za-z0-9._/-]{0,200}$")] = ""
    # Orphan cleanup reports first; deletion needs an explicit operator setting.
    orphan_cleanup: Literal["report_only", "delete"] = "report_only"
    orphan_grace_seconds: int = Field(default=86_400, ge=3600, le=30 * 86_400)

    @model_validator(mode="after")
    def backend_location(self):
        if (self.kind == "gcs") != (self.bucket is not None):
            raise ValueError("a bucket is set exactly for the gcs backend")
        if (self.kind == "filesystem") != (self.directory is not None):
            raise ValueError("a directory is set exactly for the filesystem backend")
        if any(part in {".", ".."} for part in self.prefix.split("/")):
            raise ValueError("prefix must not traverse")
        return self


class DatabaseSettings(Strict):
    """Bounded pool and per-session deadlines; no transaction may wait unbounded."""

    pool_size: int = Field(default=5, ge=1, le=50)
    max_overflow: int = Field(default=5, ge=0, le=50)
    pool_timeout_seconds: int = Field(default=10, ge=1, le=60)
    connect_timeout_seconds: int = Field(default=5, ge=1, le=60)
    statement_timeout_ms: int = Field(default=5000, ge=100, le=60_000)
    lock_timeout_ms: int = Field(default=2000, ge=10, le=60_000)
    idle_in_transaction_timeout_ms: int = Field(default=10_000, ge=100, le=600_000)


class QueueSettings(Strict):
    """Lease, retry and fairness bounds for the job queue."""

    lease_seconds: int = Field(default=120, ge=10, le=3600)
    backoff_base_seconds: int = Field(default=30, ge=1, le=3600)
    backoff_max_seconds: int = Field(default=900, ge=1, le=86_400)
    max_active_per_tenant: int = Field(default=20, ge=1, le=10_000)
    max_active_per_pool: int = Field(default=50, ge=1, le=10_000)
    # A waiting job gains one priority point per this many seconds, so none starves.
    aging_seconds: int = Field(default=60, ge=1, le=86_400)
    claim_candidates: int = Field(default=20, ge=1, le=200)
    reconcile_batch: int = Field(default=100, ge=1, le=10_000)

    @model_validator(mode="after")
    def backoff_ordered(self):
        if self.backoff_base_seconds > self.backoff_max_seconds:
            raise ValueError("backoff_base_seconds exceeds backoff_max_seconds")
        return self


EnvName = Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]


class FleetConfig(Strict):
    schema_version: Literal["1"]
    config_kind: Literal["fleet_config"]
    deployment_profile: Literal["development", "production"]
    development_credentials: bool = False
    # Environment variable names; the URLs (with credentials) are never in the file.
    database_url_env: EnvName
    migration_database_url_env: EnvName | None = None
    database: DatabaseSettings = DatabaseSettings()
    queue: QueueSettings = QueueSettings()
    artifact_backend: ArtifactBackend
    tenants: tuple[OpaqueId, ...] = Field(min_length=1, max_length=1000)
    bindings: tuple[Binding, ...] = Field(max_length=10_000)
    catalog: Catalog

    @model_validator(mode="after")
    def production_rules(self):
        if self.deployment_profile == "production":
            if self.development_credentials:
                raise ValueError("development credentials are rejected in production")
            if self.artifact_backend.kind == "filesystem":
                raise ValueError("filesystem artifacts are for development and tests only")
        if self.migration_database_url_env == self.database_url_env:
            raise ValueError("the migration role needs its own database URL")
        known = set(self.tenants)
        if any(b.tenant_id is not None and b.tenant_id not in known for b in self.bindings):
            raise ValueError("a binding names an unknown tenant")
        return self


def secret_keys(value, path=""):
    """Paths of keys that look like secret values, anywhere in a decoded document."""
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            here = f"{path}.{key}" if path else str(key)
            if SECRET_KEY.search(str(key)):
                found.append(here)
            found.extend(secret_keys(item, here))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(secret_keys(item, f"{path}[{index}]"))
    return found


def profile_catalog():
    """Identity of every packaged Joern profile and its query digest, in selection order."""
    return [
        {
            "profile_id": f"{b.language}/{b.name}",
            "rule_id": b.rule_id,
            "query_sha256": b.query_sha256,
            "selection": b.selection,
        }
        for b in joern_profiles.packaged()
    ]


def profile_catalog_sha256():
    return digest(profile_catalog())


def decode(raw, model, label):
    """Validate JSON bytes; errors name fields and error types, never input values."""
    try:
        document = json.loads(raw)
    except ValueError:
        raise VeriFlowError(f"{label} is not valid JSON") from None
    secrets = secret_keys(document)
    if secrets:
        raise VeriFlowError(f"{label} holds secret-like fields: {', '.join(secrets[:5])}")
    try:
        return model.model_validate_json(raw)
    except ValidationError as exc:
        raise VeriFlowError(f"{label} is invalid: {field_problems(exc)}") from None


def field_problems(exc, limit=10):
    return "; ".join(
        f"{'.'.join(str(part) for part in error['loc']) or 'document'}: {error['type']}"
        for error in exc.errors()[:limit]
    )


def load(path):
    """The fleet configuration, after its pinned profile catalog matches the packaged one."""
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_CONFIG_BYTES + 1)
    if len(raw) > MAX_CONFIG_BYTES:
        raise VeriFlowError("Fleet configuration exceeds 256 KiB")
    config = decode(raw, FleetConfig, "Fleet configuration")
    if config.catalog.profile_catalog_sha256 != profile_catalog_sha256():
        raise VeriFlowError(
            "Packaged profile catalog changed; review it and update profile_catalog_sha256"
        )
    from veriflow import joern

    if config.catalog.tools.joern_version != joern.VERSION:
        raise VeriFlowError("Configured Joern version differs from the packaged scanner")
    return config
