"""The code-owned repository-scan-v1 template, its policy settings and their pinned identity."""

from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import Field, ValidationError

from veriflow.fleet.config import Reference, profile_catalog, secret_keys
from veriflow.fleet.contracts import Phase, ProfileId, Strict, digest

TEMPLATE_ID = "repository-scan-v1"
TEMPLATE_VERSION = 1
PHASES = (Phase.ACQUIRE_VERIFY, Phase.SELECT, Phase.SCAN, Phase.MODEL, Phase.PUBLISH)
MODEL_MODES = ("off", "advisory", "discovery", "both")


class Deadlines(Strict):
    extraction_timeout_seconds: int = Field(ge=1, le=3600)
    query_timeout_seconds: int = Field(ge=1, le=3600)
    overall_deadline_seconds: int = Field(ge=60, le=86_400)


class ModelCaps(Strict):
    max_requests: int = Field(ge=0, le=100_000)
    max_micro_usd: int = Field(ge=0, le=1_000_000_000_000)


class PolicySettings(Strict):
    """Every field is explicit; nothing falls back to a local CSV pipeline default."""

    template_id: Literal["repository-scan-v1"]
    template_version: Literal[1]
    profiles: Literal["auto"] | tuple[ProfileId, ...]
    evidence_mode: Literal["strict", "degraded_allowed"]
    model_mode: Literal["off", "advisory", "discovery", "both"]
    model_reference: Reference | None
    ungated_triage: bool
    source_transmission: Literal["none", "approved_gateway"]
    classifications: tuple[Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")], ...] = Field(
        min_length=1, max_length=32
    )
    resource_class: Reference
    deadlines: Deadlines
    retry_ceiling: int = Field(ge=0, le=10)
    model_caps: ModelCaps
    triage_concurrency: int = Field(ge=1, le=32)
    result_reuse: Literal["never", "same_identity"]


@dataclass(frozen=True)
class FieldError:
    field: str
    code: str
    message: str

    def as_dict(self):
        return {"field": self.field, "code": self.code, "message": self.message}


def catalog_problems(settings, catalog):
    """Rules that need the approved catalog; each is a field error, never an exception."""
    errors = []

    def add(field, code, message):
        errors.append(FieldError(field, code, message))

    known = {item["profile_id"] for item in profile_catalog()}
    if settings.profiles != "auto":
        if not settings.profiles:
            add("profiles", "empty", "Select at least one profile or auto")
        if len(set(settings.profiles)) != len(settings.profiles):
            add("profiles", "duplicate", "A profile is listed twice")
        for index, profile in enumerate(settings.profiles):
            if profile not in known:
                add(f"profiles.{index}", "not_approved", "Profile is not in the packaged catalog")
    for index, label in enumerate(settings.classifications):
        if label not in catalog.classifications:
            add(f"classifications.{index}", "not_approved", "Classification is not defined")
    resource = catalog.resource_class(settings.resource_class)
    if resource is None:
        add("resource_class", "not_approved", "Resource class is not approved")
    elif settings.deadlines.overall_deadline_seconds > resource.max_overall_deadline_seconds:
        add("deadlines.overall_deadline_seconds", "too_large", "Exceeds the resource class limit")
    limits = catalog.limits
    if settings.deadlines.extraction_timeout_seconds > limits.max_extraction_timeout_seconds:
        add("deadlines.extraction_timeout_seconds", "too_large", "Exceeds the fleet limit")
    if settings.deadlines.query_timeout_seconds > limits.max_query_timeout_seconds:
        add("deadlines.query_timeout_seconds", "too_large", "Exceeds the fleet limit")
    if settings.retry_ceiling > limits.max_retry_ceiling:
        add("retry_ceiling", "too_large", "Exceeds the fleet limit")
    if settings.triage_concurrency > limits.max_triage_concurrency:
        add("triage_concurrency", "too_large", "Exceeds the fleet limit")
    if settings.model_caps.max_requests > limits.max_requests_per_run:
        add("model_caps.max_requests", "too_large", "Exceeds the fleet limit")
    if settings.model_caps.max_micro_usd > limits.max_micro_usd_per_run:
        add("model_caps.max_micro_usd", "too_large", "Exceeds the fleet limit")
    if settings.model_mode == "off":
        if settings.model_reference is not None:
            add("model_reference", "not_allowed", "Model mode off takes no model reference")
        if settings.source_transmission != "none":
            add("source_transmission", "not_allowed", "Model mode off transmits no source")
        if settings.model_caps.max_requests or settings.model_caps.max_micro_usd:
            add("model_caps", "not_allowed", "Model mode off has zero request and money caps")
        if settings.ungated_triage:
            add("ungated_triage", "not_allowed", "Model mode off runs no triage")
        if settings.evidence_mode != "strict":
            add("evidence_mode", "not_allowed", "Degraded evidence applies only to model use")
    else:
        model = catalog.model(settings.model_reference) if settings.model_reference else None
        if settings.model_reference is None:
            add("model_reference", "required", "Model use needs an approved model reference")
        elif model is None:
            add("model_reference", "not_approved", "Model reference is not approved")
        if settings.source_transmission != "approved_gateway":
            add("source_transmission", "required", "Model use sends source only via the gateway")
        if settings.model_caps.max_requests < 1 or settings.model_caps.max_micro_usd < 1:
            add("model_caps", "required", "Model use needs positive request and money caps")
        if model is not None:
            for index, label in enumerate(settings.classifications):
                if label not in model.allowed_classifications:
                    add(
                        f"classifications.{index}",
                        "not_allowed_for_model",
                        "The model reference does not allow this classification",
                    )
        if settings.ungated_triage and settings.model_mode == "discovery":
            add("ungated_triage", "not_allowed", "Discovery-only mode runs no advisory triage")
    return errors


def validate(document, catalog):
    """Settings and an empty list, or None and field errors; field values are never echoed."""
    secrets = secret_keys(document)
    if secrets:
        return None, [
            FieldError(path, "secret_field", "Secret values are not accepted") for path in secrets
        ]
    try:
        settings = PolicySettings.model_validate(document, strict=False)
    except ValidationError as exc:
        return None, [
            FieldError(
                ".".join(str(part) for part in error["loc"]) or "settings",
                error["type"],
                error["msg"] if error["type"] != "extra_forbidden" else "Unknown field",
            )
            for error in exc.errors()
        ]
    errors = catalog_problems(settings, catalog)
    return (None, errors) if errors else (settings, [])


def selected_profiles(settings):
    catalog = profile_catalog()
    if settings.profiles == "auto":
        return [item for item in catalog if item["selection"] == "auto"]
    chosen = set(settings.profiles)
    return [item for item in catalog if item["profile_id"] in chosen]


def identity(settings, catalog):
    """Everything that affects results: settings, template, pinned queries, tools and model.

    Credential values may rotate behind a reference without changing it; the reference name
    and the model version do change it.
    """
    model = catalog.model(settings.model_reference) if settings.model_reference else None
    return {
        "template": [TEMPLATE_ID, TEMPLATE_VERSION],
        "settings": settings.model_dump(mode="json"),
        "profile_catalog_sha256": catalog.profile_catalog_sha256,
        "profiles": [
            [item["profile_id"], item["query_sha256"]] for item in selected_profiles(settings)
        ],
        "tools": catalog.tools.model_dump(mode="json"),
        "resource_class": catalog.resource_class(settings.resource_class).model_dump(mode="json"),
        "model": None
        if model is None
        else model.model_dump(mode="json", exclude={"credential_reference"}),
    }


def policy_digest(settings, catalog):
    return digest(identity(settings, catalog))


@dataclass(frozen=True)
class ExecutionPlan:
    """What a worker passes to the local pipeline; advisory and discovery are explicit."""

    pipeline: dict
    advisory_enabled: bool
    discovery_enabled: bool
    overall_deadline_seconds: int


def execution_plan(settings, catalog):
    """PipelineOptions fields from a validated policy; no local default is inherited."""
    resource = catalog.resource_class(settings.resource_class)
    advisory = settings.model_mode in {"advisory", "both"}
    return ExecutionPlan(
        pipeline={
            "unmetered": False,
            "allow_degraded_evidence": advisory and settings.evidence_mode == "degraded_allowed",
            "ungated_triage": advisory and settings.ungated_triage,
            "rescan_empty": False,
            "reimport": False,
            "force_reimport": False,
            "retry_unknown": False,
            "extraction_timeout": settings.deadlines.extraction_timeout_seconds,
            "query_timeout": settings.deadlines.query_timeout_seconds,
            "budget_micro_usd": settings.model_caps.max_micro_usd,
            "max_requests": settings.model_caps.max_requests,
            "check_connectivity": False,
            "triage_concurrency": settings.triage_concurrency,
            "share_cpg": True,
            "joern_heap_mb": resource.joern_heap_mb,
            "overlap_scan_triage": False,
        },
        advisory_enabled=advisory,
        discovery_enabled=settings.model_mode in {"discovery", "both"},
        overall_deadline_seconds=settings.deadlines.overall_deadline_seconds,
    )
