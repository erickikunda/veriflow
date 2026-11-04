import hashlib
import json

import pytest
from pydantic import ValidationError

from veriflow import llm_discovery, models
from veriflow.bundles import canonical
from veriflow.fleet.contracts import API_PREFIX
from veriflow.fleet.schemas import (
    MAX_INLINE_MODEL_REQUEST,
    ROUTES,
    ClaimResponse,
    ContractRejected,
    InputGrant,
    ModelOperationRequest,
    StoredOperation,
    model_request_body,
    openapi,
    operation_outcome,
    request_digest,
)

POLICY = {
    "template_id": "repository-scan-v1",
    "template_version": 1,
    "profiles": "auto",
    "evidence_mode": "strict",
    "model_mode": "off",
    "model_reference": None,
    "ungated_triage": False,
    "source_transmission": "none",
    "classifications": ["synthetic"],
    "resource_class": "standard",
    "deadlines": {
        "extraction_timeout_seconds": 300,
        "query_timeout_seconds": 600,
        "overall_deadline_seconds": 3600,
    },
    "retry_ceiling": 2,
    "model_caps": {"max_requests": 0, "max_micro_usd": 0},
    "triage_concurrency": 1,
    "result_reuse": "never",
}
ARCHIVE = {
    "artifact_id": "artifact-0001",
    "sha256": "a" * 64,
    "length": 4096,
    "media_type": "application/zip",
}
RECEIPT = {
    "artifact_id": "artifact-0002",
    "sha256": "e" * 64,
    "length": 512,
    "media_type": "application/json",
}
ACQUISITION = {
    "kind": "acquisition",
    "source": {
        "integration_id": "integration-git",
        "kind": "git",
        "locator": "synthetic/service-a",
        "requested_revision": "main",
    },
    "max_archive_bytes": 1024 * 1024 * 1024,
}
SCAN = {
    "kind": "scan",
    "identity": {"kind": "git", "sha256": "a" * 64, "revision": "b" * 40},
    "archive": ARCHIVE,
    "receipt": RECEIPT,
}


def claim(stage="repository_scan", input_=SCAN, **changes):
    return {
        "job": {
            "job_id": "job-00000001",
            "tenant_id": "tenant-a00",
            "scan_id": "scan-0000001",
            "stage": stage,
            "logical_key": f"scan-0000001:{stage}",
            "state": "running",
            "priority": 50,
            "eligible_at": "2026-11-04T00:00:00Z",
            "resource_class": "standard",
            "required_capabilities": [],
            "retry_limit": 2,
            "attempts_used": 1,
            "execution_epoch": 1,
        },
        "attempt": {
            "attempt_id": "attempt-0001",
            "job_id": "job-00000001",
            "attempt_number": 1,
            "owner": "worker-1",
            "generation": 1,
            "execution_epoch": 1,
            "lease_expires_at": "2026-11-04T00:05:00Z",
            "started_at": "2026-11-04T00:00:00Z",
        },
        "policy_settings": POLICY,
        "policy_digest": "c" * 64,
        "input": input_,
        **changes,
    }


def parse(document):
    return ClaimResponse.model_validate_json(json.dumps(document))


# 1. Stage-specific inputs and worker retrieval


def test_acquisition_claim_has_a_source_and_no_hash_yet():
    parsed = parse(claim("acquire", ACQUISITION))
    assert parsed.input.source.locator == "synthetic/service-a"
    assert not hasattr(parsed.input, "identity")


def test_scan_claim_names_a_verified_archive_and_its_receipt():
    parsed = parse(claim())
    assert parsed.input.archive.artifact_id == "artifact-0001"
    assert parsed.input.receipt.media_type == "application/json"


@pytest.mark.parametrize(
    ("stage", "input_"),
    [("acquire", SCAN), ("repository_scan", ACQUISITION)],
)
def test_input_kind_must_match_the_stage(stage, input_):
    with pytest.raises(ValidationError, match="does not match the job stage"):
        parse(claim(stage, input_))


@pytest.mark.parametrize(
    "change",
    [
        {"archive": {**ARCHIVE, "sha256": "f" * 64}},
        {"archive": {**ARCHIVE, "media_type": "text/html"}},
        {"receipt": {**RECEIPT, "media_type": "application/zip"}},
        {"archive": {**ARCHIVE, "sha256": "etag-1"}},
        {"archive": {**ARCHIVE, "length": -1}},
        {"identity": None},
    ],
)
def test_scan_input_must_be_the_verified_archive(change):
    with pytest.raises(ValidationError):
        parse(claim(input_={**SCAN, **change}))


@pytest.mark.parametrize(
    "source",
    [
        {"locator": "../other-tenant/repo"},
        {"locator": "/etc/passwd"},
        {"locator": "https://user:token@evil.example/repo"},
        {"locator": "git@evil.example:repo"},
        {"locator": "a//b"},
        {"requested_revision": "../../refs"},
        {"requested_revision": "main;rm -rf /"},
        {"kind": "http"},
        {"url": "https://evil.example/repo.git"},
        {"credential": "token"},
    ],
)
def test_acquisition_source_cannot_name_hosts_credentials_or_paths(source):
    document = {**ACQUISITION, "source": {**ACQUISITION["source"], **source}}
    with pytest.raises(ValidationError):
        parse(claim("acquire", document))


def grant(**changes):
    return {
        "grant_id": "grant-000001",
        "artifact": ARCHIVE,
        "transport": "service_stream",
        "url": f"{API_PREFIX}/internal/input-grants/grant-000001/content",
        "expires_at": "2026-11-04T00:05:00Z",
        **changes,
    }


def test_input_grant_urls_match_their_transport():
    InputGrant.model_validate_json(json.dumps(grant()))
    InputGrant.model_validate_json(
        json.dumps(grant(transport="signed_url", url="https://storage.example/o?sig=x"))
    )
    for bad in (
        grant(url=f"{API_PREFIX}/internal/input-grants/other-grant/content"),
        grant(url="https://storage.example/o"),
        grant(transport="signed_url", url="http://storage.example/o"),
        grant(transport="signed_url", url="file:///etc/passwd"),
    ):
        with pytest.raises(ValidationError):
            InputGrant.model_validate_json(json.dumps(bad))


def test_input_retrieval_routes_are_worker_only_and_authorized():
    paths = openapi()["paths"]
    grant_route = paths[f"{API_PREFIX}/internal/jobs/{{job_id}}/input-grants"]["post"]
    schema = openapi()["components"]["schemas"]["InputGrantRequest"]
    assert {"authority", "artifact_id"} <= set(schema["required"])
    content = paths[f"{API_PREFIX}/internal/input-grants/{{grant_id}}/content"]["get"]
    for operation in (grant_route, content):
        assert operation["x-veriflow-capability"] == "worker.claim"
        assert operation["security"] == [{"workerCredential": []}]
    assert "application/octet-stream" in content["responses"]["200"]["content"]


# 2. Empty queue


def test_claim_documents_no_work_as_204_without_a_body():
    operation = openapi()["paths"][f"{API_PREFIX}/internal/jobs/claim"]["post"]
    no_work = operation["responses"]["204"]
    assert "content" not in no_work
    assert "Retry-After" in no_work["headers"]
    assert operation["responses"]["200"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ClaimResponse"
    }


def test_only_claim_has_a_no_work_response():
    assert [route.path for route in ROUTES if route.no_work] == ["/internal/jobs/claim"]
    for path, methods in openapi()["paths"].items():
        for operation in methods.values():
            if path != f"{API_PREFIX}/internal/jobs/claim":
                assert "204" not in operation["responses"]


def test_a_claim_response_always_has_a_job_and_attempt():
    for key in ("job", "attempt", "input"):
        document = claim()
        del document[key]
        with pytest.raises(ValidationError):
            parse(document)
    with pytest.raises(ValidationError, match="another job"):
        document = claim()
        document["attempt"]["job_id"] = "job-00000002"
        parse(document)


# 3. Model requests


AUTHORITY = {
    "attempt_id": "attempt-0001",
    "owner": "worker-1",
    "generation": 1,
    "execution_epoch": 1,
}


def advisory_body():
    config = models.ModelConfig.model_validate(
        {
            "provider": "anthropic",
            "model": "operator-selected",
            "endpoint": "https://approved.example/v1/messages",
            "allowed_endpoint_hosts": ["approved.example"],
            "api_key_env": "TRACEPROOF_ANTHROPIC_API_KEY",
            "allow_source_transmission": True,
            "input_micro_usd_per_1k": 1000,
        }
    )
    return models.request_body({"rule_id": "py/code-injection"}, config)


def discovery_body():
    config = models.ModelConfig.model_validate(
        {
            "provider": "openai",
            "model": "operator-selected",
            "endpoint": "https://approved.example/v1/responses",
            "allowed_endpoint_hosts": ["approved.example"],
            "allow_source_transmission": True,
            "input_micro_usd_per_1k": 1000,
            "allowed_classifications": ["synthetic"],
        }
    )
    packet = llm_discovery.DiscoveryPacket.model_validate(
        {
            "schema_version": "1",
            "run_id": "run-1",
            "attempt_id": "attempt-1",
            "snapshot_id": "d" * 64,
            "language": "python",
            "classification": "synthetic",
            "selection_policy": "risk-markers-plus-deterministic-sample-v1",
            "eligible_files": 1,
            "examined_files": 1,
            "deferred_files": 0,
            "selection_reasons": ["risk marker: subprocess"],
            "excerpts": [
                {
                    "evidence_id": "E1",
                    "path": "app.py",
                    "sha256": "f" * 64,
                    "line": 1,
                    "end_line": 2,
                    "text": "import subprocess\nsubprocess.run(cmd, shell=True)\n",
                }
            ],
        }
    )
    return llm_discovery.discovery_body(packet, config)


BODIES = {"advisory": advisory_body, "discovery": discovery_body}


def operation(kind, body, **changes):
    return ModelOperationRequest.model_validate_json(
        json.dumps(
            {
                "authority": AUTHORITY,
                "operation_key": f"scan-0000001:{kind}:1",
                "request_digest": request_digest(body),
                "model_reference": "synthetic-hosted",
                "kind": kind,
                "request": {"encoding": "json", "body": body},
                **changes,
            }
        )
    )


def staged(kind, body, data=None):
    data = canonical(body) if data is None else data
    artifact = {
        "artifact_id": "artifact-0009",
        "sha256": hashlib.sha256(data).hexdigest(),
        "length": len(data),
        "media_type": "application/json",
    }
    return operation(
        kind,
        body,
        request_digest=artifact["sha256"],
        request={"encoding": "artifact", "artifact": artifact},
    ), data


@pytest.mark.parametrize("kind", ["advisory", "discovery"])
def test_inline_request_body_is_verified_by_digest(kind):
    body = BODIES[kind]()
    assert model_request_body(operation(kind, body)) == body
    tampered = operation(kind, body, request_digest="0" * 64)
    with pytest.raises(ContractRejected) as caught:
        model_request_body(tampered)
    assert (caught.value.code, caught.value.status) == ("request_digest_mismatch", 422)


@pytest.mark.parametrize("kind", ["advisory", "discovery"])
def test_artifact_request_body_is_verified_and_canonical(kind):
    body = BODIES[kind]()
    request, data = staged(kind, body)
    assert model_request_body(request, data) == body
    with pytest.raises(ContractRejected, match="length"):
        model_request_body(request, data + b" ")
    with pytest.raises(ContractRejected, match="length"):
        model_request_body(request, None)
    swapped = data.replace(b"operator-selected", b"operator-selectee")
    with pytest.raises(ContractRejected) as caught:
        model_request_body(request, swapped)
    assert caught.value.code == "request_digest_mismatch"
    pretty = json.dumps(body, indent=1).encode()
    loose, _ = staged(kind, body, pretty)
    with pytest.raises(ContractRejected) as caught:
        model_request_body(loose, pretty)
    assert caught.value.code == "request_not_canonical"


def test_artifact_hash_must_equal_the_request_digest():
    body = advisory_body()
    request, _ = staged("advisory", body)
    document = json.loads(request.model_dump_json())
    document["request_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="must equal request_digest"):
        ModelOperationRequest.model_validate_json(json.dumps(document))


def test_inline_requests_are_bounded():
    body = {"padding": "x" * MAX_INLINE_MODEL_REQUEST}
    with pytest.raises(ValidationError, match="256 KiB"):
        operation("discovery", body)


def test_request_artifacts_are_bounded_json():
    body = advisory_body()
    request, _ = staged("advisory", body)
    document = json.loads(request.model_dump_json())
    for change in ({"length": 9 * 1024 * 1024}, {"media_type": "text/plain"}):
        document["request"]["artifact"].update(change)
        with pytest.raises(ValidationError):
            ModelOperationRequest.model_validate_json(json.dumps(document))
        document = json.loads(request.model_dump_json())


@pytest.mark.parametrize("kind", ["advisory", "discovery"])
def test_operation_key_replays_or_conflicts(kind):
    body = BODIES[kind]()
    request = operation(kind, body)
    assert operation_outcome(None, request) == "new"
    stored = StoredOperation(
        request.operation_key, kind, "synthetic-hosted", request.request_digest, "unknown"
    )
    assert operation_outcome(stored, request) == "replay"
    other_kind = "discovery" if kind == "advisory" else "advisory"
    for changed in (
        StoredOperation(request.operation_key, kind, "synthetic-hosted", "1" * 64, "succeeded"),
        StoredOperation(
            request.operation_key, other_kind, "synthetic-hosted", stored.request_digest, "reserved"
        ),
        StoredOperation(
            request.operation_key, kind, "other-model", stored.request_digest, "reserved"
        ),
    ):
        with pytest.raises(ContractRejected) as caught:
            operation_outcome(changed, request)
        assert (caught.value.code, caught.value.status) == ("operation_key_conflict", 409)


def test_model_operation_route_carries_the_request():
    schema = openapi()["components"]["schemas"]["ModelOperationRequest"]
    assert {"request", "request_digest", "operation_key", "authority", "kind"} <= set(
        schema["required"]
    )
