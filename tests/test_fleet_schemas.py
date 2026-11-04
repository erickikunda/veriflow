import json
import subprocess
import sys
from pathlib import Path

from veriflow.fleet.contracts import API_PREFIX, CONTENT_SECURITY_POLICY, Capability
from veriflow.fleet.schemas import ROUTES, openapi, operation_id

ROOT = Path(__file__).parents[1]
GOLDEN = ROOT / "tests" / "fixtures" / "fleet" / "openapi-v1.json"
# Mutations that only compute and change no state need no idempotency key.
COMPUTE_ONLY = {("POST", "/submission-previews"), ("POST", "/policy-drafts/{draft_id}/validate")}
# Internal worker writes carry attempt authority instead of user keys.
INTERNAL = {route.path for route in ROUTES if route.internal}


def test_openapi_matches_the_reviewed_golden():
    done = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "fleet_openapi_golden.py")], cwd=ROOT
    )
    assert done.returncode == 0, "run: uv run python tests/fleet_openapi_golden.py --write"


def test_routes_are_unique_and_named():
    keys = [(route.method, route.path) for route in ROUTES]
    assert len(keys) == len(set(keys))
    ids = [operation_id(route) for route in ROUTES]
    assert len(ids) == len(set(ids))
    assert all(route.path.startswith("/") for route in ROUTES)
    paths = openapi()["paths"]
    assert all(path.startswith(API_PREFIX + "/") for path in paths)
    assert sum(len(methods) for methods in paths.values()) == len(ROUTES)


def test_every_route_names_one_capability_and_slice():
    for route in ROUTES:
        assert isinstance(route.capability, Capability)
        assert route.owner in {f"F{n:02d}" for n in range(15)}


def test_worker_routes_are_separate_from_user_routes():
    for route in ROUTES:
        worker = route.capability == Capability.WORKER_CLAIM
        assert worker == route.internal
        assert route.internal == route.path.startswith("/internal/")
    for path, methods in openapi()["paths"].items():
        for operation in methods.values():
            schemes = {name for item in operation["security"] for name in item}
            if path.startswith(API_PREFIX + "/internal/"):
                assert schemes == {"workerCredential"}
            else:
                assert "workerCredential" not in schemes


def test_mutations_carry_idempotency_and_versions():
    for route in ROUTES:
        if route.method == "GET":
            assert not route.idempotency_key and not route.if_match and route.request is None
            continue
        if route.internal or (route.method, route.path) in COMPUTE_ONLY:
            assert not route.if_match
            continue
        assert route.idempotency_key, route.path
        # Edits and control actions on existing resources need the expected version.
        existing = "{" in route.path or route.method == "PATCH"
        if existing and route.path != "/policies/{policy_id}/drafts":
            assert route.if_match, route.path


def test_every_operation_documents_the_stable_errors():
    for methods in openapi()["paths"].values():
        for operation in methods.values():
            assert {"401", "403", "404", "409", "412", "422", "429", "503"} <= set(
                operation["responses"]
            )
    error = openapi()["components"]["schemas"]["ErrorBody"]
    assert {"code", "message", "field_errors", "retryable", "request_id"} <= set(
        error["properties"]
    )


def test_pages_are_bounded():
    schemas = openapi()["components"]["schemas"]
    pages = {name: s for name, s in schemas.items() if name.endswith("Page")}
    assert pages
    for name, schema in pages.items():
        listed = "entries" if name == "LogPage" else "items"
        assert schema["properties"][listed]["maxItems"] == 200


def test_scan_contracts_never_carry_a_verdict_other_than_not_adjudicated():
    text = GOLDEN.read_text()
    schemas = json.loads(text)["components"]["schemas"]
    for name in ("ScanDetail", "PortfolioView"):
        verdict = schemas[name]["properties"]["security_verdict"]
        assert verdict["const"] == "not_adjudicated"


def test_monitoring_has_no_invented_eta_and_explicit_denominator():
    schemas = openapi()["components"]["schemas"]
    snapshot = schemas["MonitoringSnapshot"]["properties"]
    assert snapshot["eta_seconds"]["type"] == "null"
    expected = schemas["CoverageCounts"]["properties"]["expected"]
    assert {"type": "null"} in expected["anyOf"]


def test_content_security_policy_allows_no_inline_or_third_party_script():
    directives = dict(
        item.strip().split(" ", 1) for item in CONTENT_SECURITY_POLICY.split(";") if item.strip()
    )
    assert directives["script-src"] == "'self'"
    assert "unsafe-inline" not in CONTENT_SECURITY_POLICY
    assert "http" not in CONTENT_SECURITY_POLICY
    assert directives["frame-ancestors"] == "'none'"
