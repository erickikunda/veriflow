# Fleet F01 — Fleet configuration and versioned contracts

Plan: [distributed fleet implementation plan](../plans/distributed-fleet-implementation-plan.md),
slice F01. Date: 4 November 2026. Baseline: `b4a5465` (F00). Status: contracts delivered and
tested locally. **No route is served, no table exists and no worker runs.** F02 adds
PostgreSQL persistence; handlers arrive in their owning slices.

## What was added

| Module | Boundary |
|---|---|
| `fleet/contracts.py` | Records: job, attempt, event, progress update, result manifest, coverage; states, failure categories, capabilities; UI/API prefixes and the CSP |
| `fleet/config.py` | Operator-authored fleet configuration: approved catalog, limits, role bindings, artifact backend; pinned packaged profile catalog |
| `fleet/policies.py` | Code-owned `repository-scan-v1` template, `PolicySettings`, catalog field errors, canonical policy identity, mapping to `PipelineOptions` |
| `fleet/interfaces.py` | Protocols for `JobStore` (`claim` returns a `ClaimResponse` or `None`), `ArtifactTransfer`, `ExecutionBackend`; no adapter |
| `fleet/schemas.py` | v1 API request/response models, the 49-route table, an OpenAPI 3.1 builder that needs no web framework, and the model-request verification rules |

Also: `examples/fleet-config.json`, `examples/fleet-policy-discovery-only.json`,
`examples/fleet-policy-advisory.json` (synthetic), `tests/fixtures/fleet/openapi-v1.json`
(golden, regenerate with `uv run python tests/fleet_openapi_golden.py --write` and review the
diff), `tests/test_fleet_contracts.py` (92 tests), `tests/test_fleet_schemas.py` (10 tests) and
`tests/test_fleet_worker_contracts.py` (35 tests).

### Dependencies

A new `fleet` optional extra, locked in `uv.lock`: `fastapi>=0.162,<1`, `uvicorn>=0.54,<1`,
`jinja2>=3.1.6,<4`, `authlib>=1.9.4,<2` (OIDC client), `psycopg[binary]>=3.3.8,<4`,
`google-cloud-storage>=3.4,<4` (initial production artifact backend, as in existing GCS
acquisition), `prometheus-client>=0.26,<1`, `python-multipart>=0.0.33,<0.1` (CSV preview
upload). F01 modules use only core dependencies; a test imports every fleet module and the CLI
with those packages blocked. Playwright is deferred to F06, where browser tests start.

### Configuration (`config_kind: fleet_config`)

- **Catalog pinning.** `profile_catalog_sha256` is the digest of every packaged Joern profile:
  `language/name`, rule ID, query SHA-256 and selection. `load` refuses a configuration whose
  pin differs from the packaged catalog, and a Joern version that differs from the scanner.
  Fleet policies use packaged profiles only; runtime profiles are not fleet-approved.
- **Resource classes** bound CPU, memory, scratch, Joern heap (must be below memory) and the
  overall deadline. **Model references** name provider, model, version, prices, allowed
  classifications and a `credential_reference` name. **Limits** cap retries, requests,
  micro-USD, triage concurrency, rows per submission and timeouts.
- **Bindings** are presets of capabilities per tenant and optional repository scope. Only a
  service binding holds `worker.claim`, and it holds nothing else.
- **No secrets.** Any key that looks like a secret (`api_key`, `client_secret`, `password`,
  `access_token`, `private_key`, …) anywhere in the document is refused before validation. The
  database URL is an environment variable name. Error text names fields and error types only.
- **Production profile** refuses development credentials and the filesystem artifact backend.

### Policy template `repository-scan-v1`

Phases: acquire/verify, select, scan, optional model, publish. Every setting is explicit; there
is no fallback to a CSV pipeline default. `model_mode` has no default. The bootstrap policy
(`fleet-policy-discovery-only.json`) is discovery-only: model off, strict evidence, no source
transmission, zero request and money caps. Model-enabled policies validate now; F06 must still
reject their submission until F09.

Validation returns field errors, not exceptions: shape errors from the model, then catalog rules
(approved profiles, classifications and resource class, limits, model off ⇒ no reference, no
transmission, zero caps, no ungated triage, strict evidence; model on ⇒ approved reference,
gateway transmission, positive caps, classifications allowed by the model; discovery-only ⇒ no
advisory triage). Unknown fields such as `command`, `joern_home`, `image` or `unmetered` are
`extra_forbidden`.

**Identity.** `policy_digest` is SHA-256 of canonical JSON over the settings, template, pinned
profile catalog, the query digest of each selected profile (all `auto` profiles for `auto`),
tool identity, the resource class and the model reference without its credential name. Key order
does not change it; a changed profile, timeout, retry ceiling, resource class, reuse policy,
model version, image digest or heap does. Rotating a credential behind its reference does not.

**Execution plan.** `execution_plan` maps a validated policy to `PipelineOptions` fields with
`unmetered=False`, no degraded evidence or ungated triage unless advisory is enabled and the
policy allows it, the policy's caps and timeouts, and the resource class heap. Advisory and
discovery are explicit flags, because the local pipeline always runs triage; F05 uses them.

### Records

- `JobRecord`: `blocked_reason` is set exactly when the state is `blocked`.
- `ProgressUpdate`: per-attempt sequence and generation; unit counts need a unit and cannot
  exceed their total; language and profile go together; no percentage field exists.
- `ResultManifest`: plain relative file paths (no `..`, absolute, backslash, empty part or URL),
  SHA-256 hashes (an ETag is not accepted), allowlisted media types, per-file and total byte
  limits, at most 512 files, no duplicates, `report`/`source`/`log` access classes, and a
  coverage outcome for **exactly** the expected profiles, so a missing outcome cannot shrink the
  denominator. `security_verdict` can only be `not_adjudicated`.

### API contract

The route table covers every v1 route in plan section 3 plus the six internal worker routes.
Each route names one capability and its owning slice. Tests check that:

- worker routes are exactly the `/internal/` routes, need `worker.claim`, and use only the
  worker credential scheme; user routes never accept it;
- every state-changing user route needs `Idempotency-Key`, except preview and draft validation
  (compute only); edits and control actions on existing resources need `If-Match`;
- every operation documents 401/403/404/409/412/422/429/503 with the stable error body
  (`code`, `message`, `field_errors`, `retryable`, `request_id`);
- cursor pages hold at most 200 items; logs at most 200 entries of at most 8 KiB each;
- scan and portfolio views can only carry `security_verdict: not_adjudicated`; the monitoring
  snapshot has an explicit nullable coverage denominator and an `eta_seconds` that is always
  null until F10;
- the CSP allows only same-origin scripts, no inline script and no framing.

### Worker contracts

- **Stage-specific claim input.** `ClaimResponse.input` is `AcquisitionInput` for an `acquire`
  job and `ScanInput` for a `repository_scan` job; a mismatch is invalid. `AcquisitionInput`
  names an approved source: an `integration_id` (which owns the host and the credential
  reference), a source kind (`git`, `gcs`, `retained`), a plain relative locator and an
  optional requested revision, plus the archive byte limit. It has no hash, because the hash is
  unknown before capture. The locator and revision cannot hold a host, a scheme, credentials,
  `..`, an absolute path or an empty part. `ScanInput` names the verified archive as an
  `ArtifactReference` (ID, SHA-256, length, ZIP/TAR media type) whose hash must equal the input
  identity, and the JSON acquisition receipt.
- **Worker-authorized retrieval.** `POST /internal/jobs/{job_id}/input-grants` takes the
  worker authority and one artifact ID. The service grants only an artifact named by the live
  claim's input. The `InputGrant` gives the artifact reference, an expiry and either a service
  stream (`GET /internal/input-grants/{grant_id}/content`, the only allowed URL for that
  transport) or an HTTPS signed URL. The worker reads at most the stated length and verifies the
  SHA-256 before use; a mismatch is the attempt failure `artifact_invalid`.
- **No work.** The claim route documents `204` with a `Retry-After` header and no body, next to
  `200` with `ClaimResponse`. It is the only route with a `204`. A `ClaimResponse` always has a
  job, an attempt for that job and an input. `JobStore.claim` returns `None` for the same case.
- **Model requests.** `ModelOperationRequest.request` is either `json` (the provider request
  body inline, at most 256 KiB in canonical form) or `artifact` (an attempt-staged JSON object
  of at most 8 MiB, whose SHA-256 must equal `request_digest`). `request_digest` is SHA-256 of
  the canonical JSON body. `model_request_body` is the verification rule the gateway uses:
  inline bodies must hash to the digest; artifact bytes must have the stated length and hash and
  be the exact canonical form of one JSON object. Failures are `request_digest_mismatch`,
  `request_artifact_invalid` or `request_not_canonical` (422), before any admission.
  `operation_outcome` decides an operation key: unknown → `new`; same digest, kind and model →
  `replay` (return the stored state, dispatch nothing again); otherwise
  `operation_key_conflict` (409), never dispatched. Keys are scoped to tenant and scan.

Pages live at `/fleet`, the JSON API at `/api/fleet/v1`, packaged static assets at
`/fleet/static`; F06 confirms that the wheel includes templates and assets when they arrive.

## Commands and results

- `uv run pytest tests/test_fleet_contracts.py tests/test_fleet_schemas.py
  tests/test_fleet_worker_contracts.py` → 137 passed.
- `uv run pytest` → 1733 passed, 1 warning (89.2 s); same warning as the baseline.
- `uv run ruff check .`, `uv run ruff format --check .` → pass.
- `uv lock --check` → pass. `uv build --wheel`: the wheel contains `veriflow/fleet/*.py`, and
  its metadata lists the `fleet` extra with the bounds above.

## Review findings

Owner review of the first F01 version found three contract gaps; all are fixed:

- **[P2] Claims could not describe the input for execution.** The claim had only a hash and a
  revision. Now stage-specific inputs and the grant routes above exist; tests cover both stages,
  stage mismatch, hash/media-type mismatch, unsafe locators and grant URL rules.
- **[P2] No empty-queue response.** Now `204` with `Retry-After`; tests check the claim route
  documents it without a body and no other route does.
- **[P2] The gateway could not obtain the model request.** Now an inline or artifact payload
  with digest verification and operation-key replay/conflict rules. Tests build real request
  bodies with `models.request_body` (advisory, Anthropic) and `llm_discovery.discovery_body`
  (discovery, OpenAI), and check verification, tampering, non-canonical artifacts, size bounds
  and key conflicts for both paths.

Found while building the first version:

- **Fixed:** two operation IDs repeated (`GET /submissions` and `GET /submissions/{id}`), which
  makes OpenAPI invalid. Path parameters now add `by_<name>`; a test checks uniqueness.
- **Changed from first draft:** the credential reference name was part of the policy identity.
  The plan says credentials rotate behind a reference without changing scan identity, so it is
  excluded; a test covers rotation and a model version change.
- Not done: the OpenAPI document was not checked by an external OpenAPI validator (none is in
  the lock). The golden file and the structural tests are the check for now.
- `DraftView.settings` and `PolicyCreate.settings` are untyped objects by design: a draft may be
  invalid until validation. Published versions and scans carry typed `PolicySettings`.

## Non-claims

- No handler, table, queue, worker, authentication or UI exists. The contract can still change
  in its owning slice; such a change updates the golden file and is recorded there.
- The interfaces are protocols only; no GCS or filesystem adapter exists yet (F04).
- Nothing here changes local CLI behaviour or defaults.

## Next step

F02 — PostgreSQL persistence and migration lifecycle for the records above, with a pinned local
PostgreSQL test service.
