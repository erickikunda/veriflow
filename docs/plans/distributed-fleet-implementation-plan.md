# Distributed fleet scanning: Codex implementation plan

Date: 4 November 2026. Baseline: commit `8540f44` plus the inspected working tree.
Status: ready for implementation planning; no fleet code is implemented by this file.
Revision: includes the built-in UI and its backend contracts. F00–F14 remain the single
delivery sequence. Read section 3 UI contracts before implementing the backend slices.

Basis: [combined design](distributed-fleet-scanning-review.md),
[original proposal](distributed-fleet-scanning.md), and the current source code.
This is the pilot implementation track for M5–M7 in the
[existing implementation plan](implementation-plan.md). It does not rewrite POC history.
The request for this document authorizes planning. A later instruction to implement
this track activates its slices. Do not interpret old POC deferral notes as a new
approval requirement once the user has authorized this track.

## 1. Outcome and scope

Deliver a centrally managed service that accepts repository scan requests, runs them
on multiple workers, recovers interrupted work, and provides portfolio results.
Qualify more than 1,000 distinct repositories per 24-hour period under a pinned policy.
Count distinct repository identities as well as revisions; repeated revisions of one
repository must not satisfy the 1,000-repository target.

The required first release includes:

- CSV/API submission, schedules and authenticated webhook intake.
- Immutable source capture with a result for every submitted row.
- PostgreSQL job state, leases, retries, cancellation and durable events.
- Isolated scan attempts with private SQLite state and verified object artifacts.
- Optional centrally metered advisory and LLM discovery.
- Authenticated CLI/API and built-in UI for submission, controls, policies, schedules,
  budgets, portfolio analysis, reports, metrics and operational alerts.
- Restricted cluster deployment, recovery procedures and measured capacity evidence.

Do not require Redis, Kafka, Temporal, a full scanner-table migration or per-profile
distributed scheduling for this release. These are conditional extensions in section 9.
Retain existing local CLI behavior. Fleet mode has separate configuration and commands.
Results remain discovery candidates and advisory outcomes, never safety verdicts.
Ship approved pipeline templates, not a visual workflow editor. Do not create a separate
frontend service or put orchestration in browser code.

## 2. Instructions for the implementing Codex session

1. Read this plan, applicable `AGENTS.md` files and current progress before editing.
2. Inspect `git status`. Preserve unrelated changes. Do not reset or absorb them silently.
3. Recheck the source map below. The working tree can change after this review.
4. Implement the next incomplete slice whose dependencies pass. Do not create empty
   modules, routes or dashboards merely to make the file layout look complete.
5. Use the proposed names unless a repository convention supports a better name.
   Record substantive design changes with their reason and affected acceptance checks.
6. Run the slice checks. Review failure cases, authorization, security, concurrency,
   retries, recovery and deployment risks. Fix actionable findings and rerun affected
   checks before the next slice. Record unresolved findings explicitly.
7. Update a slice record at `docs/development/fleet-fNN.md` with changes, commands,
   results, review findings, limitations and the next step. Add links to
   `docs/development/progress.md`. Use F-numbers to avoid collisions with existing slices.
8. Update `docs/architecture/system-design.md` when behavior is implemented. Label
   proposed, locally tested and cluster-qualified behavior separately.
9. Continue within the authorized scope. If external credentials, a corpus or cluster
   access are missing, complete independent work and identify the exact blocked gate.
   Do not claim that skipped checks passed. Do not print or commit secrets.
10. Follow repository merge rules. The earlier merge permission does not
    automatically grant merge authority for this VeriFlow repository.

No sub-agent work is required by this plan. Each slice must leave a reviewable result.
If a slice is too large for one change, split it while retaining its acceptance gate.

### Current source map

| Existing code | Use in this track | Constraint |
|---|---|---|
| `src/veriflow/cli.py` | Add a `fleet` Typer command group | Do not change local command defaults |
| `csv_pipeline.py::run_pipeline`, `run_repository` | Extract a single-repository execution boundary | CSV execution is sequential and holds a local pipeline lock |
| `csv_pipeline.py::PipelineOptions` | Translate a pinned fleet policy into local options | Current defaults include unmetered/degraded modes; do not inherit them silently |
| `persistence.py::Store`, `exclusive_worker` | Keep private attempt state | SQLite and OS file locks are not distributed coordination |
| `artifacts.py`, `intake.py` | Reuse bounded archive admission and source verification | Local filesystem APIs need explicit staging |
| `git_acquisition.py`, `gcs_acquisition.py` | Reuse acquisition validation and pinned receipts | Credentials stay outside scanner execution |
| `joern_selection.py`, `joern_pipeline.py` | Reuse selection, scan and evidence behavior | Selected profiles currently run through local orchestration |
| `joern_cpg.py`, `pipeline_timing.py` | Reuse after baseline verification | Untracked at review time; do not assume released dependencies |
| `models.py::Adapter`, `LiveAdapter` | Add a fleet gateway transport for advisory | Retain local live/replay adapters |
| `llm_discovery.py::invoke_live` | Add an injectable fleet transport | It is a separate direct provider-call path |
| `triage.py`, `scan_advisory.py` | Preserve gates and per-run accounting | Central accounting must survive a lost local database |
| `pipeline_summary.py`, `reports.py`, `comparison.py` | Reuse report contracts and compatible comparisons | Operational success is separate from security coverage |
| `src/veriflow/migrations/` | Leave local migration history intact | Use separate fleet metadata and migration history |
| `scripts/render_ocp_pipeline.py`, `deploy/openshift/` | Reuse validated restrictions and rendering conventions | Existing single-job deployment is not fleet acceptance |
| `containers/`, `tests/conftest.py` | Reuse images, fixtures and local regression checks | Current local test fixture constructs SQLite |

The `ccc` search failed with model memory exhaustion during this review. Direct code
reads supplied the source evidence. If semantic search remains unavailable, use `rg`;
do not weaken host memory protections to complete this plan.

### Proposed new boundaries

Create `src/veriflow/fleet/` with focused modules for contracts, configuration,
persistence, queue, service, API, authorization, client/CLI, artifacts, worker,
execution backends, reconciliation, ingestion, budget/gateway, projections and metrics.
Add `fleet/web/` for page routes, Jinja2 templates and locally packaged static assets.
Add `fleet/policies.py` for immutable policy versions and draft validation. Keep shared
application operations in the service layer; neither HTML routes nor API routes own
independent scheduling, authorization or configuration logic.
Add separate fleet migrations under this package. Module names are proposals.
Keep scan algorithms in their existing modules. Avoid duplicating the scan pipeline.

Add `tests/fleet/`, `deploy/fleet/`, and `docs/guides/fleet-operations.md` as the relevant
slices arrive. Add a `fleet` optional dependency set for the HTTP server, PostgreSQL
driver, storage client and metrics library. Use SQLAlchemy/Pydantic already present.
Use FastAPI, Jinja2 and small plain JavaScript modules for the UI/API. Use a maintained
OIDC client library rather than custom OAuth cryptography. Use Playwright for browser
acceptance tests in the development/test dependency set. Select and lock compatible
versions during F01; do not invent versions in this plan. Package templates and static
assets in the Python wheel and container image; serve no assets from an external CDN.

## 3. Fixed contracts and invariants

Agree these through code and tests in F01–F04. They are not optional later hardening.

### Identity and records

| Record | Required identity and content |
|---|---|
| Batch/submission | Tenant, principal, idempotency key, canonical payload digest, policy digest, counts |
| Input item | Submission and row number, repository scope, source request, admitted/rejected outcome |
| Repository scan | Tenant/repository, immutable input identity once captured, pinned policy, desired state, execution epoch |
| Job | Scan, stage and logical key, state, priority, eligibility time, resource class, capability requirement, retry limit |
| Attempt | Job, attempt number, owner, increasing generation, expiry, timestamps, failure category |
| Result | Job/epoch, accepted attempt, immutable manifest digest, publication time, provenance |
| Coverage | Expected language/profile set and each completed, failed, skipped or unsupported outcome |
| Event | Stable event ID, aggregate sequence, actor, transition, timestamp; no source or credentials |
| Model operation | Scoped logical call key, request digest, reservation, provider-attempt records, usage/unknown charge |
| Template | Code-owned ID/version, allowed phase order, supported fields and server-enforced bounds |
| Policy draft/version | Tenant, policy ID, revision, template version, canonical settings digest, author; published versions immutable |
| Schedule revision | Tenant, repository scope, pinned policy version, timezone/rule, enabled state, revision and next occurrence |
| Configuration audit | Actor, scope, operation key, before/after non-secret digests, reason, timestamp and resource version |
| Browser session | Opaque session ID digest, principal, expiry, CSRF binding and revocation; never exposed provider credentials |

Use database constraints for idempotency, attempt numbering and unique accepted logical
results. Tenant-scoped foreign keys or equivalent validated relationships must prevent
cross-tenant associations. Do not trust tenant IDs, object keys or local report IDs sent
by a worker without checking its assignment. Namespace local IDs by fleet attempt.

Separate submission deduplication from result reuse. The same idempotency key and
payload returns the original response. The same key with another payload returns a
conflict. A new daily submission remains visible even if it reuses an earlier result.

### States and ownership

Job states: `blocked`, `queued`, `running`, `retry_wait`, `succeeded`, `failed`,
`dead`, `cancelled`. `blocked` carries a reason such as dependency, capability or budget.
Scan desired state: `active`, `paused`, `cancelled`.
Derive aggregate operational status separately from coverage and advisory status.

- Claim only eligible work with satisfied dependencies and matching approved capabilities.
- In a short transaction, lock the scan control row, then select/lock eligible job rows
  with `SKIP LOCKED`. Establish one documented lock order for every transition.
  Claims and cancellation must serialize on the same scan control row.
- Set owner, attempt, increasing generation and expiry atomically. Use database time.
  Do not hold a database transaction during process execution, object I/O or model calls.
  Evaluate expiry after acquiring the relevant locks. Do not use an old transaction-start
  timestamp to accept a lease that expired while the request waited for a lock.
- Heartbeat and completion require matching owner, generation, epoch and a live lease.
  An expired owner cannot renew itself. Reclaim creates a new generation.
- Complete by conditional update. Zero affected rows means lost authority, not success.
- Increment a control version/epoch as needed on cancel/resume so old work cannot publish.
  An explicit resume retains verified completed work and creates a new execution epoch
  for unfinished work. Never reset the audit history or retry budget silently.
- Pause stops new claims. Active work can finish. Resume of a paused scan reopens claims.
  Resume of cancelled/dead work is an audited operation with an explicit retry allowance.
- Cancellation revokes publication before process termination is requested. Completion
  that committed before cancellation remains a historical accepted result.
- Every terminal transition, dependent-job creation and event commits atomically.

Persist the required profile set before scan execution. A worker must report an outcome
for every required profile. Missing entries cannot reduce the completion denominator.
Policy identity includes effective non-secret settings; never include secret values in
public manifests or use environment-specific credential paths as scan-result identity.

Execution is at least once. Publication is unique per logical job/epoch. Retried
completion requests return the already accepted result only when its identity matches.
Pod registration is diagnostic; it cannot assign or restore ownership.

### Artifact and result contract

Use immutable manifests with a schema version, input/policy/tool identities, local-to-
fleet ID mapping, file paths, SHA-256 hashes, lengths, media types and coverage records.
Validate names, file counts, byte limits and supported schemas. Reject traversal,
symlinks and arbitrary external references. Do not treat object-store ETags as SHA-256.

Upload under an attempt-specific staging prefix. Verify bytes before accepting the
manifest pointer in PostgreSQL. Workers cannot overwrite accepted objects or publish
directly. Use immutable object versions or create-only writes with enforced permissions.
Verification followed by publication must not leave a mutable-object race.

Object upload and database commit are separate operations. Unreferenced objects are
safe to retain temporarily. Cleanup must respect active attempts, accepted manifests,
retention and recovery windows. Never delete solely because an upload is old.
Retain exact reports, source receipts and sufficient evidence to reproduce retrieval
after the attempt workspace is deleted. SQLite backups, if retained, must be consistent
backups of a stopped writer or use the supported backup API; do not copy a live WAL file set.

### Built-in UI: fixed implementation decisions

Serve pages at `/fleet` and the shared JSON API at `/api/fleet/v1`. Use the same origin
and TLS entrypoint. The fleet API image contains the UI; no separate frontend deployment
is needed. Server-rendered GET pages call the same authorized service methods as API GETs.
JavaScript actions and refreshes call the JSON API. CLI operations use those API routes.
No browser or page route may access worker tables, change leases or launch processes.

Use Jinja2 autoescaping, semantic HTML, locally served CSS and plain JavaScript modules.
Use regular forms for user input and `fetch` for validated API mutations. Keep page state
in URL query parameters where appropriate. Do not add React, a node build chain, HTMX,
WebSockets or a visual pipeline graph editor unless an observed requirement justifies it.
Display stage progress as an ordered list derived from durable backend records.

Poll visible active detail pages every 5 seconds and lists every 15 seconds. Permit at
most one request per panel. Pause polling in hidden tabs. Back off on errors up to 60
seconds with jitter. Show `as_of` and a stale-data notice when refresh fails; do not replace
prior data with zero counts. Honor `Retry-After`. Stop active detail polling only when
the API reports `monitoring_complete`, including completion of pending child termination.
An operator can refresh manually. These defaults are bounded configuration, not hard SLOs.

### Live monitoring contract — required in F05/F06

`/fleet/scans/{id}` must monitor a running scan, not merely display a final report.
Its monitoring API returns one scope-checked snapshot with `as_of`, a monotonic revision,
current attempt identity and event cursor. Build it from durable state/projections rather
than asking the browser to poll every worker. Include these fields and views:

| View | Required data and meaning |
|---|---|
| Scan header | Repository/revision, policy, operational state, active phase(s), started time, elapsed time and deadline |
| Phase timeline | Acquisition/verification, selection, scanning, optional model phases, publication; pending/running/terminal outcome, timing and reason |
| Profile progress | Expected set, running profiles, completed/failed/skipped counts and remaining work; unknown until selection is pinned |
| Attempt panel | Job/attempt/generation, approved pool, retry count/limit, last error, retry eligibility time; prior attempts retained |
| Activity indicators | Last heartbeat, last actual progress, last telemetry received, API `as_of` and last successful browser refresh |
| Waiting/recovery | Explicit dependency/capacity/budget/rate-limit/pause/retry/recovery reason and next known action/time |
| Events and logs | Timestamp, phase/profile/attempt, severity, safe message, bounded cursor feed, auto-follow toggle and download link |
| Model use | Requests queued/in flight/completed/unknown and settled/reserved/unknown micro-USD; disabled mode clearly labeled |
| Results so far | Accepted report links and provisional candidate counts with scope and partial labels; no safety verdict |
| Optional resources | CPU, memory and scratch samples with age and units when the backend supports them; otherwise unavailable |

A phase timeline is presentation, not a new distributed job graph. Some phases can overlap
in the existing runner; show overlapping activity rather than forcing false sequential
completion. During local F06, acquisition may be already satisfied by a retained input.
During retry, counters and elapsed phase time belong to the displayed attempt; never mix
an old generation's samples into the new one. Show total scan age and current execution
time separately, with queue/wait duration explicitly labeled.

Progress schema: `scan_id`, `job_id`, `attempt_id`, `generation`, `execution_epoch`,
`sequence`, `phase`, optional `language/profile`, `state`, server `received_at`, worker
`observed_at`, optional `completed_units`, `total_units`, `unit`, and a safe reason code.
Use server receipt time for freshness and lease decisions; worker clock skew cannot extend
authority. Accept increasing sequences for the current generation, acknowledge identical
duplicates, reject conflicting duplicates, and ignore/reject out-of-order updates without
regressing the projection. Persist phase transitions promptly. Coalesce counter/resource
samples to at most one write per active attempt per 5 seconds. Heartbeats remain separate.
Terminal completion atomically supersedes any progress projection.

F02 adds progress snapshots and bounded event/log metadata. F03 provides authenticated
service operations and reconciliation semantics. F05 instruments existing pipeline events
at repository/phase/profile start and end and at supported intermediate milestones. It
must not parse arbitrary scanner text into invented completion percentages. Optional
resource sampling must not run inside a database transaction or delay heartbeat renewal.

For live logs, default to the last 200 entries; cap a response at 200 entries/256 KiB,
truncate individual messages at 8 KiB and mark truncation explicitly. Capture only safe
structured messages by default. Redact credentials and source before ingestion, not in
the browser alone. Raw scanner output stays a separately authorized artifact if retained.
Use cursor reads from bounded retained chunks, not unbounded database log rows. On a cursor
older than retention, return a gap indicator and a safe continuation cursor. Preserve
durable state-transition history independently of sampled logs. Auto-follow must not
move the viewport while the operator is reading older entries.

Display deterministic progress only: a profile count may be `7/12` after selection is
pinned; bytes may be `downloaded/total` when the source provides a trustworthy total.
These are not a whole-scan time percentage. Unknown totals use an activity indicator with
elapsed time. Optional ETA is deferred to F10 and uses comparable successful executions
under the same policy/resource/size class with a documented minimum sample count and
uncertainty range. If evidence is insufficient, return null and show `Not available`.
The first release remains acceptable without ETA; fabricated precision is not acceptable.

Monitoring distinguishes these conditions:

- Browser/API disconnect: retain last snapshot with its age; retry bounded polling.
- Missing telemetry: mark progress unknown; do not change authoritative job state.
- Late heartbeat: warn after two configured heartbeat intervals; lease expiry alone
  determines loss of ownership through existing reconciliation.
- No recent progress: warn after the configured phase/resource threshold, if configured.
  An opaque long-running scanner phase can be healthy. Do not terminate it just for silence.
- Deadline exceeded: show the breach and pending termination/retry from the runner.
- Cancel requested: keep monitoring until children stop or recovery resolves them, even
  if the logical scan is cancelled. Do not stop polling solely on that logical status.

The API returns `monitoring_complete` only when no relevant execution, publication or
termination is pending. Use this field to stop active detail polling. On reconnect, fetch
a current snapshot then resume events by cursor and discard older snapshot revisions.
The browser may update elapsed-time displays between polls; it must label their snapshot
basis and cannot infer scan state from a client timer. Batch summaries count distinct scans,
not retry attempts, and expose running/waiting/partial/failure outcomes separately.

### Page inventory

| Page | Required content and behavior | Slice |
|---|---|---|
| `/fleet` | Scoped summary, queue age, recent scans, blocked work, link to submit | F06; expanded F10 |
| `/fleet/scans/new` | CSV or authorized repository selection, immutable policy version, allowed overrides, preview, submit | F06 |
| `/fleet/scans` | Filter by batch/repository/status/policy/time; cursor pagination; stable URLs | F06 |
| `/fleet/scans/{id}` | Input identity, effective policy, stage timeline, profile matrix, attempt history, events, controls and reports | F06 |
| `/fleet/policies` and `/{id}` | List versions; clone/edit draft; field errors; validate; diff; publish; retire | F06 |
| `/fleet/schedules` and `/{id}` | Repository scope, pinned policy, timezone, next runs, revision, enable/disable, history | F07 |
| `/fleet/integrations` | Approved sources/credential reference names; webhook delivery state and redacted errors | F07 |
| `/fleet/budgets` | Limits, settled/reserved/unknown amounts, remaining capacity, blocked calls and audited limit changes | F08 |
| Policy model settings | Approved model/provider reference, source-transmission rules and explicit evidence reductions | F09 |
| `/fleet/repositories` and `/{id}` | Latest compatible results, history, findings, coverage gaps, freshness, authorized exports | F10 |
| `/fleet/health` | Pools, approved capabilities, worker heartbeat age, queues, failures, alerts and Grafana links | F10 |
| `/fleet/audit` | Authorized configuration/control history with actor, reason, target and time | F06; expanded as controls ship |

Implement empty, loading, validation-error, unauthorized, stale and unavailable states.
Hide unfinished features or show a precise unavailable reason from capabilities; never
show fake success, synthetic counts or controls with no working backend. F06 submission
uses retained authorized input objects; F07 adds acquisition references. The UI does not
accept browser-supplied server filesystem paths or source-code archive uploads in v1.
CSV uploads contain repository/approved input references, not local scanner paths.

Submission flow: select input → choose a published policy → preview → submit → batch
status and scan links. Retain all rejected rows in the submitted batch. A batch with no
admitted inputs creates an auditable rejected submission with no executable jobs. Preview
shows admitted/rejected counts, requested profiles or provisional selection, model mode,
source-transmission scope, resource class, deadlines and money/request limits. Unknown
revisions and costs are labeled unknown. No network acquisition or model call occurs
during preview. Final profile coverage is pinned after verified acquisition/selection.

Return an expiring `preview_id` bound to principal, tenant, input digest and configuration
versions. Bound preview upload size and retention. Submit references it with an idempotency
key. Revalidate permissions and versions at submit; reject a stale preview with a new-preview
instruction. Preview is not authorization. Concurrent budget spend alone does not invalidate
preview: no capacity is reserved until actual admission, and work may wait for budget.
Store the durable idempotent submission before replying. Browser timeout/double click uses
the same key; page reload can retrieve the result by key. Explicit new submission uses a new key.
Retain mutation receipts for the associated submission/control audit retention period;
expiring a preview must not erase an already committed submission receipt. Return a generic
unauthorized-input error for inaccessible repositories; do not reveal their existence in
row diagnostics. Do not implement bulk control actions in v1; submission can be a batch,
but pause/cancel/resume/retry applies to one authorized scan per action receipt.

Scan controls show server-provided `allowed_actions` and reasons. Pause is immediate for
new claims. Cancellation revokes publication immediately but displays `stopping` until
child termination is observed or reconciled. Resume explains whether it continues queued
work or creates an execution epoch. Retry targets eligible failed/dead jobs only, with a
reason and bounded additional allowance. Display already committed results as history.
Cancellation and explicit paid retry show a short impact confirmation. Do not ask twice
for the same confirmed action. Configuration changes do not alter existing scans.

### Policy, schedule and budget configuration rules

Implement code-owned template `repository-scan-v1` with fixed phases: acquire/verify,
select approved profiles, scan, optional approved discovery/advisory, publish. Policy
schema must include template/version, profile selector or approved profile IDs, evidence
mode, model mode (`off`, `advisory`, `discovery`, `both`), approved model reference when
enabled, classification/source-transmission policy, approved resource class, extraction/
query/overall deadlines, retry ceiling, request/micro-USD caps and result-reuse policy.
Use server-owned catalogs for choices, defaults, numeric bounds and compatibility.
Represent unsupported combinations as field errors. Do not duplicate these rules in JS.

Profiles/toolchain/model/credential references must identify immutable approved versions
where they affect results. Credential values can rotate behind a reference; this does not
change scan identity. Revocation is checked at use time. The UI never accepts arbitrary
commands, images, query paths, environment variables, provider URLs or raw secret values.
Bootstrap approved reference/catalog entries through deployment configuration in F01/F06.
Creating/replacing secret values remains an external secret-management operation.

Drafts have a revision and are editable. `publish` validates all references, freezes the
canonical settings and assigns an immutable version/digest. Two concurrent publish calls
for one draft revision yield one version. `retire` disallows new submissions but does not
mutate or remove historical settings. Existing accepted scans continue unless separately
cancelled or subject to an administrative dispatch suspension. A prior version can be
cloned into a new draft; do not edit published content to roll back configuration.

Schedules pin repository scope and policy version. Edits create revisions for future
occurrences only. Persist each occurrence against its schedule revision before dispatch.
An occurrence already materialized retains its old revision; disabling a schedule stops
new occurrences, not existing scans. Use an IANA timezone; show next five occurrences
with UTC offsets. For local times, skip nonexistent DST times and run a repeated wall
time once. Persist a unique occurrence key that makes those rules explicit. Document
one bounded catch-up after downtime. A retired policy or revoked submit permission blocks
new scheduled work visibly; it must not silently select a different policy or principal.
Serialize policy retirement with submission admission, and schedule revision/disable with
occurrence creation. Document a common lock order so these operations have a defined winner.
Recheck the pinned version while committing admission, not only before the transaction.

Money limits are not policy mutations. Budget-admin changes create an audited limit
revision with effective time; they cannot erase settled/unknown charges or reservations.
Lowering below current committed obligations stops new admission and shows over-limit
status. Raising a tenant limit cannot exceed the fleet ceiling without fleet-budget
authority. Run caps remain pinned; an explicit authorized adjustment is a separate event
shown alongside the original cap. No UI button refunds unknown charges automatically.

### Permissions and browser security

Use explicit capabilities combined with tenant/repository scope. The named roles below
are deployment presets, not an inheritance hierarchy. The server checks each permission
and scope on every request, including HTML pages, aggregates, polling and downloads.

| Capability / typical role | Allowed operations | Does not grant |
|---|---|---|
| `fleet.read` / viewer | Scoped scans, reports, events, policies and portfolio | Source artifacts, controls or secrets |
| `scan.submit`, `scan.control` / operator | Submit published policies and pause/cancel/resume/retry authorized work | Policy publication or budget changes |
| `policy.write`, `policy.publish` / policy administrator | Draft/publish/retire within approved catalogs | Source transmission outside classification policy |
| `schedule.write` / scheduler operator | Configure future scans within submit scope | Run as another principal or bypass budgets |
| `budget.read`, `budget.write` / budget administrator | Scoped ledger view and allowed limit changes | Refund unknown spend or raise parent ceilings |
| `fleet.admin`, `fleet.health.read` / fleet administrator | Dispatch suspension, diagnostics, approved operational settings | Implicit access to source, all tenants or budget writes |
| `artifact.source.read`, `audit.read` | Explicit scoped source access or administrative audit access | Worker ownership or other capabilities |
| Worker service capabilities | Claim matching work, renew, upload and request completion for its assignment | Browser login or user configuration |

Provision initial bindings via deployment configuration; no role-management UI in v1.
Schedules store an authorized execution principal and scope, with permission checked on
each fire. Any service-principal delegation requires explicit permitted bindings. Role
changes take effect on subsequent requests; sessions must not retain stale privileges
indefinitely. Counts and filters must exclude inaccessible repositories, not just hide rows.

Use OIDC authorization-code flow with PKCE and state/nonce validation through the library.
Store browser sessions server-side in PostgreSQL initially. Use opaque `Secure`, `HttpOnly`,
`SameSite=Lax` cookies, CSRF tokens and Origin checks for cookie-authenticated mutations.
Default sessions to 30-minute idle and 8-hour absolute expiry, configurable within policy.
Rotate session IDs after login; revoke on logout. Keep tokens out of local storage and
URLs. Worker/CLI authentication uses service/bearer credentials with the same authorization
service; browser cookies do not authorize internal worker endpoints. Same-origin CORS only.

Restrict redirects to validated same-origin return paths. Set a CSP with no inline script
or third-party script dependencies. Escape source/repository/model text in templates and
DOM updates. Serve untrusted HTML reports as attachments or an iframe sandbox with neither
scripts nor same-origin privileges. Redact logs, audit payloads and validation responses.
Source artifacts require explicit source permission, even when report access is allowed.
Protect CSV exports against spreadsheet formula execution while preserving raw JSON exports.
Scope-safe authorization also applies to retained previews and mutation receipt lookup.
Do not cache authorization decisions in browser-provided capability lists. Re-evaluate
on the server; capability lists are only hints for which controls the UI should display.

### API contract for UI, CLI and backend slices

The following routes are the v1 contract. Implement OpenAPI and Pydantic models in F01,
then executable handlers in their owning slices. Do not expose placeholder routes as
successful operations. All IDs are opaque. Use `Idempotency-Key` for mutations and
`If-Match` with resource versions for edits/control actions. Retry lookup by idempotency
key occurs before version comparison so a lost successful response can be recovered.

| Route under `/api/fleet/v1` | Request/result contract | Slice |
|---|---|---|
| `GET /me`, `/capabilities`, `/catalogs` | Principal scope, capabilities, implemented features and approved bounded choices | F06 |
| `POST /submission-previews` | Bounded JSON or multipart CSV plus policy/version and allowed overrides → preview ID, expiry, row diagnostics, limits | F06 |
| `POST /submissions` | Preview ID and key → durable batch ID, admitted/rejected counts, status link | F06 |
| `GET /submissions`, `/{id}`, `/{id}/items` | Scoped batch and all row outcomes, paginated | F06 |
| `GET /submissions/by-key/{key}` | Recover caller-scoped submission after lost response | F06 |
| `GET /scans`, `/{id}`, `/{id}/jobs`, `/{id}/events` | Cursor pages, policy digest, input, coverage, current actions, resource version and `as_of` | F06 |
| `GET /scans/{id}/monitoring`, `/{id}/logs` | Consistent progress snapshot or bounded cursor log feed with attempt filters, freshness and gap indicators | F06 |
| `POST /scans/{id}/actions` | Action, reason, expected version, eligible target IDs and optional retry allowance → action receipt and current state | F06 |
| `GET /artifacts/{id}` | Authorized verified download; source permission checked separately | F06 |
| `GET /policies`, `/{id}/versions` | Published/retired versions and authorized drafts | F06 |
| `POST /policies`, `POST /policies/{id}/drafts`, `PATCH /policy-drafts/{id}` | Create policy ID with initial draft; clone/edit settings with expected revision → draft/diff | F06 |
| `POST /policy-drafts/{id}/validate`, `/{id}/publish` | Field validation or immutable published version/digest | F06 |
| `POST /policies/{id}/versions/{version}/retire` | Reason and version → retirement event | F06 |
| `GET /schedules`, `POST /schedules`, `PATCH /schedules/{id}` | Pinned scope/policy, rule/timezone, enabled flag and expected revision → revision/next runs | F07 |
| `GET /schedules/{id}/occurrences`, `/integrations` | Authorized history/reference metadata; no secret values | F07 |
| `GET /budgets`, `/{id}/ledger`, `PATCH /budgets/{id}` | Settled/reserved/unknown balances; limit revision with reason and parent bounds | F08 |
| `GET /repositories`, `/{id}/history`, `/portfolio`, `/health` | Scoped summaries, comparable results and operational metrics | F10 |
| `POST /exports`, `GET /exports/{id}` | Bounded filter snapshot/format → durable export job or ready artifact with expiry | F10 |
| `GET /audit` | Scoped paginated configuration and control history | F06 onward |
| `POST /admin/dispatch-controls` | Explicit allowed suspension/drain setting, scope, reason and expected version | F13 |

Also specify service-only routes in F01: `/internal/jobs/claim`, `/internal/jobs/{id}/heartbeat`,
`/internal/jobs/{id}/progress`, `/internal/jobs/{id}/complete`, `/internal/jobs/{id}/fail`
and `/internal/model-operations`.
Claims include approved capabilities; other worker writes carry attempt/owner/generation/
epoch. Model calls carry logical operation key and digest. Internal routes remain fully
authenticated and must not be callable with a user session. UI controls never use them.
Add signed `POST /webhooks/{integration_id}` in F07. It uses the integration's signature
and replay checks, not browser sessions. Add OIDC login/callback/logout outside the JSON
namespace. Callback/logout behavior must follow the section 3 session rules.

Route suffixes in the table inherit their row's resource prefix. In OpenAPI, list every
full route explicitly. Mutating endpoints with no existing version use idempotency alone;
validation/preview do not require `If-Match`. For existing resources, make the ETag the
canonical version and reject conflicting versions repeated in a request body. An action
receipt includes action ID, resulting control version, affected work, and pending stop
state. `stopping` is a displayed execution condition, not an extra job-state transition.

Use a stable error body: `code`, safe `message`, `field_errors`, `retryable`, `request_id`.
Return 401 for expired/missing authentication, 403 for denied operations, 404 for absent
or concealed resources, 409 for idempotency/state conflicts, 412 for stale versions,
422 for field validation, 429 for throttling and 503 for unavailable dependencies.
State conflicts include safe current state/allowed actions when authorized. Never
silently retry a changed action against a newer version. Require a fresh operator choice.
Server eligibility remains authoritative even when buttons are disabled or hidden.

Use cursor pagination with deterministic `(created_at, id)` ordering, a default 50 and
maximum 200 items; allowlist sort/filter fields. Event feeds use a monotonic aggregate
cursor. Enforce byte/time bounds for logs and exports. Large exports are durable jobs,
never tied to the browser lifetime; recheck scope before execution and download. Backend
returns coverage numerators/denominators and operational status explicitly. Browser code
must not infer success from finding count or completed-job percentage.

Ship OpenAPI schemas, policy examples, error examples and a UI/API permission test matrix.
Browser tests must use the real API/service and PostgreSQL for core flows; mocked browser
responses alone do not qualify controls, idempotency or permissions.

## 4. Dependency order

`F00 → F01 → F02 → F03 → F04 → F05 → F06 → F07 → F08 → F09 → F10 → F11 → F12 → F13 → F14`

Each slice adds working behavior. F05 is the first local fleet path with synthetic inputs.
F06 adds the shared API, initial UI and versioned policies. F07 adds remote intake and
schedule controls. F08 adds budget controls. F09 adds governed model use and its policy
controls. F10 expands the same UI with portfolio analysis and fleet health. F12 is cluster execution.
F14 is measured qualification. A missing real corpus blocks capacity qualification,
not implementation against synthetic fixtures. No slice can waive an earlier failure.

For each slice, implement its backend contracts, authorization and acceptance checks
before enabling its UI controls. Do not defer backend correctness to the UI slice.

## 5. Implementation slices

### F00 — Baseline and measurement contract

**Work:** Record the commit, working-tree dependencies, current test results and image
identities. Verify the untracked timing/CPG modules and their tests before relying on
them. Do not delete them or silently commit unrelated work. Define the benchmark
manifest: repository ID, pinned revision, languages, size class, expected profiles,
model policy, classification and authorized source reference.

Build a measurement command around existing timing events. Record elapsed/CPU time,
peak memory, temporary disk, input/output bytes, per-profile time, retries and calls.
Mark unavailable measurements as unavailable. Run cold/warm fixture checks. Collect
about 50 representative repositories when available. Define daily arrival patterns.
Record the operator journeys and synthetic role fixtures from section 3 as acceptance
inputs. Baseline current report fields so the UI preserves coverage limitations.

**Acceptance:** Repeatable machine-readable measurements; no secrets/source in logs;
local scan/report fixtures unchanged. Record an initial capacity estimate and its limits.
An unavailable representative corpus remains an explicit F14 prerequisite.

### F01 — Fleet configuration and versioned contracts

**Work:** Add strict request, policy, job, event and manifest models. Add a separate
fleet configuration loader. Pin selection/catalog content, query digests, tools,
classification rules, limits and optional model settings. Require an explicit model
mode; default fleet mode to discovery-only. Do not inherit `unmetered=True`, ungated
triage or degraded evidence silently from `PipelineOptions`.

Define backend interfaces for job storage, artifact transfer and isolated execution.
Use FastAPI plus SQLAlchemy/PostgreSQL as the initial control-service design.
Lock the framework, Jinja2, OIDC library, PostgreSQL driver and storage SDK dependencies.
Use GCS as the initial production artifact backend to match existing acquisition code.
Keep the interface portable; do not implement three cloud providers before one works.
Use local filesystem storage for tests only. Record a different provider choice if
the deployment environment requires it before F04.

Define section 3 API request/response/error schemas and permissions now. Include policy
drafts/versions, previews, capabilities, control receipts, schedule revisions and budget
views. Define `repository-scan-v1`, its bounded field catalog and mapping to `PipelineOptions`.
Specify UI package/static routes and CSP-compatible assets. Add OpenAPI contract fixtures
without publishing nonfunctional runtime handlers.

**Acceptance:** Reject unknown schema versions, unbounded limits, arbitrary executable
paths and unsupported policies. Canonical identity is stable across serialization order
and changes when relevant configuration changes. Local CLI installs still work without
fleet dependencies. Add schema examples with synthetic data.
Test policy/model compatibility, secret-field rejection and stable capability names.
Confirm the wheel includes templates/static assets when the first assets arrive in F06.

### F02 — PostgreSQL persistence and migration lifecycle

**Work:** Add fleet-only SQLAlchemy metadata and Alembic migrations for the records in
section 3. Use timezone-aware timestamps, integer micro-USD and suitable uniqueness/check
constraints. Add indexes for eligible claims, lease expiry, tenant status and event cursors.
Use bounded connection pools, transaction deadlines and a separate migration role.
Runtime roles must not perform DDL. Startup checks the schema version; it does not
race other replicas to migrate it.

Include policy drafts/versions and retirement, preview storage/expiry, browser sessions,
mutation receipts, control versions and configuration audits in the schema design. Add
schedule and budget tables in their owning later migrations. Use unique constraints for
draft-publication revisions and scoped mutation keys. Accepted scans retain immutable
effective configuration, not only a pointer to a mutable draft.

Add a pinned PostgreSQL local test service and CI service. Keep SQLite local migrations
unchanged. Test actual PostgreSQL with independent connections; SQLite is not a substitute.

**Acceptance:** Fresh install, upgrade from the prior fleet schema and restart preserve
data. Constraint tests reject duplicate requests/results and cross-scope references.
Document backup and forward-repair strategy. Destructive schema downgrade is not the
default rollback procedure. Existing local persistence tests pass.

### F03 — Queue, leases, events and reconciliation

**Work:** Implement section 3 transitions as one service layer used by every caller.
Add bounded retry policy, failure categories, fair tenant scheduling and maximum active
work per tenant/pool. Include delayed eligibility and starvation prevention. Implement
reconciliation in bounded batches safe for multiple controller replicas.

Persist events in the transition transaction. Notifications may reduce polling delay,
but polling must recover missed signals. Add an outbox only for external delivery;
outbox consumers deduplicate event IDs. Add basic queue/lease metrics now.

Add service methods for allowed actions and versioned mutation receipts. Include dispatch
suspension in claim eligibility. Claims must not depend on live browser sessions. Enforce
retry/resume differences and additional retry allowances. Action audit and transition
commit together. Configuration changes cannot mutate a job's pinned scan policy.

**Acceptance:** Barrier-controlled concurrent tests prove one live owner per generation,
reclaim after expiry, rejection of a stale worker, no duplicate dependent jobs, bounded
retries, cancellation/completion ordering and pause/claim ordering. Kill a controller
between transactions and restart it. All accepted work remains discoverable. Do not
use long sleeps to simulate time; isolate database-time access for deterministic tests.

### F04 — Artifact transfer and authoritative publication

**Work:** Implement filesystem and GCS artifact adapters, bounded streaming transfer,
immutable writes, version/hash verification and attempt manifests. Reuse existing
receipt/archive validation. Add publication through the queue service and authorization
scope. Store report/coverage projections in the publication transaction. Add conservative
orphan reconciliation with a dry-run report before destructive cleanup is enabled.

**Acceptance:** Test truncated upload, corrupt bytes, traversal, duplicate upload,
mutable-object replacement, unauthorized prefix, missing object and oversized manifest.
Inject a crash after upload but before database commit, and after commit before response.
Retry must produce one accepted result. A stale worker's upload stays unreferenced.
Reports and source artifacts have separate access classifications. Record safe media types
and download names. Define serving rules that prevent report HTML executing in the UI origin.
Run an actual adapter test against an authorized test bucket before cloud qualification;
mock tests alone are insufficient. Local tests need no cloud credentials.

**As built (F04, [record](../development/fleet-f04.md)):** `ArtifactTransfer.put` takes an
attempt scope (tenant, scan and authority from the claim), because the key needs them.
`QueueService.complete` requires one verified object for each manifest file. The filesystem
backend gets a `directory`; orphan deletion needs `orphan_cleanup: delete`. Input grants use
`service_stream` only; signed URLs are not built. The live GCS adapter test is still open: it
needs an authorized test bucket.

### F05 — Private repository runner and local fleet loop

**Work:** Extract a reusable single-repository entrypoint from `csv_pipeline.py` without
duplicating scan logic. Accept a validated immutable input manifest and pinned policy.
Return a structured result with required profile outcomes and report artifacts.
Keep a private `Store` and workspace per attempt. Do not share a SQLite database,
pipeline lock or mutable CPG directory across attempts.

Add a trusted worker loop that claims, stages, starts execution, renews its lease,
uploads and requests publication. Heartbeats must not depend on scanner log output.
Bound child process groups, deadlines and shutdown. On lost authority, stop children
and refuse publication. Add draining: stop claims, finish or abandon within a bounded
grace period. Wipe private scratch only after retention/publication rules permit it.

Use a local execution backend for synthetic fixtures. It must be clearly marked as
development-only until the isolation backend is qualified. Add a container backend
for untrusted source; no Docker socket is mounted into a scanner container.
Live model access remains disabled until F09.

Emit durable stage/profile progress with monotonic sequence and generation. Reject stale
progress as well as stale completion. Batch progress writes and bound log volume; do not
store every scanner output line in PostgreSQL. Separate heartbeat, process liveness and
actual progress times. Retain redacted bounded logs as scoped artifacts. Only verified
final results determine success, even when a progress update is lost.

Implement the live monitoring contract above, including phase/profile milestones, cursor
log chunks, attempt-specific counters and timestamps. Tests inject duplicate/out-of-order
progress, worker clock skew, expired generations and a terminal-result race. Verify that
sampling/redaction/log limits do not delay heartbeats and cannot leak another scan's data.

**Acceptance:** Run at least two workers against real PostgreSQL and separate workspaces.
Scan vulnerable/fixed fixtures with a real scanner, retain exact reports and preserve
coverage semantics. Kill one worker; another finishes the retained job. A restarted
attempt does not depend on the old workspace. Keep old local CSV tests passing.
No cross-pod stage-resume guarantee exists yet: failed repository work restarts.

**As built (F05, [record](../development/fleet-f05.md)):** the runner reuses `run_pipeline`
for one row with two new options: `advisory=False` for discovery-only runs, and a `profiles`
filter. The required profile set is pinned when acquisition is accepted. Acquisition supports
retained development archives only, until F07. The monitoring snapshot is assembled in F06
from the milestones, progress snapshots, heartbeat times and log chunks that F05 records. The
container backend exists, but no attempt has run in a container yet.

### F06 — Authenticated API, CLI, initial UI and versioned policies

**Work:** Expose versioned endpoints for submission, scan/job status, event pagination,
pause, cancel, resume, worker claim/heartbeat/complete and authorized artifact retrieval.
Use the service layer; do not put independent state transitions in HTTP handlers.
Add `veriflow fleet submit/status/pause/cancel/resume/events` and worker/controller
entrypoints. Print scan IDs and stable error codes. Status reads must be paginated.

Add a principal model with tenant/repository permissions and separate worker identities.
Use OIDC validation for users and scoped workload identity for services in deployment.
Validate issuer, audience, expiry and key rotation. Development credentials must be
explicitly enabled and rejected by the production profile. Trust proxy identity headers
only when the deployment proves they cannot be supplied directly by clients.

**Acceptance:** Unauthenticated and cross-tenant access fail for every read/write route,
including events, worker completion and artifact downloads. Spoofed worker capability
or tenant claims fail. Repeated control requests are idempotent. Rate/size limits,
redacted errors and cursor bounds work. Test authentication failure and key rotation.
If browser authentication uses cookies, test CSRF protection on control actions and
restrict session cookies and CORS. Keep signed artifact URLs short-lived and scoped.
Produce a runnable local guide for submit → status → report → cancel/resume.

**UI/configuration work:** Implement the F06 pages/routes from section 3, including policy
draft/validate/diff/publish/retire and CSV preview/submit. Bootstrap the approved catalog
and development roles. Implement shared services for preview, submission, policy
publication, audit and action eligibility. Render basic summaries and reports now.
Resolve approved overrides at submission and persist the effective settings/digest.
Reject model-enabled submission until F09 is available.

Add OIDC login/callback/logout routes, server-side sessions, CSRF and the specified
cookie/CSP rules. Add polling and conflict handling. Add Playwright tests against the
real API and PostgreSQL, plus API tests for each capability/scope. Document one command
to start the local API/UI with explicit synthetic credentials.

**Additional acceptance:** In the browser, publish a discovery-only policy, preview a
mixed-validity CSV, submit, inspect a real fixture scan and download its exact report.
Exercise pause/resume/cancel/retry against worker races. Double-click/lost-response tests
create one submission. Stale draft edits return 412 without overwriting newer data.
Concurrent publication creates one version. Retirement after preview blocks submission.
Running scans keep their pinned policy. Viewer controls fail at the API. Closing the
browser leaves work running. Test expired login, CSRF, keyboard navigation, hidden-tab
polling, stale data, safe errors and separate source-artifact authorization.
Monitor a deliberately slow real fixture from start to finish. See its phase/profile
changes and elapsed time before completion. Test a quiet but heartbeating stage, worker
death, retry, missing telemetry and a browser disconnect/reconnect. Event replay must not
duplicate rows or regress state. Cancellation keeps polling until execution is stopped.
Verify unknown denominators never produce an overall percentage. Test bounded logs,
cursor gaps, reading older log entries, keyboard navigation and scoped monitoring routes.

### F07 — Acquisition, schedules and webhooks

**Work:** Add acquisition jobs ahead of repository scan jobs. Reuse Git/GCS validators,
credential handling, archive limits and receipts. Capture immutable bytes and resolved
Git commit/GCS generation. Commit acquisition completion and scan-job creation together.
Record rejected/unstarted rows, not only successful archives. A mutable ref must be
resolved on each new scheduled scan before result reuse is considered.

Add durable schedules with timezone, next fire time and a unique schedule/fire key.
Define missed-run policy: one catch-up by default, bounded history, no restart storm.
Add signature-checked webhooks, replay protection and delivery ID deduplication. Treat
webhooks as scan requests; never execute arbitrary payload commands or trust a supplied
source URL outside repository authorization. Bound concurrent acquisition per host.

Implement the schedule/integration pages. Show next runs, timezone/offsets, pinned version,
execution principal, enabled state and delivery history. Apply optimistic concurrency and
section 3 DST/catch-up rules. Show reference names/health, never secret values. Disabling
a schedule does not cancel materialized scans. Recheck principal and policy at each fire.

**Acceptance:** Duplicate webhook and simultaneous scheduler replicas create one request
per occurrence. Repeated CSV rows stay visible. Failed acquisition cannot become a
successful scan. Test ref movement, immutable retry input, bad signatures, redirects,
unauthorized hosts, credential redaction and archive expansion limits.
Browser tests edit/disable schedules, detect stale edits and preserve old occurrences.
Test DST transitions, retired policies and revoked execution permissions. Delivery error
views must not expose webhook signatures or credential values.

### F08 — Central budget ledger and provider operation state

**Work:** Add hierarchical fleet/tenant/run budgets, request caps, token/request rates
and provider concurrency limits. Reserve all relevant limits atomically in a fixed lock
order. Server policy sets prices and maximum tokens; callers cannot reduce the estimate.
Use integer units and conservative cost bounds including supported provider billing
components. Reject policies whose maximum charge cannot be bounded.

Model operation states include `reserved`, `dispatching`, `succeeded`, `known_failed`
and `unknown`. Persist dispatch intent before external I/O. A crash after this point
is uncertain unless provider evidence proves otherwise. Keep reservations for uncertain
charges; do not release them because the scan lease expired. Reconcile actual usage
idempotently. Separate money, request-count, rate-window and active-call accounting.
Define UTC daily periods, rollover and outstanding reservations. New budgets must not
erase prior unsettled charges or reset a logical run cap on worker retry.

Implement budget views and versioned limit-change services/routes. Show settled, reserved,
unknown and available amounts separately. Limit writes require `budget.write`, a reason,
parent-bound checks and current resource version. Lowering a cap cannot release obligations.
Run-cap adjustments are separate audited events. Unknown-charge reconciliation remains
an evidence-backed operator procedure, not a refund button.

**Acceptance:** Concurrent requests cannot overspend the configured reserved bound.
Test duplicate settlement, conflicting operation keys, response loss, restart, midnight
rollover, cancellation, pricing changes and unknown charges. A blocked ledger fails
closed for model dispatch. No actual provider calls are required for this slice.
If reported cost exceeds the bound, retain the actual cost, stop affected dispatch and
raise an accounting alert. Do not truncate usage to make the budget appear satisfied.
Test concurrent budget edits and admission, stale browser forms, unauthorized increases,
parent ceilings, lowering below obligations and exact agreement between UI and ledger.

### F09 — Governed model gateway and both call paths

**Work:** Add the only fleet component with provider credentials. Route advisory through
a fleet `Adapter`; route `llm_discovery.invoke_live` through an injectable transport too.
Preserve local adapters and replay behavior. Every physical provider retry must pass
through ledger/rate admission; avoid nested retries that bypass accounting.

Bind calls to tenant, scan, policy, logical call identity and request digest. Check current
execution authority before accepting new calls. Cache/retrieve the durable response by
operation key when the same call is retried after a worker crash. Unknown outcomes are
not automatically resent unless provider idempotency or an explicit retry policy permits
it. Record any new potentially billable attempt. Central accounting is authoritative;
local reports link to it rather than adding its spend twice.

Enforce classification, source transmission permission, endpoint allowlists, request
and response limits, evidence policy and model identity. Keep model outputs as untrusted
data. For strict offline scans, run advisory/discovery in a separate restricted execution
phase with gateway-only access. No provider key or general egress reaches scanner code.

Enable model policy fields from approved catalogs. Show transmission/classification,
evidence mode, cost caps and model identity in preview and scan details. Model enablement
requires a newly published policy; it does not modify active scans. Surface unsupported,
budget-blocked and unknown-charge states without suggesting a successful model review.

**Acceptance:** Fake-provider fault tests cover both advisory and discovery, concurrent
calls, 429, invalid output, timeout, connection loss and cancellation during dispatch.
Network-denial tests show that fleet workers cannot bypass the gateway. Retain current
gate and report semantics. A small authorized live-provider test qualifies transport and
accounting only; it does not establish detection quality.
Browser tests cannot enable forbidden classification/model combinations or bypass caps.
Revoked credential references block dispatch without exposing values. Both provider paths
appear in the same durable usage view. Secret values never enter HTML, JSON or browser storage.

### F10 — Portfolio view, reporting and alerts

**Work:** Extend the F06 UI; do not create a second application. Show batch and
repository status, revision, policy, age, expected/completed profiles, gaps, attempts,
failure reasons, model cost and report links. Include filters, pagination, CSV/JSON
export and compatible finding-history comparisons. Escape repository-controlled text.
Never embed source snippets into fleet metrics or unrestricted exports.

Implement repository history, comparison, health and durable export routes/pages. Report
operational completion separately from profile completion and coverage limitations.
Authorize and bound aggregate queries before rendering. Avoid per-row database/API fetches.
Render at most the current page of rows; use background export jobs for larger datasets.
Include audit/history links and Grafana links, not an iframe with privileged Grafana access.

Add Prometheus metrics and a provisioned Grafana dashboard for queue age/depth, stage
duration, resource failures, retries, lost leases, provider limits and artifact failures.
Use low-cardinality labels; put repository/job/attempt IDs in scoped logs/traces instead.
Add tested alerts for stalled work, deadline risk, budget exhaustion and dependency loss.

**Acceptance:** A mixed batch shows successful, partial, rejected, failed, unsupported,
cancelled and reused rows without losing any inputs. Zero findings retains coverage
limits. Dashboard totals agree with authoritative state after event replay. Test tenant
filters, export authorization, HTML injection and artifact access after workspace deletion.
Verify at least one alert through the configured local monitoring stack.
Test keyboard/table labels, browser navigation, pagination, CSV formula escaping and
permission revocation during export. Closing the tab must not cancel an accepted export.
Test poll reconnect and unavailable metrics without replacing prior values with zero.
Add batch live-progress counts, long-running/quiet-phase filters and configured stall/
deadline alerts. If ETA is implemented, test its sample eligibility and uncertainty range.
No-progress warnings must remain distinct from failed scans and unavailable telemetry.

### F11 — Cache reuse and recovery qualification

**Work:** Add explicit identities for scan-result reuse. Bind source, tools/frontends,
repairs, rules, effective settings, evidence policy and schema. Separate model reuse by
model/prompt/context/settings and expiry. Limit reuse to authorized scope. Do not reuse
a partial result as a fully completed scan. Keep reused date and original execution date.
Current local CPG reuse can remain local; cross-worker CPG reuse is conditional work.

Add a fault-injection harness and restore procedure. Check accepted manifests after
database/artifact restore; missing bytes produce a visible integrity failure, not success.
Do not rewind provider accounting and resend uncertain calls after restoring an older DB.
Freeze model dispatch until post-backup usage is reconciled with retained gateway/provider
records. Document the operator decision if that evidence is unavailable.

**Acceptance:** Changed rules, tools, policy or source invalidate the correct cache.
Cross-tenant lookup fails. Mixed cold/warm runs have separate counters. Kill execution
at each publication boundary and recover. Restore to a clean environment, retrieve
reports and resume unfinished work. Verify no stale result publication or lost input rows.
Restore policy versions, schedule revisions and audit records too. Invalidate restored
browser sessions so expired/revoked access cannot return. UI history links must resolve
to original configurations and distinguish fresh execution from reuse.

### F12 — Restricted cluster deployment and resource pools

**Work:** Add deployment manifests for API/controller replicas, trusted worker agents,
acquisition, scan execution, model gateway and monitoring integrations. Serve the built-in
UI from the API deployment; do not add a separate frontend deployment.
Use external managed PostgreSQL/object storage where the environment provides them.
Package development services separately from production dependencies. Pin image digests
and qualify the actual node architecture. Reuse existing restricted-runtime tests.

Use a constrained execution backend. Agents launch only approved pod templates with
validated parameters; API requests cannot supply images, service accounts or commands.
Use separate pods/security contexts for networked staging/acquisition, offline scanners
and optional advisory phases. Kubernetes NetworkPolicy applies to the whole pod; putting
a gateway/credential sidecar next to a scanner does not create per-container isolation.
Handoff volumes are attempt-scoped, with one writer and explicit phase ownership. Stop
SQLite writers before transferring ownership. Never share mutable state across attempts.

A repository lease stays with the trusted agent while execution phases run. Record child
resource IDs before/after creation with deterministic names so retries discover existing
resources. Reconcile orphan pods and stop old phases after lease loss. A child pod cannot
publish without the current generation. Configure Kubernetes retry behavior so it does
not multiply the application's retry budget. Use scoped RBAC without wildcard resources,
no scanner service-account token, non-root execution, no privilege escalation, bounded
scratch and resource limits, default-deny network rules and no privileged nested runtime.

Use approved toolchain capability pools. If one repository needs several images, retain
one repository job and execute required profile groups sequentially through compatible
images with verified handoffs. Do not mark unsupported images as complete or build an
unqualified universal image to hide the mismatch.

**Acceptance:** Local restricted-container tests pass, then execute on the target cluster.
Verify identity, SCC/admission, network denial, mounts, real scanner fixtures, artifact
retrieval, lease recovery and multiple workers. Kill a pod/node and roll API/worker versions.
Test wrong architecture/toolchain rejection. No local rehearsal substitutes for OCP acceptance.
Verify same-origin TLS routing, session persistence across API replicas, logout/revocation,
OIDC callbacks, CSP/static assets and restricted HTML downloads in the actual deployment.
Do not require sticky sessions. A restarted API replica must not lose accepted UI actions.

### F13 — Autoscaling and operational release

**Work:** Begin with measured fixed pool sizes, then add KEDA if the cluster supports it.
Scale on eligible work by resource class with bounded minimum/maximum replicas. Exclude
paused, delayed, unsupported and budget-blocked jobs. Monitor oldest eligible age and
deadline risk. Account for CPU/memory, provider quotas, DB connections and storage limits.
Add graceful drain, scale-down stabilization and capped acquisition concurrency.

Provide runbooks for database/object/provider outage, dead jobs, budget reconciliation,
credential rotation, backup/restore, cache corruption, retention, scaling and rollback.
Use additive schema changes and explicit supported worker/API schema ranges. Reject
incompatible workers before claim. Deploy migrations once, then compatible services.

Enable audited dispatch suspension/drain controls for authorized fleet administrators.
Keep arbitrary pool/image/cluster editing outside the UI. Document how suspension affects
new claims and new model dispatch; in-flight calls can still incur cost. Keep current
assets compatible with the deployed API during rolling updates; on incompatible responses,
prompt reload and preserve mutation keys rather than repeat actions automatically.

**Acceptance:** Burst/backlog and scale-to-zero tests make progress without exceeding caps.
Scale-down during a scan loses no accepted request. Blocked model work does not create an
unbounded pod count. Restore, alert response and compatible rollback drills pass. Record
resource and recovery objectives with measured evidence before release.
Test old browser pages during rollout, config rollback through a new policy version,
dispatch suspension races and denied admin operations. Add operator runbook walkthroughs
using the UI and equivalent CLI commands.

### F14 — Capacity, coverage and cost qualification

**Work:** Run the agreed representative portfolio under frozen source/policy/tool/image
identities. Use at least three consecutive 24-hour windows. Test cold execution and
daily rescan behavior separately. Include the expected large-repository cases, profile
mix, intake bursts and optional model policy. Retain raw events, metric exports, per-repo
results, costs and infrastructure sizing in an evidence manifest.

Include 20 concurrent operator sessions as the initial test workload, with documented
polling and export activity. Target p95 under 2 seconds for ordinary paginated reads and
under 3 seconds for action acknowledgements, excluding login/external transfers. Record
environment and errors. Adjust targets explicitly before qualification if deployment
constraints require it. UI load must not starve lease renewal or provider accounting.

**Acceptance:** Each qualification window processes more than 1,000 distinct repository
identities at the agreed profile completion target and cost/resource limits. Report
fresh execution separately from reused results. To claim fresh-scan capacity, require
more than 1,000 fresh successful repository executions/day with reuse disabled. Partial,
failed, unsupported and cancelled work cannot inflate that count. Report all outcomes.
If only rescan/reuse throughput passes, label the narrower claim explicitly.

Preserve detection behavior on the existing vulnerable/fixed and cross-file fixtures.
Report benchmark quality separately from orchestration performance. Record median/tail
completion latency, deadline misses, backlog trend, retry overhead and operator recovery
time. If the target fails, identify the measured bottleneck and implement the smallest
needed correction. Requalify affected paths; do not lower coverage to pass silently.

Deliver the final deployment bundle, operations guide, evidence manifest and unresolved
limitations. Mark fleet qualification complete only when the external acceptance gates pass.
Include UI/API permission tests, browser flow evidence and configuration/audit provenance
in that manifest. Infrastructure throughput alone does not complete operator acceptance.

## 6. Verification commands and evidence

Existing commands:

```sh
uv run pytest
uv run ruff check .
```

Create the following entrypoints as part of the owning slices. They are proposed commands,
not commands that exist at this document's baseline:

```sh
uv run pytest tests/fleet -m postgres
uv run pytest tests/fleet -m integration
uv run python scripts/validate_fleet.py --scenario local-recovery
uv run python scripts/validate_fleet.py --scenario restricted-runtime
uv run python scripts/validate_fleet.py --scenario restore
uv run python scripts/measure_fleet.py --manifest PATH --output PATH
```

Register test markers. CI must fail, not silently skip, when its required PostgreSQL
service is absent. External cluster/provider/bucket tests must use explicit configuration
and report unavailable gates. Unit tests use synthetic data and fake providers. Add a
dedicated fleet CI workflow; the existing OSV workflow is not sufficient fleet coverage.

Add the following proposed browser-test command in F06. Provision its locked browser
binary in CI; do not download a browser at application runtime:

```sh
uv run pytest tests/fleet/web -m browser
```

Use browser cases for viewer, operator, policy publisher, budget administrator and a
second tenant. Include API-only attempts to bypass hidden controls. Test tab close,
refresh after lost response, concurrent edit, session expiry, CSRF, malicious report
content, inaccessible aggregate rows, revoked access and interrupted polling. Retain
failure screenshots and traces with secrets redacted. Test keyboard focus, form labels,
error associations and status text without relying on color. Run the core flow at desktop
and narrow-screen widths. The UI must remain usable with long repository names/errors.

Run focused checks per slice and the full local suite at integration boundaries. Capture
baseline failures before edits so unrelated failures are not misreported as new regressions.
For real scanner/container checks, record tool/image identities and the exact fixture set.
Never report synthetic queue throughput as repository scan throughput.

## 7. Required adversarial review matrix

| Scenario | Required outcome | Owning slices |
|---|---|---|
| Two workers claim together | One current generation; no lost job | F03, F05 |
| Old worker returns after expiry | Upload may exist; publication rejected | F03–F05 |
| Cancel races completion | Serialized decision and retained audit trail | F03, F06 |
| Upload succeeds, DB response is lost | Idempotent publication; one accepted manifest | F04 |
| Worker loses private SQLite | Restart from durable input; no hidden dependency | F05, F11 |
| Duplicate CSV/webhook/schedule | Visible inputs; deduplicated logical occurrence | F06, F07 |
| Provider accepted call, reply lost | Unknown charge retained; no blind retry | F08, F09 |
| Worker tries another tenant's artifact | Access and publication denied | F04, F06 |
| Bad repo text/paths/archives | Bounded processing, no traversal or script injection | F04, F07, F10 |
| Cache identity changes | Relevant work reruns; history remains accurate | F11 |
| Controller/DB/cluster outage | Accepted requests survive; authority expires safely | F03, F11–F13 |
| Node loss or duplicate child pod | No stale publication or multiplied retry allowance | F12 |
| Old database restored | Validate artifacts; reconcile spend before model dispatch | F11, F13 |
| Large repo and provider backlog | Fair progress with explicit limits and coverage gaps | F13, F14 |
| Double submit or successful action response lost | Same mutation receipt; no duplicate scans/retries | F06 |
| Two editors update/publish one draft | Conflict or one immutable published version; no lost edits | F06 |
| Retire policy after preview / before schedule fire | Reject stale submit or block occurrence visibly | F06, F07 |
| Old browser action against changed state | Version conflict; no automatic reapplication | F06, F13 |
| Role revoked or tenant filter manipulated | Every route, total, export and download enforces current scope | F06–F10 |
| CSRF, unsafe report HTML or CSV formula | Mutation denied or content safely isolated/escaped | F06, F10 |
| Budget lowered during a reservation | No erased obligation; block new admission as needed | F08 |
| UI polling/export burst during scans | Bounded DB load; lease renewal remains healthy | F10, F14 |
| API replica restart / old sessions restored | Accepted actions survive; restored sessions invalidated | F11–F13 |
| Progress reordered, duplicated or from old generation | Current attempt view never regresses; stale writes rejected | F03, F05, F06 |
| Quiet scanner with healthy heartbeat | Show elapsed time/unknown progress; no fabricated failure | F05, F06 |
| Browser reconnect or retained log cursor expires | Resume safely with snapshot/cursor and explicit gap | F06 |
| Cancelled scan still has a running child | Continue monitoring pending stop until reconciled | F05, F06 |

## 8. Decisions and external gates

Default engineering choices are fixed by this plan: PostgreSQL control state, private
attempt SQLite, pull leases, immutable artifacts, discovery-only default and no broker.
The UI choice is also fixed: same-origin FastAPI/Jinja2, packaged plain JavaScript,
versioned approved templates, shared service/API contracts and no separate frontend.
Use explicit configuration for deployment values. Do not ask for routine decisions again.

| Needed input | Work that can continue without it | Gate it blocks |
|---|---|---|
| Representative authorized portfolio and required profile policy | Synthetic integration and measurement tooling | Final sizing and F14 |
| OIDC/workload identity issuer and audience | Authorization interfaces and local test issuer | Production F06/F12 acceptance |
| Approved object store, bucket and retention policy | Filesystem tests and adapter implementation | Real artifact/restore qualification |
| Target cluster, architecture, registry and quotas | Rendered manifests and restricted local checks | F12–F14 |
| Provider/gateway access, model policy and daily budget | Fake-provider gateway and discovery-only fleet | Live model qualification |
| Required recovery point/time and daily deadline | Instrumentation and recovery implementation | Operational release objectives |

If a value changes the architecture or spends unapproved resources, prepare the concrete
configuration and explain the decision needed. Do not request secrets in chat. Deployment
and sustained paid qualification require scope already authorized by the user or a concrete
approval at that point. The plan itself does not grant cloud access or a spend allowance.

## 9. Conditional extensions after measurement

**Stage jobs:** If repository restarts waste significant work or memory pools wait for
model calls, define portable manifests at acquisition, language scan, advisory and report
boundaries. Test replay on a different worker with no original workspace. Then add a
dependency graph using the same lease/publication service. Define fan-in over the expected
profile set; failed branches must yield partial results, not deadlock report generation.

**Shared CPG cache:** If repeated builds dominate, publish verified immutable CPGs keyed
by all frontend inputs and tool identities. Add single-writer publication and private query
copies where mutation is possible. Measure transfer cost and invalidation behavior first.

**Scanner-table PostgreSQL migration:** Do this only if shared transactions or remote
checkpoint access justify it. Audit all local lock assumptions, transaction scopes and
publication paths. Preserve migration compatibility and test actual concurrent scan writes.
The fleet control database does not make the existing scanner store distributed.

**Workflow engine:** Consider Temporal only if durable workflow complexity exceeds the
tested queue model. Write a migration design before introducing dual sources of truth.

These are not required to call the initial fleet complete if F14 passes without them.
If F14 exposes a need, implement and review the relevant extension before requalification.

**Visual workflow editor:** Not part of F00–F14. Only consider it after real use shows
that versioned templates cannot express needed workflows. It would require a validated
workflow schema, cycle/dependency rules, authorization, migration and recovery semantics.
Do not expose arbitrary pipeline graph editing by adding a frontend widget alone.

## 10. Primary technical references

- [PostgreSQL SELECT](https://www.postgresql.org/docs/current/sql-select.html):
  `SKIP LOCKED` is suitable for queue consumers. Application code must add leases and fencing.
- [Kubernetes Jobs](https://kubernetes.io/docs/concepts/workloads/controllers/job/):
  duplicate program execution is possible, including for a single-completion Job.
- [KEDA PostgreSQL scaler](https://keda.sh/docs/2.21/scalers/postgresql/):
  a query can supply the scaling signal. Validate configuration against the installed version.
