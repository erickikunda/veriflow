# Fleet scanning: review and combined design

Status: design proposal, 4 November 2026. No implementation or deployment is authorized
by this document. This reviews [the original proposal](distributed-fleet-scanning.md)
and preserves it for comparison. The current POC scope remains unchanged.

Next: [Codex implementation plan](distributed-fleet-implementation-plan.md), with
ordered slices, acceptance checks and deployment qualification gates.

## Recommendation

Use central, durable scan control with workers that pull eligible work. Keep pod
registration optional for diagnostics and capabilities. A registration record must
not grant ownership of a scan. A database lease grants ownership.

Start with one repository scan per job and a private local state directory per attempt.
Use PostgreSQL for fleet state and object storage for retained inputs and outputs.
Keep SQLite inside each isolated attempt initially. Split expensive stages into
separate jobs only after measurements show a benefit and their input/output contracts
support recovery on a different worker.

This combines the original proposal's central queue, budgets, coverage records and
worker pools with a smaller first migration. It does not require all existing scanner
tables to move to PostgreSQL before fleet work can start.

Include a built-in operator web UI in the first fleet release. Serve it from the fleet
API service under the same origin. The API owns all authorization and state changes.
Closing a browser never pauses or cancels work. Use server-rendered pages with small
JavaScript components, approved pipeline templates and versioned configuration.
Do not build a visual workflow editor in this release.

## Review findings

| Priority | Finding | Required change |
|---|---|---|
| High | Lease expiry alone does not stop the old worker. It can finish after a replacement starts. | Add an increasing lease generation. Reject stale heartbeats and result publication. |
| High | Durable stage IDs do not establish portable stage recovery. Current code uses local files and process locks. | Define and verify portable input/output manifests before stage distribution. |
| High | Snapshot plus profile catalog version is not a sufficient result cache key. | Include all relevant tools, rules, configuration, evidence policy and model inputs. |
| High | A budget reservation needs rules for timeouts and duplicate calls. | Retain uncertain charges and reconcile them. Do not refund on worker death alone. |
| Medium | A full SQLite migration is described as mostly mechanical. | Audit transaction boundaries, uniqueness, races, file publication and recovery. Treat it as a correctness change. |
| Medium | Immediate per-profile distribution can repeat CPG builds and transfers. | Group profiles by repository and language first. Split build/query work only when useful. |
| Medium | Metrics and status arrive too late in the delivery order. | Add tracking with the first queue. Add a richer dashboard later. |
| Medium | Distributed execution is called necessary without measurements. | Distinguish required throughput from resilience and isolation requirements. |

The current code supports these cautions:

- `src/veriflow/csv_pipeline.py::run_pipeline` runs repository rows sequentially.
  `pipeline_lock` permits one pipeline per state directory.
- `src/veriflow/joern_selection.py::scan_selected` loops over selected profiles.
  This is logical expansion, not parallel distributed execution.
- `src/veriflow/persistence.py::Store` constructs a SQLite engine and uses SQLite
  pragmas. `exclusive_worker` is local locking.
- `src/veriflow/joern_cpg.py` uses local files and locks. Its cache key already includes
  more than a snapshot: frontend, repairs, tool identity and prepared inputs.
- `src/veriflow/artifacts.py` captures and verifies local artifact paths. Object storage
  needs a transfer and verification layer; it is not a path replacement.

The timing and CPG modules are untracked working-tree files at review time. They are
useful design evidence, but this review does not treat them as released features.

## Define the target before sizing

Define success as more than 1,000 distinct repository revisions processed in each
24-hour window under a pinned scan policy. Record fresh execution and cache reuse
separately. A failed or unsupported scan must not count as successful coverage.
Keep operational completion separate from the limits of security coverage.

Measure about 50 representative repositories across languages, size, profile count
and expected large-repository cases. Record CPU time, elapsed time, peak memory,
temporary disk, artifact bytes, provider calls, cost, retries and cache hits.
Measure cold and warm runs. Use mean service time for capacity and tail latency for
timeouts and completion deadlines.

For one repository job per execution slot:

`slots = ceil(repositories_per_day × mean_minutes / (1440 × target_utilization))`

At 1,000 repositories/day and 70% utilization:

| Mean execution time | Slots required |
|---|---:|
| 5 minutes | 5 |
| 15 minutes | 15 |
| 45 minutes | 45 |

These are arithmetic examples, not measured throughput. Size above 1,000/day for the
requested margin. Include retries and transfers in service demand. A slot is a
resource allocation, not necessarily a pod or CPU core. Check memory, disk, provider
quotas and acquisition limits separately. For stage pools, calculate demand per pool
using the number of stage jobs per repository. Test bursts and daily deadlines too.

## Combined architecture

```mermaid
flowchart TD
    U[Built-in operator web UI] -->|Same authenticated API as CLI| C
    I[CSV, schedule, webhook] --> C[Authenticated fleet API and controllers]
    C <--> D[(PostgreSQL: requests, jobs, leases, budgets, events)]
    W[Trusted worker agents] -->|Claim and renew| C
    W --> A[Networked acquisition]
    W --> S[Isolated scan execution]
    W --> L[Optional model gateway]
    A --> O[(Immutable object storage)]
    O --> S
    S --> O
    W -->|Verified result manifest| C
    C --> V[Repository and portfolio views]
    D --> M[Metrics and alerts]
```

Arrows show data flow, not unrestricted network permission. Trusted agents claim
jobs through the API; the API performs short PostgreSQL transactions. Direct database
claims are an alternative for trusted workers, not a requirement for scanner processes.
Run multiple API/controller replicas with database-backed coordination.

Use a PostgreSQL job table first. It is enough to test this workload without adding
a message broker. A committed job transition creates dependent jobs and an event in
the same transaction. If external events are needed, publish them from an outbox:
a table of committed events awaiting delivery. Consumers must handle duplicates.
Notifications wake workers; polling and reconciliation recover missed notifications.

Kubernetes manages pods and resource placement. The fleet service manages scan
dependencies, budgets, leases, results and recovery. Kubernetes does not supply those
application rules. An event-driven service still needs periodic reconciliation.

## Built-in UI and configuration decisions

Use FastAPI with Jinja2 templates and small, locally packaged JavaScript modules as the
initial implementation choice. Use ordinary API requests for controls and bounded polling
for updates. Do not require a separate frontend server, a JavaScript application framework,
a CDN or WebSockets. Treat this as a project design choice; dependency versions are pinned
during implementation. The CLI and UI use the same versioned request/response contracts.
Server-rendered reads can call the shared application service directly with the same
principal and authorization checks; they must not query the database independently.

| Screen | Required operator behavior | First slice |
|---|---|---|
| Overview and scans | Show counts, recent work, blocked work and freshness; filter and open a scan | F06 |
| New scan | Select repositories or upload CSV, choose a published policy, validate and submit | F06 |
| Scan details | Show revision, policy, stages, required profiles, attempts, redacted events and exact reports; pause/cancel/resume/retry | F06 |
| Policies | Create a draft from an approved template, validate, compare and publish an immutable version | F06 |
| Schedules and integrations | Configure future submissions, pin policy versions, show next run and delivery failures | F07 |
| Budgets | Show limit, reserved, settled and unknown cost; allow authorized limit changes with audit | F08 |
| Model configuration | Select approved model/credential references and permitted evidence settings | F09 |
| Portfolio and fleet health | Analyze findings and coverage, export results, inspect queues/pools and follow Grafana links | F10 |

F06 runs against retained local/synthetic inputs before F07 adds remote acquisition.
Screens must explain unavailable capabilities rather than offer controls that cannot work.
F10 extends the earlier UI; it must not introduce a second application.

### Live scan monitoring

The scan detail page is a live monitoring console from F06. Refresh active scans every
5 seconds by default. Show the current phase and language/profile, completed and remaining
work, queue time, scan/phase elapsed time, deadline, attempts and next retry time. Show
why work is waiting: dependencies, capacity, provider rate limit, budget, pause or recovery.
Show last worker heartbeat, last actual progress, latest received update and browser refresh
time separately. A live worker is not proof that a scanner is making progress.

Use a stage timeline, per-profile outcome table and bounded redacted event/log viewer.
Include model request counts and settled/reserved/unknown cost when model use is enabled.
Show available reports as they are accepted, with an explicit partial label while the scan
continues. Recent candidate counts are provisional; final counts come from verified reports.
Queue/worker details must respect the operator's scope and health permissions.

Only show a percentage when its denominator is known. Label `7 of 12 profiles completed`
as profile completion, not elapsed-time progress or security coverage. An opaque CPG build
can show elapsed time and activity without a fabricated percentage. Optional ETA requires
comparable timing evidence and an uncertainty range; otherwise show `Not available`.

Distinguish a stale browser connection, unavailable telemetry, missing worker heartbeat,
expired lease and a running phase with no recent progress. A quiet phase is not automatically
failed. Show configured no-progress warnings and deadline breaches; existing lease/timeout
rules decide recovery. Reconnection resumes from durable events without duplicate entries.
Retries retain prior attempts and clearly identify the current attempt.

Batch monitoring shows running, queued, waiting, successful, partial, failed and cancelled
repository counts and links to each active scan. F05 supplies durable progress and bounded
logs, F06 exposes the monitoring API/page, and F10 adds portfolio trends and health alerts.

The first template is `repository-scan-v1`: acquire/verify input, select approved
profiles, scan, optionally run approved model phases, and publish reports. Template
structure is controlled by code. A policy selects approved profiles, model mode,
resource class, limits, timeouts and reuse settings within server-defined bounds.
It cannot select arbitrary shell commands, images, query paths or provider URLs.
Resource classes refer to deployment-managed pools; the UI does not edit Kubernetes.

Draft policies are editable with optimistic concurrency checks: an old browser must not
overwrite a newer edit. Published versions are immutable. Retiring a version blocks new
submissions, but existing scans keep their pinned configuration. Schedules pin a version;
they never follow an implicit "latest" version. Changing a schedule creates a new revision
for future occurrences. A prior version can be copied to a new draft for rollback.
Urgent administrative suspension of dispatch is a separate audited action.

Before submission, show authorized and rejected inputs, requested scope, policy version,
model/source-transmission settings and configured limits. Label estimates as estimates.
Before acquisition, show unresolved revisions and profile selection as provisional.
Preview creates no scans, acquisition traffic or model calls. Submission revalidates
permission, current configuration and idempotency; a preview is not an authorization token.

Use repository-scoped viewer and operator permissions, plus explicit policy-publish,
budget-admin and fleet-admin permissions. Do not infer one privilege from another.
Workers have separate service identities. Credentials are stored outside the UI;
forms select authorized references and never return secret values. Read-only views
must exclude unauthorized repositories from totals, events, exports and report links.

Show actions from backend-computed eligibility. The backend rechecks every action under
the same locks as worker transitions. Use idempotency keys for retries and state versions
for conflict detection. Show cancellation as requested until children stop; publication
authority is revoked immediately. A retry creates a new attempt for eligible failed work,
not a new copy of successful work. A changed scan policy requires a new scan.

Use same-origin OIDC browser sessions with secure cookies, CSRF protection and server-side
session storage. Keep tokens out of browser local storage. Escape repository-controlled
content, restrict script sources, and serve untrusted report HTML as a download or in a
sandbox without scripts or same-origin privileges. Test keyboard navigation, stale data,
expired sessions, reconnects, double submission and concurrent edits.

Keep operational completion, required-profile completion and security coverage separate
in every screen. Do not show "clean" for zero findings or count partial scans as complete.
The built-in UI serves daily operations. Grafana serves detailed infrastructure analysis.

## Required execution rules

1. Intake records every input row, including rejected rows. Resolve mutable Git refs
   to immutable revisions. Deduplicate repeated submissions with a scoped request key.
2. Claim an eligible job in a short transaction using `FOR UPDATE SKIP LOCKED`.
   Set owner, lease expiry, attempt and increasing generation before commit.
   Use database time. Never hold this transaction while a scanner runs.
3. Renew only while the owner and generation match and the lease remains valid.
   If renewal fails, stop execution. Regardless of whether it stops, reject stale output.
4. Write output to an attempt-specific location. Verify hashes and the output manifest.
   Publish the accepted manifest pointer only through a conditional database transition
   that checks generation, lease validity and cancellation state.
5. Commit job completion, dependent jobs and durable events together. Object writes and
   database commits are not atomic. A crash can leave an unreferenced object, which a
   later cleanup process can remove after a retention period.
6. Retry transient failures with bounded exponential delay and jitter. Treat invalid
   input and policy rejection as terminal. Record all attempts. Exhausted retries enter
   a visible dead state; they do not disappear from the repository result.
7. Reconcile expired leases, stalled dependencies, missing artifacts and interrupted
   publication. A unique logical job key prevents duplicate dependent jobs.

Execution is at least once: the same job can run more than once. The accepted result
must be unique for that logical job. Do not promise exactly-once external model calls.
Fencing prevents stale publication; it does not reverse an external request.

## Start, pause, cancel and resume

- **Start:** persist the requested scope and required work before acknowledging it.
- **Pause:** stop new claims for the scan. Let active work finish under a defined policy.
- **Cancel:** stop new claims, revoke active publication authority and request process
  termination. Keep attempts, artifacts and incurred cost for audit.
- **Resume:** reuse verified completed work with the same input and configuration.
  Restart interrupted work at a supported durable boundary. Do not promise continuation
  from inside a killed JVM. A changed policy creates new logical work.

For the first isolated-repository design, a lost pod restarts its repository job from
the retained input. Do not promise cross-pod stage resume until portable checkpoints
exist. This limitation must be visible in the API and capacity measurements.

## Stage separation and caching

First separate acquisition from offline scanning. Run repository scans in private
workspaces. Retain per-profile outcomes even when the repository is the scheduling unit.
Optional model calls must use a central budget gateway from the start.

Next, if measurements justify it, split by repository and language. Build a CPG once
per compatible input/tool configuration and run related profiles against it. Publish
the CPG as immutable. Give queries private copies if the engine can mutate it.
Split individual profiles only when the saved execution time exceeds transfer and
startup costs. Reports and model work can move to lighter pools when their durable
contracts are ready.

Use separate cache identities for acquisition, CPG, scan results and model advice.
Result identities include source bytes, scanner/tool versions, frontend repairs,
query content, effective configuration and evidence policy. Model reuse also binds
model identity, prompt/context and provider settings; apply an explicit expiry policy.
Keep data within its authorized tenant/classification boundary even when hashes match.
Cache reuse must preserve provenance, coverage gaps and the original result date.

## Budgets, isolation and operations

Reserve both request capacity and a conservative cost bound atomically before each
provider call. Apply fleet, tenant and run limits. Settle actual usage afterward.
Keep unknown outcomes reserved until reconciliation or an explicit accounting decision.
If the provider supports idempotency, use it. Bound request rate, token rate and active
calls separately from daily money limits. If budget control is unavailable, block new
model calls. Discovery-only scans can continue under their configured policy.

Treat source input as untrusted. Scanner processes get bounded CPU, memory, disk and
time; no acquisition credentials or general database credentials; and no unrestricted
network access. Trusted agents transfer verified inputs and outputs. Use restricted
containers, read-only inputs and scoped storage access. Validate actual network-policy
enforcement. Network restrictions alone do not provide application authorization.

Authorize submission, status, cancel, resume and artifact retrieval by repository
scope. Record operator actions. Keep source and secrets out of routine logs. Use
graceful draining for deployment and scale-down. Bound total workers by database,
storage and provider capacity. Autoscaling uses eligible queued work and oldest job
age; retry delays and budget-blocked work must not cause unlimited scaling.

From the first pilot, show requested, queued, running, partial, failed, cancelled and
completed work centrally. Show freshness, required/completed profiles, unsupported
scope, retries, cost and report links. Preserve existing discovery-only semantics:
zero findings does not establish that a repository is clean.

Track queue age, throughput, stage duration, memory failures, lease loss, retry rate,
provider limits and artifact failures. Use run/job/attempt IDs in logs and traces.
Avoid repository IDs as high-cardinality metric labels. Alert on deadlines, stuck
work and budget exhaustion. Back up PostgreSQL and artifacts and test a joint restore.

## Delivery and acceptance

1. Benchmark and define successful completion, coverage, freshness and cost targets.
2. Add central requests, repository jobs, fenced leases, events, status and metrics.
   Run isolated local attempts on one host. Keep their SQLite stores private.
3. Add verified object storage publication, retry recovery and the central model budget
   gateway before enabling concurrent model calls. Test failures before increasing load.
   Deliver the initial UI with the authenticated API in F06. Add schedule, policy and
   budget controls alongside their backend slices F07–F09. Complete portfolio analysis
   and fleet health in F10. Use the detailed API and permission contracts in the plan.
4. Qualify container isolation and OpenShift/Kubernetes deployment. Start with fixed
   worker counts; add autoscaling after measuring resource and queue behavior.
5. Split stages only where measurements justify the migration. Move scanner tables to
   PostgreSQL if shared transactional state is needed, with explicit concurrency tests.
6. Run the representative fleet for multiple consecutive 24-hour windows. Demonstrate
   more than 1,000 distinct revisions/day at the agreed coverage and cost. Report fresh
   runs, cache reuse, failures and partial results separately.

Before each implementation slice is accepted, review failure, authorization,
concurrency, retry, recovery and deployment cases. Test worker death, stale workers,
duplicate submissions, concurrent completion/cancellation, controller restart,
database loss, object upload failure, provider timeout, budget races and scale-down.
Require no lost accepted requests, no stale accepted results, no duplicate logical
publication and no silent coverage loss. Test backup restoration and deployment rollback.

Open decisions: repository distribution, required profiles, daily burst size, model
policy, infrastructure limits, retention and acceptable recovery delay. These affect
sizing. They do not block agreement on the control and correctness rules above.

## Primary references

- [PostgreSQL SELECT](https://www.postgresql.org/docs/current/sql-select.htm):
  `SKIP LOCKED` supports queue consumers; it does not itself implement durable leases.
- [Kubernetes Jobs](https://kubernetes.io/docs/concepts/workloads/controllers/job/):
  even a single-completion Job can start the same program twice.
- [KEDA PostgreSQL scaler](https://keda.sh/docs/2.21/scalers/postgresql/):
  a PostgreSQL query can provide a scaling signal. It does not enforce scan correctness.
