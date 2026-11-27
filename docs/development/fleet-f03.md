# Fleet F03 — Queue, leases, events and reconciliation

Plan: [distributed fleet implementation plan](../plans/distributed-fleet-implementation-plan.md),
slice F03. Date: 4 November 2026. Baseline: `8d2ad86` (F02). Status: one service layer for every
job transition, tested against real PostgreSQL 17.6 with barrier-controlled races. **No HTTP
route, worker loop or artifact transfer exists yet**; F04 adds artifacts, F05 the worker, F06
the API.

## What was added

- `src/veriflow/fleet/queue.py` — `QueueService`: `create_scan`, `claim`, `heartbeat`,
  `complete`, `fail`, `reconcile`, `allowed_actions`, `act` (pause, resume, cancel, retry),
  `set_dispatch`, `metrics`, and `backoff`. `DatabaseClock` reads `clock_timestamp()`; tests
  move its offset instead of sleeping.
- `f0003_queue` migration: `jobs.input` (the stage input a claim hands out; rows from before
  F03 get `{}`, never a guessed source) and `dispatch_controls` (fleet or tenant
  `normal`/`suspended`/`draining`, versioned).
- `QueueSettings` in `FleetConfig.queue`: lease 10–3,600 s (default 120), backoff base and cap
  (30 s, 900 s), active jobs per tenant (20) and per pool (50), aging (one priority point per
  60 s), claim candidates (20), reconcile batch (100).
- `heartbeat` and `complete` return the contract models `HeartbeatResponse` and
  `CompleteResponse`; `JobStore` in `interfaces.py` matches.
- `tests/fleet/test_queue.py` — 39 tests on real PostgreSQL.

## Rules

**Lock order.** Pool claim locks (transaction advisory locks, sorted by resource class), then a
tenant claim lock (try only), then the scan row, the job row and the attempt row. Claims and the
reconciler take row locks with `SKIP LOCKED` and never wait. Heartbeats lock only their attempt.
Completion, failure and control actions lock scan → job → attempt and wait. Because claims and
cancellation both lock the scan row, they serialize; so do completion and cancellation, and
pause and claim.

**Time.** Every lease decision reads `clock_timestamp()` after the locks are held, so a request
that waited for a lock cannot accept a lease that expired meanwhile.

**Claims.** Eligible: `queued` or `retry_wait`, eligible now, a requested resource class, every
required capability offered, scan `active`, job in the scan's current epoch, fleet and tenant
dispatch `normal`, tenant and pool below their active caps. Order: tenants with the fewest
running jobs first, then priority plus age (capped at +100), then eligibility time. The claim
creates attempt `n+1` with generation `max+1` and a lease, and returns a validated
`ClaimResponse`; no eligible job returns `None` (HTTP 204).

**Authority.** Heartbeat, completion and failure need the attempt's owner, generation, epoch, no
finish time and a live lease. An expired owner cannot renew itself. A heartbeat reports
`cancel_requested` when the job or scan is cancelled or the epoch moved on.

**Completion.** One result per job and epoch. A retried identical request (same attempt and
manifest digest) returns the accepted result with `already_accepted`; a different manifest gets
`result_already_accepted`. The manifest must match the assignment (tenant, scan, job, attempt,
generation, epoch, policy digest, pinned expected profiles, captured input); worker-supplied
scope is never trusted. Result, coverage, attempt finish, job state and events commit together.
An acquisition result pins the captured input on the scan and creates the scan job in the same
transaction; the unique logical key prevents a second one. Its artifact IDs are provisional
digests of result and path until F04 registers verified objects under them.

**Failure and retries.** Retryable categories (lease expired, deadline, resources, tool,
dependency, internal) go to `retry_wait` with exponential backoff and a deterministic ±20% spread
while retries remain (`attempts − 1 < retry_limit`), then `dead`. Other categories go to
`failed`. A closed attempt of a cancelled or superseded job leaves the job state unchanged.

**Reconciliation.** Expired leases are closed in per-item transactions with `SKIP LOCKED`, so
several controller replicas can run together and a crash loses only the item in progress.

**Controls.** `act` locks the scan, then looks up the receipt for `(tenant, principal, key)`:
the same request returns the stored receipt even when the version has moved on; another request
under that key is `idempotency_conflict` (409). Then the expected `control_version` (412 when
stale), then `allowed_actions`. Pause stops new claims and lets running work finish. Cancel marks
unfinished jobs cancelled, revokes publication at once and reports `stopping` while attempts are
still open. Resume of a paused scan reopens claims; resume of a cancelled scan, or of one whose
current epoch ended failed or dead, needs a retry allowance and creates a new execution epoch
for unfinished jobs only, keeping accepted results. Retry targets failed or dead jobs, needs an
allowance and keeps the total within the ceiling of 10. Every action increments
`control_version` and writes the event, an audit row and the receipt in one transaction.
Another tenant's scan is `not_found`. The pinned `effective_policy` is never changed.

**Dispatch.** `set_dispatch` sets the fleet or one tenant to `suspended` or `draining` (no new
claims) or back to `normal`, with a version check and an audit row.

**Events.** Every transition appends an event under the aggregate's row lock with the next
per-aggregate sequence. Polling recovers everything; no notification or outbox is needed yet.

**Metrics.** `metrics()` returns job counts by state and resource class, the oldest eligible age
per class, and live and expired lease counts. F10 exports them to Prometheus.

## Commands and results

With the local test service and `VERIFLOW_FLEET_REQUIRE_POSTGRES=1`:

- `uv run pytest tests/fleet` → 86 passed (11.0 s), three times in a row.
- The seven race tests, repeated 10 times → 7 passed each time.
- `uv run pytest` → 1829 passed, 1 warning (103.9 s). Without PostgreSQL: 1743 passed, 86
  skipped.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv lock --check` → pass.

The tests cover the acceptance list: one owner when two workers claim one job (10 rounds); four
workers draining 12 jobs take each once; lease renewal and refusal after expiry or with a wrong
owner, generation or epoch; reclaim after expiry with the stale worker fenced from heartbeat,
completion and failure; one dependent scan job, also after a lost completion response; manifest
mismatch with nothing committed; bounded retries to `dead`; non-retryable `failed`; backoff;
pause/claim and cancel/completion races (10 rounds each, invariants checked for whichever order
wins); cancel with `stopping` and fenced publication; resume into a new epoch; retry allowance
and ceiling; receipt replay, key conflict, stale version and two identical concurrent actions
giving one receipt; tenant isolation; pinned policy after a version change; fleet and tenant
dispatch suspension; fairness, tenant and pool caps (also under six concurrent claims), aging
and capabilities; two reconcilers closing eight leases exactly once; a controller killed after
one item of a batch and a restarted one finishing it; a worker process killed with SIGKILL after
its claim and recovered after lease expiry; ordered events; metrics.

## Review findings

- **Fixed:** two identical concurrent control requests could return 412 to the second one. It
  read the receipt table before it waited for the scan lock, then saw the moved version. The
  receipt lookup now follows the scan lock (still before the version check); a test runs the two
  requests behind a barrier.
- **Fixed:** the F02 test helper inserted jobs without the new `input` column; the upgrade test
  now seeds at `f0001` without it and checks the `{}` backfill.
- The race tests release both threads together, but PostgreSQL decides the order. Each test
  checks the invariants of whichever order happened; it does not force both orders in every run.
- Open: the tenant claim lock is try-only. Under heavy contention a tenant's job can be skipped
  for one claim and taken by the next; no work is lost, but fairness is approximate.
- Open: the provisional artifact IDs from acquisition must become real verified objects in F04
  before a scan job can retrieve its archive.
- Not done: progress updates (F05), the HTTP routes (F06), Prometheus export (F10).

## Non-claims

- No worker executes anything; claims and completions in tests are driven directly.
- Concurrency evidence comes from one PostgreSQL instance on one host with threads and one
  killed process, not from a cluster.
- Fairness is a claim ordering rule, not a measured throughput guarantee.

## Next step

F04 — artifact transfer and authoritative publication.
